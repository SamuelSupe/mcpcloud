package engine

import (
	"container/list"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"sync"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/model"
)

const defaultMaxCursorBytes = 32 << 20 // 32 MiB estimated in-memory row cap

type cursorState struct {
	expires  time.Time
	rows     []map[string]any
	base     model.QueryResult
	pageSize int
	bytes    int
}

type cursorNode struct {
	token string
	state cursorState
}

type CursorStore struct {
	mu          sync.Mutex
	ttl         time.Duration
	max         int
	maxRows     int
	maxBytes    int
	storedRows  int
	storedBytes int
	entries     map[string]*list.Element
	order       *list.List // oldest-inserted/earliest-expiring at Front, newest at Back
	clock       func() time.Time
}

func NewCursorStore(ttl time.Duration, max int) *CursorStore {
	if max < 1 {
		max = 1
	}
	return &CursorStore{
		ttl:      ttl,
		max:      max,
		maxRows:  50_000,
		maxBytes: defaultMaxCursorBytes,
		entries:  map[string]*list.Element{},
		order:    list.New(),
		clock:    time.Now,
	}
}

func (s *CursorStore) Put(state cursorState) string {
	state.bytes = estimateRowsBytes(state.rows)
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(state.rows) > s.maxRows || (s.maxBytes > 0 && state.bytes > s.maxBytes) {
		return ""
	}
	s.pruneLocked()
	for len(s.entries) > 0 && (len(s.entries) >= s.max || s.storedRows+len(state.rows) > s.maxRows || (s.maxBytes > 0 && s.storedBytes+state.bytes > s.maxBytes)) {
		s.evictOldestLocked()
	}
	return s.putLocked(state)
}

func (s *CursorStore) Next(token string) (model.QueryResult, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked()
	elem, ok := s.entries[token]
	if !ok {
		return model.QueryResult{}, false
	}
	state := s.removeElementLocked(elem)
	count := state.pageSize
	if count <= 0 || count > len(state.rows) {
		count = len(state.rows)
	}
	result := state.base
	result.Rows = append([]map[string]any(nil), state.rows[:count]...)
	result.Stats.Returned = len(result.Rows)
	result.NextCursor = ""
	if count < len(state.rows) {
		emittedBytes := estimateRowsBytes(state.rows[:count])
		clear(state.rows[:count])
		state.rows = state.rows[count:]
		state.bytes = max(0, state.bytes-emittedBytes)
		result.NextCursor = s.putLocked(state)
	}
	return result, true
}

func (s *CursorStore) putLocked(state cursorState) string {
	random := make([]byte, 24)
	if _, err := rand.Read(random); err != nil {
		panic(err)
	}
	token := base64.RawURLEncoding.EncodeToString(random)
	state.expires = s.clock().Add(s.ttl)
	elem := s.order.PushBack(&cursorNode{token: token, state: state})
	s.entries[token] = elem
	s.storedRows += len(state.rows)
	s.storedBytes += state.bytes
	return token
}

func (s *CursorStore) removeElementLocked(elem *list.Element) cursorState {
	node := s.order.Remove(elem).(*cursorNode)
	delete(s.entries, node.token)
	s.storedRows -= len(node.state.rows)
	s.storedBytes -= node.state.bytes
	return node.state
}

func (s *CursorStore) evictOldestLocked() {
	front := s.order.Front()
	if front == nil {
		return
	}
	s.removeElementLocked(front)
}

func (s *CursorStore) pruneLocked() {
	now := s.clock()
	// Because TTL is fixed per store and clock is monotonic, expired entries live
	// at the front of the list in O(expired) time.
	for front := s.order.Front(); front != nil; {
		node := front.Value.(*cursorNode)
		if now.Before(node.state.expires) {
			break
		}
		next := front.Next()
		s.removeElementLocked(front)
		front = next
	}
}

func estimateRowsBytes(rows []map[string]any) int {
	total := len(rows) * 64
	for _, row := range rows {
		total += estimateValueBytes(row, 0)
	}
	return total
}

func estimateSliceBytes[T any](items []T, depth int) int {
	n := 24
	for _, item := range items {
		n += estimateValueBytes(item, depth+1)
	}
	return n
}

func estimateValueBytes(v any, depth int) int {
	if depth > 6 || v == nil {
		return 16
	}
	switch x := v.(type) {
	case string:
		return 16 + len(x)
	case json.Number:
		return 16 + len(x)
	case bool, int, int64, int32, uint, uint64, float64, float32:
		return 16
	case []string:
		n := 24
		for _, item := range x {
			n += 16 + len(item)
		}
		return n
	case []map[string]any:
		return estimateSliceBytes(x, depth)
	case []map[string]string:
		return estimateSliceBytes(x, depth)
	case map[string]string:
		n := 48
		for key, value := range x {
			n += 32 + len(key) + len(value)
		}
		return n
	case []any:
		return estimateSliceBytes(x, depth)
	case map[string]any:
		n := 48
		for k, val := range x {
			n += 16 + len(k) + estimateValueBytes(val, depth+1)
		}
		return n
	default:
		return 32
	}
}
