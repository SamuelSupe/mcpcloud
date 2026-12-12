package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"slices"
	"sort"
	"strconv"

	"github.com/SamuelSupe/cloudinquire/internal/dsl"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/numeric"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
)

func restrictNativeFields(row map[string]any, cloud model.Provider) {
	native, ok := row["native"].(map[string]any)
	if !ok {
		delete(row, "native")
		return
	}
	allowed := model.NativeFields[cloud]
	for key := range native {
		if !slices.Contains(allowed, key) {
			clean := maps.Clone(native)
			maps.DeleteFunc(clean, func(k string, _ any) bool { return !slices.Contains(allowed, k) })
			row["native"] = clean
			return
		}
	}
}

type scalarKey struct {
	kind uint8 // 0=nil, 1=string, 2=number, 3=bool
	str  string
}

func canonicalGroupNumber(raw string) (scalarKey, any, bool, error) {
	number, err := numeric.Canonical(raw)
	if err != nil {
		return scalarKey{}, nil, false, &provider.Error{Code: "invalid_provider_response", Message: "numeric group key exceeds the finite number range"}
	}
	return scalarKey{kind: 2, str: number.String()}, number, true, nil
}

func makeScalarKey(v any) (scalarKey, any, bool, error) {
	switch val := v.(type) {
	case nil:
		return scalarKey{kind: 0}, nil, true, nil
	case string:
		return scalarKey{kind: 1, str: val}, val, true, nil
	case bool:
		return scalarKey{kind: 3, str: strconv.FormatBool(val)}, val, true, nil
	case json.Number:
		return canonicalGroupNumber(val.String())
	case float64:
		return canonicalGroupNumber(strconv.FormatFloat(val, 'g', -1, 64))
	case float32:
		return canonicalGroupNumber(strconv.FormatFloat(float64(val), 'g', -1, 32))
	case int:
		return scalarKey{kind: 2, str: strconv.Itoa(val)}, val, true, nil
	case int64:
		return scalarKey{kind: 2, str: strconv.FormatInt(val, 10)}, val, true, nil
	case int32:
		return scalarKey{kind: 2, str: strconv.FormatInt(int64(val), 10)}, val, true, nil
	case uint:
		return scalarKey{kind: 2, str: strconv.FormatUint(uint64(val), 10)}, val, true, nil
	case uint64:
		return scalarKey{kind: 2, str: strconv.FormatUint(val, 10)}, val, true, nil
	case uint32:
		return scalarKey{kind: 2, str: strconv.FormatUint(uint64(val), 10)}, val, true, nil
	case int8, int16, uint8, uint16:
		return scalarKey{kind: 2, str: fastNum(val).Text()}, val, true, nil
	default:
		return scalarKey{}, v, false, nil
	}
}

// fastNum extracts a numeric.Key from common Go types without fmt.Sprint reflection.
func fastNum(v any) numeric.Key {
	switch val := v.(type) {
	case json.Number:
		return numeric.Parse(val.String())
	case string:
		return numeric.Parse(val)
	case int:
		return numeric.FromInt64(int64(val))
	case int64:
		return numeric.FromInt64(val)
	case int32:
		return numeric.FromInt64(int64(val))
	case int16:
		return numeric.FromInt64(int64(val))
	case int8:
		return numeric.FromInt64(int64(val))
	case uint:
		return numeric.FromUint64(uint64(val))
	case uint64:
		return numeric.FromUint64(val)
	case uint32:
		return numeric.FromUint64(uint64(val))
	case uint16:
		return numeric.FromUint64(uint64(val))
	case uint8:
		return numeric.FromUint64(uint64(val))
	case float64:
		return numeric.FromFloat64(val)
	case float32:
		return numeric.Parse(strconv.FormatFloat(float64(val), 'g', -1, 32))
	case bool:
		if val {
			return numeric.Parse("true")
		}
		return numeric.Parse("false")
	default:
		return numeric.Parse(fmt.Sprint(val))
	}
}

// parseFastMicro parses simple decimal strings with at most 6 fractional digits
// and bounded magnitude into scaled int64 (value * 1_000_000) for zero-alloc sum/avg.
func parseFastMicro(s string) (int64, bool) {
	n := len(s)
	if n == 0 || n > 14 {
		return 0, false
	}
	i := 0
	neg := false
	if s[i] == '-' {
		neg = true
		i++
	} else if s[i] == '+' {
		i++
	}
	if i >= n {
		return 0, false
	}
	var intPart int64
	intDigits := 0
	for i < n && s[i] >= '0' && s[i] <= '9' {
		intPart = intPart*10 + int64(s[i]-'0')
		intDigits++
		if intDigits > 10 {
			return 0, false
		}
		i++
	}
	var fracPart int64
	fracDigits := 0
	if i < n && s[i] == '.' {
		i++
		for i < n && s[i] >= '0' && s[i] <= '9' {
			if fracDigits >= 6 {
				return 0, false
			}
			fracPart = fracPart*10 + int64(s[i]-'0')
			fracDigits++
			i++
		}
	}
	if i != n || (intDigits == 0 && fracDigits == 0) {
		return 0, false
	}
	for fracDigits < 6 {
		fracPart *= 10
		fracDigits++
	}
	total := intPart*1_000_000 + fracPart
	if neg {
		total = -total
	}
	return total, true
}

func fastMicroFromAny(v any) (int64, bool) {
	switch val := v.(type) {
	case json.Number:
		return parseFastMicro(val.String())
	case string:
		return parseFastMicro(val)
	case int:
		if val >= -1_000_000_000 && val <= 1_000_000_000 {
			return int64(val) * 1_000_000, true
		}
	case int64:
		if val >= -1_000_000_000 && val <= 1_000_000_000 {
			return val * 1_000_000, true
		}
	}
	return 0, false
}

const microScale = 1_000_000
const maxSafeMicroSum = int64(1) << 61 // well below int64 max so adding a 10-digit micro never overflows

type aggSlot struct {
	hasValue bool
	useRat   bool
	micro    int64
	rat      *big.Rat
	count    int
}

func (s *aggSlot) promoteToRat() {
	if s.useRat {
		return
	}
	s.useRat = true
	if s.hasValue {
		s.rat = big.NewRat(s.micro, microScale)
	}
}

func (s *aggSlot) add(fn string, value any) error {
	if !s.useRat {
		if m, ok := fastMicroFromAny(value); ok {
			switch fn {
			case "sum", "avg":
				if !s.hasValue {
					s.micro = m
					s.hasValue = true
				} else {
					next := s.micro + m
					if next > maxSafeMicroSum || next < -maxSafeMicroSum {
						s.promoteToRat()
						s.rat.Add(s.rat, big.NewRat(m, microScale))
					} else {
						s.micro = next
					}
				}
				if fn == "avg" {
					s.count++
				}
			case "min":
				if !s.hasValue || m < s.micro {
					s.micro = m
					s.hasValue = true
				}
			case "max":
				if !s.hasValue || m > s.micro {
					s.micro = m
					s.hasValue = true
				}
			}
			return nil
		}
	}
	n, err := fastNum(value).Rat()
	if errors.Is(err, strconv.ErrSyntax) {
		return nil
	}
	if err != nil {
		return &provider.Error{Code: "invalid_provider_response", Message: "aggregate input exceeds the finite number range"}
	}
	s.promoteToRat()
	switch fn {
	case "sum", "avg":
		if s.rat == nil {
			s.rat = n
			s.hasValue = true
		} else {
			s.rat.Add(s.rat, n)
		}
		if fn == "avg" {
			s.count++
		}
	case "min":
		if s.rat == nil || n.Cmp(s.rat) < 0 {
			s.rat = n
			s.hasValue = true
		}
	case "max":
		if s.rat == nil || n.Cmp(s.rat) > 0 {
			s.rat = n
			s.hasValue = true
		}
	}
	return nil
}

func (s *aggSlot) finalize(fn string) (json.Number, bool, error) {
	if !s.hasValue {
		return "", false, nil
	}
	if !s.useRat && fn != "avg" {
		return formatMicroJSON(s.micro), true, nil
	}
	s.promoteToRat()
	if fn == "avg" {
		s.rat.Quo(s.rat, big.NewRat(int64(s.count), 1))
	}
	val, err := numeric.JSON(s.rat)
	if err != nil {
		return "", false, &provider.Error{Code: "invalid_provider_response", Message: "aggregate result exceeds the finite number range"}
	}
	return val, true, nil
}

func formatMicroJSON(m int64) json.Number {
	if m == 0 {
		return "0"
	}
	neg := m < 0
	if neg {
		m = -m
	}
	whole := m / microScale
	frac := m % microScale
	if frac == 0 {
		if neg {
			return json.Number("-" + strconv.FormatInt(whole, 10))
		}
		return json.Number(strconv.FormatInt(whole, 10))
	}
	var buf [32]byte
	pos := 0
	if neg {
		buf[pos] = '-'
		pos++
	}
	b := strconv.AppendInt(buf[:pos], whole, 10)
	b = append(b, '.')
	// Append 6 fractional digits and strip trailing zeros.
	var fbuf [6]byte
	for i := 5; i >= 0; i-- {
		fbuf[i] = byte('0' + frac%10)
		frac /= 10
	}
	end := 6
	for end > 0 && fbuf[end-1] == '0' {
		end--
	}
	b = append(b, fbuf[:end]...)
	return json.Number(string(b))
}

func aggregateRows(rows []map[string]any, aggregates []dsl.Aggregate, groupBy []string) ([]map[string]any, error) {
	if len(rows) == 0 && len(groupBy) == 0 {
		row := map[string]any{}
		for _, agg := range aggregates {
			if agg.Function == "count" {
				row[agg.Alias] = 0
			}
		}
		if len(row) > 0 {
			return []map[string]any{row}, nil
		}
		return nil, nil
	}

	groupPaths := make([]dsl.FieldPath, len(groupBy))
	for i, field := range groupBy {
		groupPaths[i] = dsl.CompilePath(field)
	}
	aggPaths := make([]dsl.FieldPath, len(aggregates))
	for i, agg := range aggregates {
		if agg.Field != "*" {
			aggPaths[i] = dsl.CompilePath(agg.Field)
		}
	}

	type accumulator struct {
		row   map[string]any
		slots []aggSlot
	}
	var (
		singleAcc *accumulator
		g1        map[scalarKey]*accumulator
		g2        map[[2]scalarKey]*accumulator
		gGeneral  map[string]*accumulator
		ordered   []*accumulator
	)
	switch len(groupBy) {
	case 1:
		g1 = make(map[scalarKey]*accumulator)
	case 2:
		g2 = make(map[[2]scalarKey]*accumulator)
	}
	values := make([]any, len(groupBy))

	newAcc := func() *accumulator {
		acc := &accumulator{
			row:   make(map[string]any, len(groupBy)+len(aggregates)),
			slots: make([]aggSlot, len(aggregates)),
		}
		for i, field := range groupBy {
			acc.row[field] = values[i]
		}
		ordered = append(ordered, acc)
		return acc
	}

	for _, row := range rows {
		var acc *accumulator
		if len(groupBy) == 0 {
			if singleAcc == nil {
				singleAcc = newAcc()
			}
			acc = singleAcc
		} else {
			var k2 [2]scalarKey
			allSimple := len(groupBy) <= 2
			for i := range groupBy {
				raw, _ := groupPaths[i].Lookup(row)
				sk, normalized, simple, err := makeScalarKey(raw)
				if err != nil {
					return nil, err
				}
				values[i] = normalized
				if allSimple {
					if !simple {
						allSimple = false
					} else {
						k2[i] = sk
					}
				}
			}
			switch {
			case allSimple && len(groupBy) == 1:
				if acc = g1[k2[0]]; acc == nil {
					acc = newAcc()
					g1[k2[0]] = acc
				}
			case allSimple && len(groupBy) == 2:
				if acc = g2[k2]; acc == nil {
					acc = newAcc()
					g2[k2] = acc
				}
			default:
				var err error
				if acc, err = lookupGeneralGroup(&gGeneral, values, newAcc); err != nil {
					return nil, err
				}
			}
		}

		for i, agg := range aggregates {
			slot := &acc.slots[i]
			if agg.Function == "count" {
				if agg.Field == "*" {
					slot.count++
				} else if v, ok := aggPaths[i].Lookup(row); ok && v != nil {
					slot.count++
				}
				continue
			}
			value, ok := aggPaths[i].Lookup(row)
			if !ok {
				continue
			}
			if err := slot.add(agg.Function, value); err != nil {
				return nil, err
			}
		}
	}

	result := make([]map[string]any, 0, len(ordered))
	for _, acc := range ordered {
		for i, agg := range aggregates {
			slot := &acc.slots[i]
			if agg.Function == "count" {
				acc.row[agg.Alias] = slot.count
				continue
			}
			val, ok, err := slot.finalize(agg.Function)
			if err != nil {
				return nil, err
			}
			if ok {
				acc.row[agg.Alias] = val
			}
		}
		result = append(result, acc.row)
	}
	return result, nil
}

func lookupGeneralGroup[T any](groups *map[string]*T, values []any, create func() *T) (*T, error) {
	encoded, err := json.Marshal(values)
	if err != nil {
		return nil, &provider.Error{Code: "invalid_provider_response", Message: "group key cannot be represented as JSON"}
	}
	if *groups == nil {
		*groups = map[string]*T{}
	}
	key := string(encoded)
	acc := (*groups)[key]
	if acc == nil {
		acc = create()
		(*groups)[key] = acc
	}
	return acc, nil
}

type sortVal struct {
	present bool
	key     numeric.Key
}

func compareSortVal(a, b sortVal, desc bool) int {
	// Missing / nil fields always sort last (NULLS LAST) regardless of direction,
	// preventing nil values from being formatted as "<nil>" and winning desc/limit queries.
	if !a.present && !b.present {
		return 0
	}
	if !a.present {
		return 1
	}
	if !b.present {
		return -1
	}
	order := a.key.Compare(b.key)
	if desc {
		return -order
	}
	return order
}

func sortRows(rows []map[string]any, fields []dsl.SortField) {
	if len(fields) == 0 || len(rows) < 2 {
		return
	}
	sorted := sortTopRows(rows, fields, len(rows))
	copy(rows, sorted)
}

// sortTopRows returns up to limit rows sorted by fields (with NULLS LAST and
// exact stable input-index tie breaking). When limit << len(rows), it maintains
// a bounded O(limit) max-heap to achieve O(N + limit*log(limit)) average time
// instead of full O(N log N) sorting.
func sortTopRows(rows []map[string]any, fields []dsl.SortField, limit int) []map[string]any {
	if limit <= 0 {
		return nil
	}
	if len(fields) == 0 || len(rows) < 2 {
		if len(rows) > limit {
			return rows[:limit]
		}
		return rows
	}
	paths := make([]dsl.FieldPath, len(fields))
	descs := make([]bool, len(fields))
	for i, f := range fields {
		paths[i] = dsl.CompilePath(f.Field)
		descs[i] = f.Direction == "desc"
	}
	extract := func(row map[string]any, path dsl.FieldPath) sortVal {
		v, ok := path.Lookup(row)
		if !ok || v == nil {
			return sortVal{}
		}
		return sortVal{present: true, key: fastNum(v)}
	}

	type keyedRow struct {
		idx     int
		row     map[string]any
		primary sortVal
	}
	compareKeyed := func(a, b keyedRow) int {
		if order := compareSortVal(a.primary, b.primary, descs[0]); order != 0 {
			return order
		}
		for i := 1; i < len(fields); i++ {
			if order := compareSortVal(extract(a.row, paths[i]), extract(b.row, paths[i]), descs[i]); order != 0 {
				return order
			}
		}
		if a.idx < b.idx {
			return -1
		}
		if a.idx > b.idx {
			return 1
		}
		return 0
	}

	// Use bounded max-heap when selecting a small top-K prefix from a larger slice.
	if limit < len(rows) && limit*8 < len(rows) {
		heap := make([]keyedRow, limit)
		for i := range limit {
			heap[i] = keyedRow{idx: i, row: rows[i], primary: extract(rows[i], paths[0])}
		}
		siftDown := func(root int) {
			n := len(heap)
			for {
				left := 2*root + 1
				if left >= n {
					return
				}
				largest := left
				if right := left + 1; right < n && compareKeyed(heap[right], heap[left]) > 0 {
					largest = right
				}
				if compareKeyed(heap[root], heap[largest]) >= 0 {
					return
				}
				heap[root], heap[largest] = heap[largest], heap[root]
				root = largest
			}
		}
		for i := limit/2 - 1; i >= 0; i-- {
			siftDown(i)
		}
		for i := limit; i < len(rows); i++ {
			prim := extract(rows[i], paths[0])
			// O(1) fast reject against worst element in top-K without extracting secondary keys.
			if order := compareSortVal(prim, heap[0].primary, descs[0]); order > 0 {
				continue
			} else if order == 0 && len(fields) == 1 {
				// Input index i > heap[0].idx always loses tie-break on single-column sort.
				continue
			}
			cand := keyedRow{idx: i, row: rows[i], primary: prim}
			if compareKeyed(cand, heap[0]) < 0 {
				heap[0] = cand
				siftDown(0)
			}
		}
		slices.SortFunc(heap, compareKeyed)
		out := make([]map[string]any, limit)
		for i, r := range heap {
			out[i] = r.row
		}
		return out
	}

	keyed := make([]keyedRow, len(rows))
	for i, row := range rows {
		keyed[i] = keyedRow{idx: i, row: row, primary: extract(row, paths[0])}
	}
	slices.SortFunc(keyed, compareKeyed)
	n := min(len(rows), limit)
	for i := range n {
		rows[i] = keyed[i].row
	}
	return rows[:n]
}

func projectRows(rows []map[string]any, fields []string) []map[string]any {
	if len(fields) == 0 {
		return rows
	}
	paths := make([]dsl.FieldPath, len(fields))
	for i, f := range fields {
		paths[i] = dsl.CompilePath(f)
	}
	result := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		projected := make(map[string]any, len(fields))
		for i, field := range fields {
			if value, ok := paths[i].Lookup(row); ok {
				projected[field] = value
			}
		}
		result = append(result, projected)
	}
	return result
}

func inferColumns(rows []map[string]any, preferred []string) []string {
	if len(preferred) > 0 {
		return append([]string(nil), preferred...)
	}
	set := map[string]bool{}
	var columns []string
	for _, row := range rows {
		for key := range row {
			if !set[key] {
				set[key] = true
				columns = append(columns, key)
			}
		}
	}
	sort.Strings(columns)
	return columns
}
