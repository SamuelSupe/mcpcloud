package dsl

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/numeric"
)

type Query struct {
	Source         model.Source  `json:"source"`
	Scope          Scope         `json:"scope,omitempty"`
	Filter         Expr          `json:"-"`
	FilterText     string        `json:"filter,omitempty"`
	Range          *TimeRange    `json:"range,omitempty"`
	Step           time.Duration `json:"step,omitempty"`
	IncludeNative  bool          `json:"include_native,omitempty"`
	IncludeBackups bool          `json:"include_backups,omitempty"`
	IncludePosture bool          `json:"include_posture,omitempty"`
	Fields         []string      `json:"fields,omitempty"`
	Aggregates     []Aggregate   `json:"aggregates,omitempty"`
	GroupBy        []string      `json:"group_by,omitempty"`
	Sort           []SortField   `json:"sort,omitempty"`
	Limit          int           `json:"limit"`
}

type Scope struct {
	Profiles  []string         `json:"profiles,omitempty"`
	Providers []model.Provider `json:"providers,omitempty"`
	Accounts  []string         `json:"accounts,omitempty"`
	Regions   []string         `json:"regions,omitempty"`
}

type TimeRange struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}

type Aggregate struct {
	Function string `json:"function"`
	Field    string `json:"field,omitempty"`
	Alias    string `json:"alias"`
}

type SortField struct {
	Field     string `json:"field"`
	Direction string `json:"direction"`
}

type Expr interface {
	Eval(row map[string]any) (bool, error)
	String() string
	writeString(*strings.Builder)
}

type LogicalExpr struct {
	Operator string
	Left     Expr
	Right    Expr
}

func (e LogicalExpr) String() string {
	var b strings.Builder
	e.writeString(&b)
	return b.String()
}

func (e LogicalExpr) writeString(b *strings.Builder) {
	b.WriteByte('(')
	e.Left.writeString(b)
	b.WriteByte(' ')
	b.WriteString(e.Operator)
	b.WriteByte(' ')
	e.Right.writeString(b)
	b.WriteByte(')')
}

func (e LogicalExpr) Eval(row map[string]any) (bool, error) {
	left, err := e.Left.Eval(row)
	if err != nil {
		return false, err
	}
	if e.Operator == "and" {
		if !left {
			return false, nil
		}
		return e.Right.Eval(row)
	}
	if left {
		return true, nil
	}
	return e.Right.Eval(row)
}

type NotExpr struct{ Inner Expr }

func (e NotExpr) String() string {
	var b strings.Builder
	e.writeString(&b)
	return b.String()
}

func (e NotExpr) writeString(b *strings.Builder) {
	b.WriteString("not (")
	e.Inner.writeString(b)
	b.WriteByte(')')
}
func (e NotExpr) Eval(row map[string]any) (bool, error) {
	v, err := e.Inner.Eval(row)
	return !v, err
}

// FieldPath is a pre-parsed path for zero-allocation nested row lookups.
type FieldPath struct {
	raw   string
	parts []string
}

// CompilePath compiles a field path once for repeated evaluation across rows.
func CompilePath(path string) FieldPath {
	return FieldPath{raw: path, parts: splitPath(path)}
}

// Lookup retrieves the value at this compiled path without allocating.
func (fp FieldPath) Lookup(row map[string]any) (any, bool) {
	if value, ok := row[fp.raw]; ok {
		return value, true
	}
	n := len(fp.parts)
	if n <= 1 {
		return nil, false
	}
	// Unrolled 2- and 3-segment fast paths cover tags["k"], scope.x, attributes.x, attributes.posture.x.
	m1, ok := row[fp.parts[0]].(map[string]any)
	if !ok {
		return nil, false
	}
	if n == 2 {
		v, ok := m1[fp.parts[1]]
		return v, ok
	}
	m2, ok := m1[fp.parts[1]].(map[string]any)
	if !ok {
		return nil, false
	}
	if n == 3 {
		v, ok := m2[fp.parts[2]]
		return v, ok
	}
	var current any = m2
	for _, part := range fp.parts[2:] {
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = m[part]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

type compiledPred struct {
	path      FieldPath
	valStr    string
	valStrOK  bool
	valIsStr  bool
	valIsBool bool
	valBool   bool
	valNum    numeric.Key
	valHasInt bool
	valInt    int64
	inStrs    map[string]struct{}
	inNums    []numeric.Key
	inHasNon  bool
}

type Predicate struct {
	Field    string
	Operator string
	Value    any

	c *compiledPred
}

func newPredicate(field, op string, value any) Predicate {
	p := Predicate{Field: field, Operator: op, Value: value}
	p.compile()
	return p
}

func (p *Predicate) compile() {
	c := &compiledPred{path: CompilePath(p.Field)}
	p.c = c
	if p.Operator == "exists" {
		return
	}
	if p.Operator == "in" {
		if list, ok := p.Value.([]any); ok {
			c.inStrs = make(map[string]struct{}, len(list))
			for _, item := range list {
				if s, isStr := item.(string); isStr {
					c.inStrs[s] = struct{}{}
				} else if s, ok := scalarString(item); ok {
					c.inStrs[s] = struct{}{}
					if k := numeric.Parse(s); k.Valid() {
						c.inNums = append(c.inNums, k)
					}
				} else {
					c.inHasNon = true
				}
			}
		}
		return
	}
	_, c.valIsStr = p.Value.(string)
	if b, ok := p.Value.(bool); ok {
		c.valIsBool, c.valBool = true, b
	}
	c.valStr, c.valStrOK = scalarString(p.Value)
	if c.valStrOK {
		c.valNum = numeric.Parse(c.valStr)
		if !c.valIsStr && c.valNum.Valid() {
			if n, err := parseStrictInt64(c.valStr); err == nil {
				c.valHasInt, c.valInt = true, n
			}
		}
	}
}

func parseStrictInt64(s string) (int64, error) {
	if len(s) == 0 || s[0] == '+' {
		return 0, fmt.Errorf("not int64")
	}
	return strconv.ParseInt(s, 10, 64)
}

func (p Predicate) String() string {
	var b strings.Builder
	p.writeString(&b)
	return b.String()
}

func (p Predicate) writeString(b *strings.Builder) {
	b.WriteString(p.Field)
	if p.Operator == "exists" {
		b.WriteString(" exists")
		return
	}
	b.WriteByte(' ')
	b.WriteString(p.Operator)
	b.WriteByte(' ')
	fmt.Fprint(b, p.Value)
}

func (p Predicate) Eval(row map[string]any) (bool, error) {
	var actual any
	var exists bool
	if p.c != nil {
		actual, exists = p.c.path.Lookup(row)
	} else {
		actual, exists = ValueAt(row, p.Field)
	}
	if p.Operator == "exists" {
		return exists && actual != nil, nil
	}
	if !exists {
		return false, nil
	}
	if p.c == nil {
		return compare(actual, p.Operator, p.Value)
	}
	return evalCompiled(p.Operator, p.Value, p.c, actual)
}

func evalCompiled(op string, rawVal any, c *compiledPred, actual any) (bool, error) {
	switch op {
	case "in":
		if c.inStrs == nil {
			return false, fmt.Errorf("in requires a value list")
		}
		if s, ok := actual.(string); ok {
			_, hit := c.inStrs[s]
			return hit, nil
		}
		if as, ok := scalarString(actual); ok {
			if _, hit := c.inStrs[as]; hit {
				return true, nil
			}
			if len(c.inNums) > 0 {
				ak := numeric.Parse(as)
				if ak.Valid() {
					for _, k := range c.inNums {
						if ak.Compare(k) == 0 {
							return true, nil
						}
					}
				}
			}
			return false, nil
		}
		if c.inHasNon {
			return compare(actual, "in", rawVal)
		}
		return false, nil
	case "==", "!=":
		var equal bool
		switch a := actual.(type) {
		case string:
			equal = c.valStrOK && a == c.valStr
		case bool:
			if c.valIsBool {
				equal = a == c.valBool
			} else {
				equal = c.valStrOK && ((a && c.valStr == "true") || (!a && c.valStr == "false"))
			}
		case int:
			if c.valHasInt {
				equal = int64(a) == c.valInt
			} else if c.valStrOK {
				ak := numeric.FromInt64(int64(a))
				equal = ak.Text() == c.valStr || (!c.valIsStr && c.valNum.Valid() && ak.Compare(c.valNum) == 0)
			}
		case int64:
			if c.valHasInt {
				equal = a == c.valInt
			} else if c.valStrOK {
				ak := numeric.FromInt64(a)
				equal = ak.Text() == c.valStr || (!c.valIsStr && c.valNum.Valid() && ak.Compare(c.valNum) == 0)
			}
		case json.Number:
			if c.valStrOK {
				s := a.String()
				if s == c.valStr {
					equal = true
				} else if !c.valIsStr && c.valNum.Valid() {
					ak := numeric.Parse(s)
					equal = ak.Valid() && ak.Compare(c.valNum) == 0
				}
			}
		default:
			if c.valStrOK {
				if as, ok := scalarString(actual); ok {
					if as == c.valStr {
						equal = true
					} else if !c.valIsStr && c.valNum.Valid() {
						ak := numeric.Parse(as)
						equal = ak.Valid() && ak.Compare(c.valNum) == 0
					}
				} else {
					equal = valuesEqual(actual, rawVal)
				}
			} else {
				equal = valuesEqual(actual, rawVal)
			}
		}
		if op == "!=" {
			return !equal, nil
		}
		return equal, nil
	case "contains", "starts_with", "ends_with":
		as, aok := scalarString(actual)
		if !aok || !c.valStrOK {
			return false, fmt.Errorf("operator %s requires scalar values", op)
		}
		switch op {
		case "contains":
			return strings.Contains(as, c.valStr), nil
		case "starts_with":
			return strings.HasPrefix(as, c.valStr), nil
		default:
			return strings.HasSuffix(as, c.valStr), nil
		}
	case ">", ">=", "<", "<=":
		if c.valHasInt {
			switch a := actual.(type) {
			case int:
				return matchOrder(cmpInt64(int64(a), c.valInt), op), nil
			case int64:
				return matchOrder(cmpInt64(a, c.valInt), op), nil
			case int32:
				return matchOrder(cmpInt64(int64(a), c.valInt), op), nil
			}
		}
		as, aok := scalarString(actual)
		if !aok || !c.valStrOK {
			return false, fmt.Errorf("operator %s requires scalar values", op)
		}
		_, aIsStr := actual.(string)
		order := compareOrder(as, aIsStr, c.valStr, c.valIsStr, c.valNum)
		return matchOrder(order, op), nil
	default:
		return compare(actual, op, rawVal)
	}
}

func cmpInt64(a, b int64) int {
	if a < b {
		return -1
	}
	if a > b {
		return 1
	}
	return 0
}

func FieldAllowed(field string) bool {
	if field == "" {
		return false
	}
	root := field
	if i := strings.IndexAny(root, ".["); i >= 0 {
		root = root[:i]
	}
	switch root {
	case "provider", "profile", "domain", "service", "kind", "id", "name", "scope", "region", "zone", "state", "tags", "created_at", "updated_at", "observed_at", "attributes", "native", "metric", "timestamp", "value", "unit", "dimensions", "date", "amount", "currency", "principal", "principal_type", "resource_id", "roles", "actions", "effect", "condition":
		return true
	default:
		return aggregateOutputField(root)
	}
}

func aggregateOutputField(field string) bool {
	if field == "count" {
		return true
	}
	validPrefix := false
	for _, prefix := range []string{"count_", "sum_", "avg_", "min_", "max_"} {
		if strings.HasPrefix(field, prefix) && len(field) > len(prefix) {
			validPrefix = true
			break
		}
	}
	if !validPrefix {
		return false
	}
	for _, r := range field {
		if r != '_' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}
