package dsl

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"github.com/SamuelSupe/cloudinquire/internal/numeric"
)

func ValueAt(row map[string]any, path string) (any, bool) {
	if value, ok := row[path]; ok {
		return value, true
	}
	// Fast zero-allocation walk for paths without allocating a slice.
	var current any = row
	rest := path
	for rest != "" {
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		end := strings.IndexAny(rest, ".[")
		if end < 0 {
			val, ok := m[rest]
			return val, ok
		}
		if end == 0 {
			return nil, false
		}
		current, ok = m[rest[:end]]
		if !ok {
			return nil, false
		}
		rest = rest[end:]
		for strings.HasPrefix(rest, "[") {
			key, tail, valid := bracketKey(rest)
			if !valid {
				return nil, false
			}
			m, ok = current.(map[string]any)
			if !ok {
				return nil, false
			}
			current, ok = m[key]
			if !ok {
				return nil, false
			}
			rest = tail
		}
		if rest == "" {
			return current, true
		}
		if rest[0] != '.' || len(rest) == 1 {
			return nil, false
		}
		rest = rest[1:]
	}
	return nil, false
}

// findBracketClose finds the closing ']' of a quoted index like ["key"] or ['key'].
func findBracketClose(s string) int {
	if len(s) < 4 || s[0] != '[' {
		return -1
	}
	quote := s[1]
	if quote != '"' && quote != '\'' {
		return -1
	}
	for i := 2; i < len(s); i++ {
		if s[i] == '\\' {
			i++
		} else if s[i] == quote {
			if i+1 < len(s) && s[i+1] == ']' {
				return i + 1
			}
			return -1
		}
	}
	return -1
}

func bracketKey(path string) (string, string, bool) {
	end := findBracketClose(path)
	if end < 3 {
		return "", "", false
	}
	key := path[2 : end-1]
	if strings.ContainsRune(key, '\\') {
		var err error
		key, err = unquoteDSLString(path[1:end], path[1])
		if err != nil {
			return "", "", false
		}
	}
	return key, path[end+1:], true
}

func splitPath(path string) []string {
	var parts []string
	for path != "" {
		end := strings.IndexAny(path, ".[")
		if end < 0 {
			end = len(path)
		}
		if end == 0 || strings.ContainsAny(path[:end], " \t\n\r()]\"'") {
			return nil
		}
		parts = append(parts, path[:end])
		path = path[end:]
		for strings.HasPrefix(path, "[") {
			key, tail, valid := bracketKey(path)
			if !valid {
				return nil
			}
			parts = append(parts, key)
			path = tail
		}
		if path == "" {
			return parts
		}
		if path[0] != '.' || len(path) == 1 {
			return nil
		}
		path = path[1:]
	}
	return nil
}

// compareOrder establishes a strict total order consistent with valuesEqual and numeric.Compare:
//   - When both operands are strings, lexicographic order is used so that quoted strings
//     (e.g. "007" vs "7") satisfy (a <= b && b <= a) <=> (a == b) and transitivity.
//   - Otherwise, numeric.Compare orders all finite numbers before non-numeric text,
//     guaranteeing strict weak ordering with zero cycles (fixing "2" < "10" < "1a" < "2").
func compareOrder(as string, aIsStr bool, es string, eIsStr bool, eNum numeric.Key) int {
	if aIsStr && eIsStr {
		return strings.Compare(as, es)
	}
	left := numeric.Parse(as)
	return left.Compare(eNum)
}

func matchOrder(order int, op string) bool {
	switch op {
	case ">":
		return order > 0
	case ">=":
		return order >= 0
	case "<":
		return order < 0
	case "<=":
		return order <= 0
	default:
		return false
	}
}

func compare(actual any, op string, expected any) (bool, error) {
	if op == "in" {
		values, ok := expected.([]any)
		if !ok {
			return false, fmt.Errorf("in requires a value list")
		}
		for _, value := range values {
			equal, _ := compare(actual, "==", value)
			if equal {
				return true, nil
			}
		}
		return false, nil
	}
	if op == "==" || op == "!=" {
		equal := valuesEqual(actual, expected)
		if op == "!=" {
			equal = !equal
		}
		return equal, nil
	}
	as, aok := scalarString(actual)
	es, eok := scalarString(expected)
	if !aok || !eok {
		return false, fmt.Errorf("operator %s requires scalar values", op)
	}
	switch op {
	case "contains":
		return strings.Contains(as, es), nil
	case "starts_with":
		return strings.HasPrefix(as, es), nil
	case "ends_with":
		return strings.HasSuffix(as, es), nil
	case ">", ">=", "<", "<=":
		_, aStr := actual.(string)
		_, eStr := expected.(string)
		order := compareOrder(as, aStr, es, eStr, numeric.Parse(es))
		return matchOrder(order, op), nil
	default:
		return false, fmt.Errorf("unsupported operator %q", op)
	}
}

func valuesEqual(a, b any) bool {
	as, aok := scalarString(a)
	bs, bok := scalarString(b)
	if !aok || !bok {
		return reflect.DeepEqual(a, b)
	}
	if as == bs {
		return true
	}
	// Quoted strings such as account identifiers preserve leading zeroes.
	_, aString := a.(string)
	_, bString := b.(string)
	if aString || bString {
		return false
	}
	left, right := numeric.Parse(as), numeric.Parse(bs)
	return left.Valid() && right.Valid() && left.Compare(right) == 0
}

func scalarString(v any) (string, bool) {
	switch value := v.(type) {
	case string:
		return value, true
	case bool:
		return strconv.FormatBool(value), true
	case json.Number:
		return value.String(), true
	case int:
		return strconv.Itoa(value), true
	case int64:
		return strconv.FormatInt(value, 10), true
	case int32:
		return strconv.FormatInt(int64(value), 10), true
	case int16:
		return strconv.FormatInt(int64(value), 10), true
	case int8:
		return strconv.FormatInt(int64(value), 10), true
	case uint:
		return strconv.FormatUint(uint64(value), 10), true
	case uint64:
		return strconv.FormatUint(value, 10), true
	case uint32:
		return strconv.FormatUint(uint64(value), 10), true
	case uint16:
		return strconv.FormatUint(uint64(value), 10), true
	case uint8:
		return strconv.FormatUint(uint64(value), 10), true
	case float32:
		return strconv.FormatFloat(float64(value), 'f', -1, 32), true
	case float64:
		return strconv.FormatFloat(value, 'f', -1, 64), true
	case fmt.Stringer:
		return value.String(), true
	default:
		return "", false
	}
}
