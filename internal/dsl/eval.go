package dsl

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"
	"strings"

	"mcpcloud/internal/numeric"
)

func ValueAt(row map[string]any, path string) (any, bool) {
	if value, ok := row[path]; ok {
		return value, true
	}
	parts := splitPath(path)
	if len(parts) == 0 {
		return nil, false
	}
	var current any = row
	for _, part := range parts {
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

func splitPath(path string) []string {
	var parts []string
	for path != "" {
		end := strings.IndexAny(path, ".[")
		if end < 0 {
			return append(parts, path)
		}
		if end == 0 {
			return nil
		}
		parts = append(parts, path[:end])
		path = path[end:]
		for strings.HasPrefix(path, "[") {
			end = strings.IndexByte(path, ']')
			if end < 3 || (path[1] != '"' && path[1] != '\'') || path[end-1] != path[1] {
				return nil
			}
			parts = append(parts, path[2:end-1])
			path = path[end+1:]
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
	}
	order := strings.Compare(as, es)
	left, right := numeric.Parse(as), numeric.Parse(es)
	if left.Valid() && right.Valid() {
		order = left.Compare(right)
	}
	switch op {
	case ">":
		return order > 0, nil
	case ">=":
		return order >= 0, nil
	case "<":
		return order < 0, nil
	case "<=":
		return order <= 0, nil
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
	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return fmt.Sprint(value), true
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
