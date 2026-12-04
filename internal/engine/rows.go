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

	"mcpcloud/internal/dsl"
	"mcpcloud/internal/model"
	"mcpcloud/internal/numeric"
	"mcpcloud/internal/provider"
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

func aggregateRows(rows []map[string]any, aggregates []dsl.Aggregate, groupBy []string) ([]map[string]any, error) {
	type accumulator struct {
		row   map[string]any
		count map[string]int
	}
	groups := map[string]*accumulator{}
	var ordered []*accumulator
	values := make([]any, len(groupBy))
	for _, row := range rows {
		key := ""
		if len(groupBy) > 0 {
			for i, field := range groupBy {
				values[i], _ = dsl.ValueAt(row, field)
				switch v := values[i].(type) {
				case json.Number, float32, float64:
					number, err := numeric.Canonical(fmt.Sprint(v))
					if err != nil {
						return nil, &provider.Error{Code: "invalid_provider_response", Message: "numeric group key exceeds the finite number range"}
					}
					values[i] = number
				}
			}
			encoded, err := json.Marshal(values)
			if err != nil {
				return nil, &provider.Error{Code: "invalid_provider_response", Message: "group key cannot be represented as JSON"}
			}
			key = string(encoded)
		}
		acc := groups[key]
		if acc == nil {
			acc = &accumulator{row: map[string]any{}, count: map[string]int{}}
			for i, field := range groupBy {
				acc.row[field] = values[i]
			}
			groups[key] = acc
			ordered = append(ordered, acc)
		}
		for _, agg := range aggregates {
			if agg.Function == "count" {
				if agg.Field == "*" {
					acc.count[agg.Alias]++
				} else if v, ok := dsl.ValueAt(row, agg.Field); ok && v != nil {
					acc.count[agg.Alias]++
				}
				acc.row[agg.Alias] = acc.count[agg.Alias]
				continue
			}
			value, ok := dsl.ValueAt(row, agg.Field)
			if !ok {
				continue
			}
			n, err := numeric.Parse(fmt.Sprint(value)).Rat()
			if errors.Is(err, strconv.ErrSyntax) {
				continue
			}
			if err != nil {
				return nil, &provider.Error{Code: "invalid_provider_response", Message: "aggregate input exceeds the finite number range"}
			}
			current, _ := acc.row[agg.Alias].(*big.Rat)
			switch agg.Function {
			case "sum", "avg":
				if current == nil {
					acc.row[agg.Alias] = n
				} else {
					current.Add(current, n)
				}
				if agg.Function == "avg" {
					acc.count[agg.Alias]++
				}
			case "min":
				if current == nil || n.Cmp(current) < 0 {
					acc.row[agg.Alias] = n
				}
			case "max":
				if current == nil || n.Cmp(current) > 0 {
					acc.row[agg.Alias] = n
				}
			}
		}
	}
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
	}
	result := make([]map[string]any, 0, len(groups))
	for _, acc := range ordered {
		for _, agg := range aggregates {
			n, ok := acc.row[agg.Alias].(*big.Rat)
			if !ok {
				continue
			}
			if agg.Function == "avg" {
				n.Quo(n, big.NewRat(int64(acc.count[agg.Alias]), 1))
			}
			value, err := numeric.JSON(n)
			if err != nil {
				return nil, &provider.Error{Code: "invalid_provider_response", Message: "aggregate result exceeds the finite number range"}
			}
			acc.row[agg.Alias] = value
		}
		result = append(result, acc.row)
	}
	return result, nil
}

func sortRows(rows []map[string]any, fields []dsl.SortField) {
	if len(fields) == 0 || len(rows) < 2 {
		return
	}
	type keyedRow struct {
		row     map[string]any
		primary numeric.Key
	}
	keyFor := func(row map[string]any, field string) numeric.Key {
		v, _ := dsl.ValueAt(row, field)
		return numeric.Parse(fmt.Sprint(v))
	}
	keyed := make([]keyedRow, len(rows))
	for i, row := range rows {
		keyed[i] = keyedRow{row, keyFor(row, fields[0].Field)}
	}
	slices.SortStableFunc(keyed, func(a, b keyedRow) int {
		order := a.primary.Compare(b.primary)
		for i, field := range fields {
			if i > 0 {
				order = keyFor(a.row, field.Field).Compare(keyFor(b.row, field.Field))
			}
			if order != 0 {
				if field.Direction == "desc" {
					return -order
				}
				return order
			}
		}
		return 0
	})
	for i, r := range keyed {
		rows[i] = r.row
	}
}

func projectRows(rows []map[string]any, fields []string) []map[string]any {
	if len(fields) == 0 {
		return rows
	}
	result := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		projected := map[string]any{}
		for _, field := range fields {
			if value, ok := dsl.ValueAt(row, field); ok {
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
