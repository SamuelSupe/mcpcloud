// Package numeric compares and aggregates finite numbers as written in normalized rows.
package numeric

import (
	"cmp"
	"encoding/json"
	"math"
	"math/big"
	"strconv"
	"strings"
)

// Key keeps the original spelling to distinguish values that round to the same float64.
// Invariant: k.Valid() holds iff k represents a standard finite decimal number and k.Rat() succeeds.
type Key struct {
	text   string
	approx float64
	err    error
}

// isStrictDecimal reports whether text follows standard JSON/decimal finite number syntax:
// [+-]?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?
// This rejects Go ParseFloat extensions such as underscores ("1_000") and hex floats ("0x1p4")
// which big.Rat.SetString cannot parse, preserving Valid() <=> Rat() == nil.
func isStrictDecimal(text string) bool {
	n := len(text)
	i := 0
	if i < n && (text[i] == '+' || text[i] == '-') {
		i++
	}
	intDigits := 0
	for i < n && text[i] >= '0' && text[i] <= '9' {
		intDigits++
		i++
	}
	fracDigits := 0
	if i < n && text[i] == '.' {
		i++
		for i < n && text[i] >= '0' && text[i] <= '9' {
			fracDigits++
			i++
		}
	}
	if intDigits == 0 && fracDigits == 0 {
		return false
	}
	if i < n && (text[i] == 'e' || text[i] == 'E') {
		i++
		if i < n && (text[i] == '+' || text[i] == '-') {
			i++
		}
		expDigits := 0
		for i < n && text[i] >= '0' && text[i] <= '9' {
			expDigits++
			i++
		}
		if expDigits == 0 {
			return false
		}
	}
	return i == n
}

// isSpecialFloat detects Inf/NaN spellings so aggregation still reports ErrRange
// (invalid_provider_response) rather than silently ignoring them as syntax errors.
func isSpecialFloat(text string) bool {
	s := strings.TrimLeft(text, "+-")
	return strings.EqualFold(s, "nan") || strings.EqualFold(s, "inf") || strings.EqualFold(s, "infinity")
}

func Parse(text string) Key {
	k := Key{text: text}
	if text == "" {
		k.err = strconv.ErrSyntax
		return k
	}
	if isSpecialFloat(text) {
		k.err = strconv.ErrRange
		return k
	}
	if !isStrictDecimal(text) {
		k.err = strconv.ErrSyntax
		return k
	}
	f, err := strconv.ParseFloat(text, 64)
	if err != nil {
		k.err = err.(*strconv.NumError).Err
	} else if math.IsNaN(f) || math.IsInf(f, 0) {
		k.err = strconv.ErrRange
	} else if f == 0 && !zeroMantissa(text) {
		k.err = strconv.ErrRange
	}
	k.approx = f
	return k
}

// FromInt64 creates a Key directly from an int64 without intermediate float parsing.
func FromInt64(v int64) Key {
	return Key{text: strconv.FormatInt(v, 10), approx: float64(v)}
}

// FromUint64 creates a Key directly from a uint64 without intermediate float parsing.
func FromUint64(v uint64) Key {
	return Key{text: strconv.FormatUint(v, 10), approx: float64(v)}
}

// FromFloat64 creates a Key directly from a float64 without fmt.Sprint.
func FromFloat64(v float64) Key {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return Key{text: strconv.FormatFloat(v, 'g', -1, 64), approx: v, err: strconv.ErrRange}
	}
	return Key{text: strconv.FormatFloat(v, 'g', -1, 64), approx: v}
}

// ParseFloat also returns zero on underflow. Check just the significand,
// without expanding a provider-supplied exponent.
func zeroMantissa(text string) bool {
	m := strings.TrimLeft(text, "+-")
	if i := strings.IndexAny(m, "Ee"); i >= 0 {
		m = m[:i]
	}
	for i := 0; i < len(m); i++ {
		if m[i] != '0' && m[i] != '.' {
			return false
		}
	}
	return true
}

func (k Key) Valid() bool { return k.err == nil }
func (k Key) Err() error  { return k.err }
func (k Key) Text() string {
	return k.text
}

func (k Key) Rat() (*big.Rat, error) {
	if k.err != nil {
		return nil, k.err
	}
	if k.approx == 0 {
		return new(big.Rat), nil
	}
	v, ok := new(big.Rat).SetString(k.text)
	if !ok {
		return nil, strconv.ErrRange
	}
	return v, nil
}

// Compare orders numbers before other text. Most comparisons finish using the
// monotonic float approximation; only ties between different spellings need exact arithmetic.
func (k Key) Compare(other Key) int {
	switch {
	case k.Valid() && other.Valid():
		order := cmp.Compare(k.approx, other.approx)
		if order != 0 || k.text == other.text || k.approx == 0 {
			return order
		}
		a, errA := k.Rat()
		b, errB := other.Rat()
		if errA == nil && errB == nil {
			return a.Cmp(b)
		}
		return order
	case k.Valid():
		return -1
	case other.Valid():
		return 1
	default:
		return strings.Compare(k.text, other.text)
	}
}

// JSON returns exact decimal results where possible. Repeating means use the
// nearest float64 so they keep the existing wire precision.
func JSON(n *big.Rat) (json.Number, error) {
	f, _ := n.Float64()
	if math.IsInf(f, 0) || f == 0 && n.Sign() != 0 {
		return "", strconv.ErrRange
	}
	digits, terminates := n.FloatPrec()
	if terminates {
		return json.Number(n.FloatString(digits)), nil
	}
	return json.Number(strconv.FormatFloat(f, 'g', -1, 64)), nil
}

func Canonical(text string) (json.Number, error) {
	n, err := Parse(text).Rat()
	if err != nil {
		return "", err
	}
	return JSON(n)
}
