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
type Key struct {
	text   string
	approx float64
	err    error
}

func Parse(text string) Key {
	k := Key{text: text}
	if text == "" {
		k.err = strconv.ErrSyntax
		return k
	}
	switch text[0] {
	case '+', '-', '.', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'i', 'I', 'n', 'N':
	default:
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

// ParseFloat also returns zero on underflow. Check just the significand,
// without expanding a provider-supplied exponent.
func zeroMantissa(text string) bool {
	m := strings.TrimLeft(text, "+-")
	exponents := "Ee"
	if strings.HasPrefix(m, "0x") || strings.HasPrefix(m, "0X") {
		m = m[2:]
		exponents = "Pp"
	}
	if i := strings.IndexAny(m, exponents); i >= 0 {
		m = m[:i]
	}
	return strings.Trim(m, "0._") == ""
}

func (k Key) Valid() bool { return k.err == nil }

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
