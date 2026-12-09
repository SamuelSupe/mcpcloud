package numeric

import (
	"math/rand/v2"
	"strconv"
	"testing"
)

func genNumericStrings(rng *rand.Rand, n int) []string {
	edge := []string{
		"", "0", "-0", "+0", "0.0", "-0.0", "007", "7", "10", "2", "1a",
		"1_000", "0x1p4", "0X1.fp3", "NaN", "nan", "Inf", "-Inf", "+Infinity",
		"1e308", "-1e308", "1e309", "1e-325", "0e999999999", "-0e-999999999",
		"9007199254740992", "9007199254740993", "18446744073709551615",
		".5", "5.", ".", "+", "-", "1e", "1e+", "1e-", " 1", "1 ",
	}
	alphabet := "0123456789.+-eE_xXpPaAbB \t"
	out := make([]string, 0, len(edge)+n)
	out = append(out, edge...)
	for range n {
		switch rng.IntN(4) {
		case 0:
			out = append(out, strconv.FormatInt(rng.Int64N(200000)-100000, 10))
		case 1:
			out = append(out, strconv.FormatFloat((rng.Float64()-0.5)*1e6, 'g', -1, 64))
		case 2:
			l := rng.IntN(12)
			b := make([]byte, l)
			for i := range b {
				b[i] = alphabet[rng.IntN(len(alphabet))]
			}
			out = append(out, string(b))
		default:
			out = append(out, strconv.FormatUint(rng.Uint64(), 10))
		}
	}
	return out
}

// Property 1: k.Valid() <=> k.Rat() returns err == nil, rejecting non-decimal extensions
// like underscores ("1_000") and hex floats ("0x1p4") that caused Parse/Rat divergence.
func TestPropertyValidIffRatSucceeds(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	samples := genNumericStrings(rng, 2000)
	for _, s := range samples {
		k := Parse(s)
		r, err := k.Rat()
		if k.Valid() != (err == nil) {
			t.Fatalf("Valid/Rat divergence on %q: Valid()=%v, Rat()=(%v, %v)", s, k.Valid(), r, err)
		}
		if k.Valid() {
			if _, jerr := JSON(r); jerr != nil {
				t.Fatalf("JSON(Rat(%q)) failed despite Valid(): %v", s, jerr)
			}
		}
	}
	// Explicit regression checks for Go ParseFloat extensions.
	for _, bad := range []string{"1_000", "1_0.5", "0x1p4", "0X10p-2", "0x1.fp3"} {
		if k := Parse(bad); k.Valid() {
			t.Fatalf("Parse(%q) unexpectedly Valid()", bad)
		}
	}
}

// Property 2: numeric.Key.Compare forms a strict total preorder (reflexive, antisymmetric,
// transitive, with all valid numbers strictly preceding all non-numeric strings).
func TestPropertyCompareTotalOrder(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 99))
	samples := genNumericStrings(rng, 250)
	keys := make([]Key, len(samples))
	for i, s := range samples {
		keys[i] = Parse(s)
	}
	for i, a := range keys {
		if a.Compare(a) != 0 {
			t.Fatalf("reflexivity failed for %q", a.Text())
		}
		for j := i + 1; j < len(keys); j++ {
			b := keys[j]
			ab := a.Compare(b)
			ba := b.Compare(a)
			if ab != -ba {
				t.Fatalf("antisymmetry failed for (%q, %q): ab=%d ba=%d", a.Text(), b.Text(), ab, ba)
			}
			if a.Valid() && !b.Valid() && ab >= 0 {
				t.Fatalf("numeric-before-text failed for (%q, %q): %d", a.Text(), b.Text(), ab)
			}
		}
	}
	for range 5000 {
		a := keys[rng.IntN(len(keys))]
		b := keys[rng.IntN(len(keys))]
		c := keys[rng.IntN(len(keys))]
		if a.Compare(b) <= 0 && b.Compare(c) <= 0 && a.Compare(c) > 0 {
			t.Fatalf("transitivity failed for (%q, %q, %q)", a.Text(), b.Text(), c.Text())
		}
	}
}

func TestPropertyFromIntAndUintMatchParse(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 13))
	for range 1000 {
		iv := int64(rng.Uint64())
		if FromInt64(iv).Compare(Parse(strconv.FormatInt(iv, 10))) != 0 {
			t.Fatalf("FromInt64(%d) mismatch", iv)
		}
		uv := rng.Uint64()
		if FromUint64(uv).Compare(Parse(strconv.FormatUint(uv, 10))) != 0 {
			t.Fatalf("FromUint64(%d) mismatch", uv)
		}
	}
}
