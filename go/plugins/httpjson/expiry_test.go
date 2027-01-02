package httpjson

import (
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Each row is a text and the seconds from now to its renew time in the
// canonical: never, a count, or 1e30 for a time past any process.
var expiries = []struct{ label, text, lead string }{
	{"plain", "3600", "3540"},
	{"spaces", " 3600 ", "3540"},
	{"tabnl", "\t3600\n", "3540"},
	{"lead-nbsp", "\u00a03600", "3540"},
	{"trail-ideosp", "3600\u3000", "3540"},
	{"lead-feff", "\ufeff3600", "3540"},
	{"lead-ls", "\u20283600", "3540"},
	{"lead-nel", "\u00853600", "never"},
	{"trail-nel", "3600\u0085", "never"},
	{"lead-zwsp", "\u200b3600", "never"},
	{"hex", "0x10", "1"},
	{"hex-upper", "0X1F4", "440"},
	{"hex-spaces", " 0x1F4 ", "440"},
	{"octal", "0o1750", "940"},
	{"binary", "0b1111101000", "940"},
	{"hex-neg", "-0x10", "never"},
	{"hex-plus", "+0x10", "never"},
	{"hex-empty", "0x", "never"},
	{"hex-float", "0x1p10", "never"},
	{"octal-bad", "0o8", "never"},
	{"binary-bad", "0b2", "never"},
	{"exp", "1e3", "940"},
	{"exp-upper", "1E3", "940"},
	{"exp-plus", "1e+3", "940"},
	{"exp-neg", "1e-3", "1"},
	{"exp-empty", "1e", "never"},
	{"exp-only", "e3", "never"},
	{"point-lead", ".5e4", "4940"},
	{"point-trail", "5000.", "4940"},
	{"point-trail-exp", "5.e3", "4940"},
	{"point-only", ".", "never"},
	{"half", "0.5", "1"},
	{"plus", "+3600", "3540"},
	{"minus", "-3600", "never"},
	{"plus-only", "+", "never"},
	{"plus-space", "+ 3600", "never"},
	{"two-signs", "--3600", "never"},
	{"infinity", "Infinity", "never"},
	{"plus-infinity", "+Infinity", "never"},
	{"minus-infinity", "-Infinity", "never"},
	{"infinity-lower", "infinity", "never"},
	{"inf", "inf", "never"},
	{"nan-lower", "nan", "never"},
	{"nan", "NaN", "never"},
	{"underscore", "1_000", "never"},
	{"suffix-d", "1000d", "never"},
	{"suffix-f", "1000f", "never"},
	{"suffix-n", "1000n", "never"},
	{"suffix-l", "1000L", "never"},
	{"arabic-digits", "\u0661\u0660\u0660\u0660", "never"},
	{"fullwidth-digits", "\uff11\uff10\uff10\uff10", "never"},
	{"empty", "", "never"},
	{"blank", "   ", "never"},
	{"comma-group", "1,000", "never"},
	{"comma-point", "1000,5", "never"},
	{"trailing-text", "3600abc", "never"},
	{"inner-space", "36 00", "never"},
	{"huge-exp", "1e400", "never"},
	{"big", "1e30", "1e30"},
	{"big-digits", "1000000000000000000000000000000", "1e30"},
	{"lead-zeros", "00500", "440"},
	{"zero", "0", "never"},
	{"neg-zero", "-0", "never"},
	{"true-text", "true", "never"},
	{"null-text", "null", "never"},
}

func leadof(value any) string {
	at := Expiry(value)
	if at.IsZero() {
		return "never"
	}

	ahead := time.Until(at).Seconds()
	if !(0 < ahead) {
		return "past"
	}
	if 1e9 <= ahead {
		return "1e30"
	}

	return strconv.Itoa(int(math.Round(ahead)))
}

func TestAnExpiryIsReadAsNumberReadsIt(t *testing.T) {
	for _, row := range expiries {
		if got := leadof(row.text); row.lead != got {
			t.Errorf("%s: %s, not %s", row.label, row.lead, got)
		}
	}

	numbers := []struct {
		label string
		value float64
		lead  string
	}{
		{"num-3600", 3600, "3540"}, {"num-1.5", 1.5, "1"}, {"num-1e30", 1e30, "1e30"},
		{"num-0", 0, "never"}, {"num-neg", -5, "never"}, {"num-inf", math.Inf(1), "never"},
		{"num-neginf", math.Inf(-1), "never"}, {"num-nan", math.NaN(), "never"},
		{"num-least", math.SmallestNonzeroFloat64, "1"},
		{"num-int64", math.MaxInt64, "1e30"}, {"num-past-int64", 9.3e18, "1e30"},
		{"num-negzero", math.Copysign(0, -1), "never"},
	}
	for _, row := range numbers {
		if got := leadof(row.value); row.lead != got {
			t.Errorf("%s: %s, not %s", row.label, row.lead, got)
		}
	}

	nines := strings.Repeat("9", 1000)
	zeros := strings.Repeat("0", 1000)
	long := []struct{ label, text, lead string }{
		{"a thousand digits", nines, "never"},
		{"a thousand digits below zero", "-" + nines, "never"},
		{"a thousand hex digits", "0x" + strings.Repeat("f", 1000), "never"},
		{"256 hex digits", "0x" + strings.Repeat("f", 256), "never"},
		{"an exponent of a thousand digits", "1e" + nines, "never"},
		{"an exponent of a thousand digits below zero", "1e-" + nines, "never"},
		{"a thousand zeros after the point", "0." + zeros + "36e1004", "3540"},
		{"a thousand zeros before it", "36" + zeros + "e-998", "3540"},
		{"a byte that is not UTF-8", "3600\xff", "never"},
		{"past the largest float", "1.7976931348623159e308", "never"},
	}
	for _, row := range long {
		if got := leadof(row.text); row.lead != got {
			t.Errorf("%s: %s, not %s", row.label, row.lead, got)
		}
	}

	// In milliseconds these are past a float in the canonical, which is
	// never there.
	for _, value := range []any{"1.7976931348623157e308", "0x" + strings.Repeat("f", 255), math.MaxFloat64} {
		if got := leadof(value); "1e30" != got && "never" != got {
			t.Errorf("a lifetime near the largest float: %s", got)
		}
	}
}
