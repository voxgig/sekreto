// Package jstext reads text as JavaScript reads it. The plugins' reader of
// an expiry and the port's own tool share it.
package jstext

import (
	"math"
	"math/big"
	"strconv"
	"strings"
)

// U+FEFF is white space in JavaScript, and U+0085 is not.
func isspace(char rune) bool {
	switch {
	case '\t' <= char && char <= '\r', 0x2000 <= char && char <= 0x200A:
		return true
	}

	switch char {
	case ' ', 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF:
		return true
	}

	return false
}

func PastSpace(text string) string {
	return strings.TrimLeftFunc(text, isspace)
}

// Number is Number(text): NaN where the text is no number.
func Number(text string) float64 {
	literal := strings.TrimFunc(text, isspace)
	if "" == literal {
		return 0
	}

	if 2 < len(literal) && '0' == literal[0] {
		switch literal[1] {
		case 'x', 'X':
			return radixed(literal[2:], 16)
		case 'o', 'O':
			return radixed(literal[2:], 8)
		case 'b', 'B':
			return radixed(literal[2:], 2)
		}
	}

	sign := 1.0
	switch literal[0] {
	case '-':
		sign = -1
		literal = literal[1:]
	case '+':
		literal = literal[1:]
	}

	if "Infinity" == literal {
		return math.Inf(int(sign))
	}

	value, ok := decimal(literal)
	if !ok {
		return math.NaN()
	}

	return sign * value
}

func radixed(digits string, radix int) float64 {
	for at := 0; at < len(digits); at++ {
		if radix <= digitof(digits[at]) {
			return math.NaN()
		}
	}

	kept := strings.TrimLeft(digits, "0")
	if "" == kept {
		return 0
	}

	// A run this long is past a float in any radix.
	if 1100 < len(kept) {
		return math.Inf(1)
	}

	whole, _ := new(big.Int).SetString(kept, radix)
	value, _ := new(big.Float).SetInt(whole).Float64()
	return value
}

func digitof(char byte) int {
	switch {
	case '0' <= char && char <= '9':
		return int(char - '0')
	case 'a' <= char && char <= 'f':
		return int(char-'a') + 10
	case 'A' <= char && char <= 'F':
		return int(char-'A') + 10
	}

	return 16
}

func digitrun(text string, from int) int {
	at := from
	for at < len(text) && '0' <= text[at] && text[at] <= '9' {
		at++
	}

	return at
}

func decimal(literal string) (float64, bool) {
	at := digitrun(literal, 0)
	whole, part := literal[:at], ""

	if at < len(literal) && '.' == literal[at] {
		end := digitrun(literal, at+1)
		part = literal[at+1 : end]
		at = end
	}

	if "" == whole+part {
		return 0, false
	}

	exponent := 0
	if at < len(literal) && ('e' == literal[at] || 'E' == literal[at]) {
		from := at + 1
		negative := from < len(literal) && '-' == literal[from]
		if from < len(literal) && ('+' == literal[from] || '-' == literal[from]) {
			from++
		}

		at = digitrun(literal, from)
		if at == from {
			return 0, false
		}

		// An exponent this long is past a float's range, whatever it holds.
		exponent = 999999999
		if power := strings.TrimLeft(literal[from:at], "0"); len(power) <= 9 {
			exponent, _ = strconv.Atoi("0" + power)
		}
		if negative {
			exponent = -exponent
		}
	}

	if at != len(literal) {
		return 0, false
	}

	return scaled(whole, part, exponent), true
}

// ParseFloat loses count of the digits past those it keeps, so it is
// handed a run it keeps whole: a digit, a point, the digits that can move
// the rounding and a power of ten. One last digit stands for the rest.
func scaled(whole, part string, exponent int) float64 {
	digits := whole + part
	mantissa := strings.TrimLeft(digits, "0")
	if "" == mantissa {
		return 0
	}

	lead := exponent + len(whole) - (len(digits) - len(mantissa)) - 1
	if 400 < lead {
		return math.Inf(1)
	}
	if lead < -400 {
		return 0
	}

	rest := mantissa[1:]
	if 800 < len(rest) {
		sticky := "0"
		if "" != strings.Trim(rest[800:], "0") {
			sticky = "1"
		}
		rest = rest[:800] + sticky
	}

	// Past a float's range the error is set and the value is the answer.
	value, _ := strconv.ParseFloat(mantissa[:1]+"."+rest+"e"+strconv.Itoa(lead), 64)
	return value
}
