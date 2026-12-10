package canonical

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// utf8JSON reports whether data is in the encoding of JSON that section 1
// states: UTF-8 (RFC 8259, section 8.1), without a byte order mark.
// encoding/json reads an invalid byte as U+FFFD rather than refuse it.
func utf8JSON(data []byte) bool {
	return utf8.Valid(data) && !bytes.HasPrefix(data, []byte("\xef\xbb\xbf"))
}

// maxInteger is 2^53 - 1, the largest magnitude of an integer in I-JSON
// (section 1).
const maxInteger = 1<<53 - 1

// ErrNumber is the error of a number that I-JSON does not hold: an integer of
// a magnitude beyond 2^53 - 1, or another number that no double holds as it
// is written.
var ErrNumber = errors.New("a number that I-JSON does not hold")

// ReadIJSON reads JSON text that must be I-JSON (section 1, RFC 7493), as a
// bundle's JWS header, manifest and catalog file must, and returns its
// canonical JSON. It refuses text that is not UTF-8, or that starts with a
// byte order mark; a member name twice in an object, at any depth; a string
// with a lone surrogate or a noncharacter; and a number that a double does not
// hold as it is written. It reads a number by its exact value, whatever its
// spelling: 4.2e1 and 42.0 are the integer 42, which the canonical JSON writes
// 42, and 9007199254740992, 9.007199254740992e15 and -9007199254740992.0 are
// all integers beyond 2^53 - 1.
func ReadIJSON(data []byte) ([]byte, error) {
	if !utf8JSON(data) {
		return nil, errors.New("JSON is UTF-8, without a byte order mark")
	}
	v, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if err := checkIJSON(v); err != nil {
		return nil, err
	}
	// Encode refuses a member name twice and a lone surrogate.
	return Encode(v)
}

// checkIJSON checks the numbers and the strings of a value that
// Parse returned, at every depth.
func checkIJSON(v any) error {
	switch v := v.(type) {
	case Number:
		return checkNumber(v)
	case String:
		return checkString(v)
	case []any:
		for _, item := range v {
			if err := checkIJSON(item); err != nil {
				return err
			}
		}
	case Object:
		for _, m := range v {
			if err := checkString(m.Name); err != nil {
				return err
			}
			if err := checkIJSON(m.Value); err != nil {
				return err
			}
		}
	}
	return nil
}

// checkString refuses a noncharacter, which I-JSON's strings never hold (RFC
// 7493, section 2.1). String writes a lone surrogate as U+FFFD, which is not
// one: Encode refuses it.
func checkString(s String) error {
	for _, r := range s.String() {
		if r >= 0xFDD0 && r <= 0xFDEF || r&0xFFFE == 0xFFFE {
			return fmt.Errorf("the noncharacter %U", r)
		}
	}
	return nil
}

// checkNumber checks that a double holds a number as it is written, by the
// number's exact value: an integer has a magnitude of at most 2^53 - 1, and
// any other number is the value of the shortest form of its double, so that
// 0.1 passes, while 0.10000000000000001 and 1e-400 do not.
func checkNumber(n Number) error {
	neg, digits, exp := exactDecimal(string(n))
	if exp >= 0 {
		// At most 16 digits, which ParseUint always reads: 2^53 - 1 has 16.
		if int64(len(digits))+exp <= 16 {
			if v, _ := strconv.ParseUint("0"+digits+strings.Repeat("0", int(exp)), 10, 64); v <= maxInteger {
				return nil
			}
		}
		return fmt.Errorf("%w: %s is an integer of a magnitude beyond 2^53 - 1", ErrNumber, n)
	}
	if f, err := strconv.ParseFloat(string(n), 64); err == nil {
		if fneg, fdigits, fexp := exactDecimal(strconv.FormatFloat(f, 'g', -1, 64)); fneg == neg && fdigits == digits && fexp == exp {
			return nil
		}
	}
	return fmt.Errorf("%w: no double holds %s as it is written", ErrNumber, n)
}

// exactDecimal returns the exact value of a number that RFC 8259's grammar
// writes, as its sign, its digits without leading or trailing zeros, and the
// power of ten that multiplies them: -4.20e1 is true, "42" and 0, and 1.5 is
// false, "15" and -1. Zero has no sign, no digits and the power 0. A power
// beyond 2^40 either way, which no text of a bundle's size could bring back
// within reach, counts as 2^40.
func exactDecimal(text string) (neg bool, digits string, exp int64) {
	neg = strings.HasPrefix(text, "-")
	mantissa := strings.TrimPrefix(text, "-")
	if i := strings.IndexAny(mantissa, "eE"); i >= 0 {
		// ParseInt takes the exponent's sign, and gives the largest
		// magnitude of its sign for one out of range.
		exp, _ = strconv.ParseInt(mantissa[i+1:], 10, 64)
		exp = max(min(exp, 1<<40), -1<<40)
		mantissa = mantissa[:i]
	}
	whole, fraction, _ := strings.Cut(mantissa, ".")
	all := strings.TrimLeft(whole+fraction, "0")
	digits = strings.TrimRight(all, "0")
	if digits == "" {
		return false, "", 0
	}
	return neg, digits, exp - int64(len(fraction)) + int64(len(all)-len(digits))
}
