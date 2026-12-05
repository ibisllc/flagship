package catime

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"reflect"
	"strconv"
	"unicode/utf8"
)

// JSON values as serde_json::Value sees them: numbers stay json.Number so an integer literal and a float literal
// differ the way serde's as_u64 / as_f64 tell them apart.

const maxSafeInteger = 1<<53 - 1

func parseJSON(b []byte) (any, bool) {
	if !utf8.Valid(b) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return v, true
}

func get(v any, k string) (any, bool) {
	o, ok := v.(map[string]any)
	if !ok {
		return nil, false
	}
	x, ok := o[k]
	return x, ok
}

func strOf(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok
}

func strField(v any, k string) (string, bool) {
	x, ok := get(v, k)
	if !ok {
		return "", false
	}
	return strOf(x)
}

func isNumber(v any) bool {
	_, ok := v.(json.Number)
	return ok
}

func isArray(v any) bool {
	_, ok := v.([]any)
	return ok
}

func isObject(v any) bool {
	_, ok := v.(map[string]any)
	return ok
}

func arrField(v any, k string) ([]any, bool) {
	x, ok := get(v, k)
	if !ok {
		return nil, false
	}
	a, ok := x.([]any)
	return a, ok
}

func isIntLiteral(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// asU64 is serde's as_u64: a non-negative integer literal that fits u64 (serde parses "-0" and overflow as floats).
func asU64(v any) (uint64, bool) {
	n, ok := v.(json.Number)
	if !ok || !isIntLiteral(string(n)) {
		return 0, false
	}
	u, err := strconv.ParseUint(string(n), 10, 64)
	return u, err == nil
}

func u64Field(v any, k string) (uint64, bool) {
	x, ok := get(v, k)
	if !ok {
		return 0, false
	}
	return asU64(x)
}

// safeUint is a whole number in [0, 2^53-1], written as an integer or a float.
func safeUint(v any, present bool) (uint64, bool) {
	if !present {
		return 0, false
	}
	if u, ok := asU64(v); ok {
		return u, u <= maxSafeInteger
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := strconv.ParseFloat(string(n), 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return 0, false
	}
	if f != math.Trunc(f) || f < 0 || f > maxSafeInteger {
		return 0, false
	}
	return uint64(f), true
}

func sameValue(a any, aok bool, b any, bok bool) bool {
	return aok == bok && (!aok || reflect.DeepEqual(a, b))
}
