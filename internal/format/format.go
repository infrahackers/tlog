// Package format has the small ways of writing numbers and values that the browser and the printed output share.
package format

import (
	"strconv"
	"strings"
)

// Comma writes a number with a comma between each three digits: 1,234,567.
func Comma(n int) string {
	if n < 0 {
		return "-" + Comma(-n)
	}
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// Plural writes a number with its word: 1 value, 2 values, 3 addresses.
func Plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	if strings.HasSuffix(word, "ss") {
		return Comma(n) + " " + word + "es"
	}
	return Comma(n) + " " + word + "s"
}

// OrDash is the value, or - when there's none.
func OrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
