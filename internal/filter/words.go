package filter

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Split splits a filter into words as a shell does: spaces separate words, '...' keeps everything as it is, "..."
// too except for \" and \\, and a \ outside quotes keeps the next character.
func Split(text string) ([]string, error) {
	var words []string
	var word strings.Builder
	inWord := false
	runes := []rune(text)
	for i := 0; i < len(runes); i++ {
		c := runes[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n':
			if inWord {
				words = append(words, word.String())
				word.Reset()
				inWord = false
			}
		case c == '\'':
			inWord = true
			end := indexRune(runes, i+1, '\'')
			if end < 0 {
				return nil, errorf("no closing quotation: close the quote")
			}
			word.WriteString(string(runes[i+1 : end]))
			i = end
		case c == '"':
			inWord = true
			i++
			for ; i < len(runes) && runes[i] != '"'; i++ {
				if runes[i] == '\\' && i+1 < len(runes) && (runes[i+1] == '"' || runes[i+1] == '\\') {
					i++
				}
				word.WriteRune(runes[i])
			}
			if i >= len(runes) {
				return nil, errorf("no closing quotation: close the quote")
			}
		case c == '\\':
			inWord = true
			if i+1 < len(runes) {
				i++
				word.WriteRune(runes[i])
			}
		default:
			inWord = true
			word.WriteRune(c)
		}
	}
	if inWord {
		words = append(words, word.String())
	}
	return words, nil
}

func indexRune(runes []rune, from int, r rune) int {
	for i := from; i < len(runes); i++ {
		if runes[i] == r {
			return i
		}
	}
	return -1
}

var plain = regexp.MustCompile(`^[\pL\pN_@%+=:,./-]+$`)

// Quote quotes a word so that Split gives it back, only when it needs it.
func Quote(word string) string {
	if plain.MatchString(word) {
		return word
	}
	return "'" + strings.ReplaceAll(word, "'", `'"'"'`) + "'"
}

// Join joins words into a filter text that Split gives back.
func Join(words []string) string {
	quoted := make([]string, len(words))
	for i, word := range words {
		quoted[i] = Quote(word)
	}
	return strings.Join(quoted, " ")
}

// Typeable reports whether the filter line keeps a character as it is. Its text input drops control characters
// and U+FFFD, and turns tabs and line ends into spaces: a word built from a log value writes those another way, so
// that editing the filter doesn't change it.
func Typeable(c rune) bool { return c != utf8.RuneError && !unicode.IsControl(c) }

// RegexLiteral is a regular expression that matches the text itself, with the characters that can't be typed
// (Typeable) written as \x{...}.
func RegexLiteral(text string) string {
	var b strings.Builder
	for _, c := range text {
		if Typeable(c) {
			b.WriteString(regexp.QuoteMeta(string(c)))
		} else {
			fmt.Fprintf(&b, `\x{%x}`, c)
		}
	}
	return b.String()
}
