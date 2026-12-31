package hooks

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// normalizeJSONCForHook strips UTF-8 BOM, // and /* */ comments, and trailing commas
// outside JSON strings in linear O(n) time without decoding \uXXXX escapes first.
func normalizeJSONCForHook(input []byte) ([]byte, error) {
	input = bytes.TrimPrefix(input, []byte{0xEF, 0xBB, 0xBF})
	noComments, err := stripJSONCCommentsAndWhitespace(input)
	if err != nil {
		return nil, err
	}
	return stripJSONCTrailingCommas(noComments), nil
}

func stripJSONCCommentsAndWhitespace(input []byte) ([]byte, error) {
	var noComments bytes.Buffer
	noComments.Grow(len(input))
	inStr := false
	esc := false
	for i := 0; i < len(input); i++ {
		c := input[i]
		if inStr {
			noComments.WriteByte(c)
			if esc {
				esc = false
				continue
			}
			switch c {
			case '\\':
				esc = true
			case '"':
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			noComments.WriteByte(c)
			continue
		}
		// Normalize ALL Unicode whitespace runes (unicode.IsSpace: U+00A0, U+1680, U+2000..U+200A,
		// U+2028, U+2029, U+202F, U+205F, U+3000, \v, \f) and mid-file BOM (U+FEFF) outside strings
		// to ASCII space/newline so VS Code jsonc-parser whitespace never desyncs encoding/json.Unmarshal.
		if c == '\v' || c == '\f' {
			noComments.WriteByte(' ')
			continue
		}
		if c >= 0x80 {
			r, sz := utf8.DecodeRune(input[i:])
			if r == '\u2028' || r == '\u2029' {
				noComments.WriteByte('\n')
				i += sz - 1
				continue
			}
			if r == '\uFEFF' || unicode.IsSpace(r) {
				noComments.WriteByte(' ')
				i += sz - 1
				continue
			}
		}
		if c == '/' && i+1 < len(input) {
			if input[i+1] == '/' {
				// Line comment: terminate on \n, bare \r (0x0D), or UTF-8 U+2028/U+2029 (VS Code jsonc-parser parity)
				i += 2
				for i < len(input) {
					if input[i] == '\n' || input[i] == '\r' {
						noComments.WriteByte('\n')
						break
					}
					if i+2 < len(input) && input[i] == 0xE2 && input[i+1] == 0x80 && (input[i+2] == 0xA8 || input[i+2] == 0xA9) {
						i += 2
						noComments.WriteByte('\n')
						break
					}
					i++
				}
				continue
			}
			if input[i+1] == '*' {
				i += 2
				closed := false
				for i+1 < len(input) {
					if input[i] == '*' && input[i+1] == '/' {
						i++
						closed = true
						break
					}
					i++
				}
				if !closed {
					return nil, errors.New("unterminated JSONC block comment")
				}
				noComments.WriteByte(' ')
				continue
			}
		}
		noComments.WriteByte(c)
	}
	if inStr {
		return nil, errors.New("unterminated JSONC string literal")
	}
	return noComments.Bytes(), nil
}

func stripJSONCTrailingCommas(src []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(src))
	inStr := false
	esc := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		if inStr {
			out.WriteByte(c)
			if esc {
				esc = false
				continue
			}
			switch c {
			case '\\':
				esc = true
			case '"':
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			out.WriteByte(c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\n' || src[j] == '\r') {
				j++
			}
			if j < len(src) && (src[j] == '}' || src[j] == ']') {
				continue
			}
		}
		out.WriteByte(c)
	}
	return out.Bytes()
}

func decodeJSONUnicodeEscapes(s string) string {
	if !strings.Contains(s, `\u`) && !strings.Contains(s, `\U`) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if i+5 < len(s) && s[i] == '\\' && (s[i+1] == 'u' || s[i+1] == 'U') {
			hexStr := s[i+2 : i+6]
			if v, err := strconv.ParseUint(hexStr, 16, 32); err == nil && v <= utf8.MaxRune {
				b.WriteRune(rune(v))
				i += 5
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
