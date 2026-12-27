package pam

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxLoggedCommand = 8192

// PrintableCommand makes a command safe to log and show. Characters that could hide or rewrite text on a
// reviewer's screen are spelled out: line breaks as \n, control keys as ^X, and the rest as \u codes.
func PrintableCommand(command string) string {
	var b strings.Builder
	count := 0
	for i, r := range command {
		if count++; count > maxLoggedCommand {
			fmt.Fprintf(&b, "... (%d more characters)", utf8.RuneCountInString(command[i:]))
			break
		}
		switch {
		case r == utf8.RuneError && !strings.HasPrefix(command[i:], "\uFFFD"):
			fmt.Fprintf(&b, `\x%02x`, command[i])
		case r == ' ' || unicode.IsPrint(r):
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			b.WriteString("^" + string(r+'@'))
		case r == 0x7f:
			b.WriteString("^?")
		case r > 0xffff:
			fmt.Fprintf(&b, `\U%08x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
	}
	return b.String()
}
