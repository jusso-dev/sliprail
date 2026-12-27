package auth

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MinPasswordLength is the ISM-0421 minimum for passwords that can be used on their own.
const MinPasswordLength = 15

const (
	minDistinctPasswordRunes = 6
	minUncommonLetters       = 4
)

// commonPasswordWords are words that people pad with digits and symbols to reach a length limit.
// Longest first, so removing "qwerty" does not leave part of "qwertyuiop" behind.
var commonPasswordWords = longestFirst([]string{
	"administrator", "password", "passw0rd", "p@ssw0rd", "p@ssword", "sliprail", "changeme", "changeit",
	"welcome", "letmein", "qwerty", "qwertyuiop", "asdfghjkl", "zxcvbnm", "iloveyou", "sunshine", "football",
	"monkey", "dragon", "master", "secret", "admin", "login", "root", "test", "temp", "user", "default", "pass",
	"abcdefghijklmnopqrstuvwxyz", "abcdef", "summer", "winter", "autumn", "spring", "sydney", "melbourne", "australia",
})

func longestFirst(words []string) []string {
	slices.SortStableFunc(words, func(a, b string) int { return len(b) - len(a) })
	return words
}

// ValidateNewPassword checks a password being set on a local account. Length does most of the work.
// There are deliberately no rules about which kinds of characters to use, because they push people
// towards predictable patterns.
func ValidateNewPassword(password, email string) error {
	if utf8.RuneCountInString(password) < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters; several random words work well", MinPasswordLength)
	}
	if len(password) > maxPasswordBytes {
		return fmt.Errorf("password must be %d bytes or fewer", maxPasswordBytes)
	}

	lower := strings.ToLower(password)
	distinct := make(map[rune]struct{})
	for _, r := range lower {
		distinct[r] = struct{}{}
	}
	if len(distinct) < minDistinctPasswordRunes {
		return errors.New("password repeats too few characters to be safe")
	}
	if name, _, _ := strings.Cut(strings.ToLower(email), "@"); len(name) >= 4 && strings.Contains(lower, name) {
		return errors.New("password must not contain the account's email name")
	}

	// A padded common word, such as "Welcome2026!!!!", is easy to guess at any length.
	rest := lower
	for _, word := range commonPasswordWords {
		rest = strings.ReplaceAll(rest, word, " ")
	}
	rest = stripKeyboardRuns(rest)
	uncommon := 0
	for _, r := range rest {
		if unicode.IsLetter(r) {
			uncommon++
		}
	}
	if uncommon < minUncommonLetters && !hasEnoughRandomDigits(rest) {
		return errors.New("password is a common word or pattern with padding; use several random words instead")
	}
	return nil
}

// keyboardRuns are sequences that look varied but are typed by sliding along a keyboard or the alphabet.
var keyboardRuns = func() []string {
	runs := []string{
		"abcdefghijklmnopqrstuvwxyz", "01234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm",
		"1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p", "qazwsxedcrfvtgbyhnujmikolp",
	}
	for _, run := range runs {
		reversed := []byte(run)
		slices.Reverse(reversed)
		runs = append(runs, string(reversed))
	}
	return runs
}()

// stripKeyboardRuns removes every stretch of four or more characters that follows a keyboard run.
func stripKeyboardRuns(s string) string {
	const minRun = 4
	var out strings.Builder
	for len(s) > 0 {
		longest := 0
		for n := min(len(s), 36); n >= minRun && longest == 0; n-- {
			for _, run := range keyboardRuns {
				if strings.Contains(run, s[:n]) {
					longest = n
					break
				}
			}
		}
		if longest == 0 {
			_, size := utf8.DecodeRuneInString(s)
			out.WriteString(s[:size])
			s = s[size:]
			continue
		}
		out.WriteByte(' ')
		s = s[longest:]
	}
	return out.String()
}

// hasEnoughRandomDigits accepts long digit-heavy secrets while rejecting runs such as 123456789012345.
func hasEnoughRandomDigits(s string) bool {
	steps := make(map[rune]struct{})
	var prev rune
	digits := 0
	for _, r := range s {
		if !unicode.IsDigit(r) {
			continue
		}
		if digits > 0 {
			steps[(r-prev+10)%10] = struct{}{}
		}
		prev = r
		digits++
	}
	return digits >= MinPasswordLength && len(steps) >= 5
}
