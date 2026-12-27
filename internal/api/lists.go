package api

import (
	"errors"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	defaultListLimit = 200
	maxListLimit     = 1000
)

// parseListLimit reads how many rows someone wants. Whoever asks for more than the maximum gets the maximum, and
// the answer says that there is more.
func parseListLimit(q url.Values, usual int) int {
	limit, err := strconv.Atoi(q.Get("limit"))
	if err != nil || limit < 1 {
		return usual
	}
	return min(limit, maxListLimit)
}

// parseListQuery reads what lists have in common: how many rows, and a text to look for.
func parseListQuery(q url.Values) (limit int, search string, err error) {
	search = strings.TrimSpace(q.Get("q"))
	if utf8.RuneCountInString(search) > 200 {
		return 0, "", errors.New("the search text cannot be longer than 200 characters")
	}
	return parseListLimit(q, defaultListLimit), search, nil
}

// firstOf cuts a list that was read with one row too many, and reports whether there is more. A list that ends
// without saying so looks complete.
func firstOf[T any](rows []T, limit int) (first []T, more bool) {
	if len(rows) > limit {
		return rows[:limit], true
	}
	return rows, false
}

func isTrue(value string) bool { return value == "1" || strings.EqualFold(value, "true") }
