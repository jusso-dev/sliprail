package pam

import "strings"

var escapeLike = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// contains is the LIKE pattern for a text that has part in it. Use it with ESCAPE '\'.
func contains(part string) string { return "%" + escapeLike.Replace(part) + "%" }

// matches is a condition that holds if any of the columns has part in it, or if the ID starts with it. A short text
// does not count as an ID, because three letters are in many of them by chance.
func matches(part, id string, columns ...string) (clause string, args []any) {
	clause, args = anyContains(part, columns...)
	if len(part) >= 8 {
		clause = "(" + clause + " OR " + id + ` LIKE ? ESCAPE '\')`
		args = append(args, escapeLike.Replace(part)+"%")
	}
	return clause, args
}

// anyContains is a condition that holds if any of the columns has part in it.
func anyContains(part string, columns ...string) (clause string, args []any) {
	var either []string
	for _, column := range columns {
		either = append(either, column+` LIKE ? ESCAPE '\'`)
		args = append(args, contains(part))
	}
	return "(" + strings.Join(either, " OR ") + ")", args
}
