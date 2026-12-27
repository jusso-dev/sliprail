package main

import (
	"flag"
	"fmt"
	"slices"
	"strings"
)

// choiceFlag adds a flag that only takes certain values. With any other one, the command would show an empty list, and that would look like a
// true answer.
func choiceFlag(fs *flag.FlagSet, name, usage string, allowed ...string) *string {
	value := new(string)
	fs.Func(name, usage+" ("+strings.Join(allowed, ", ")+")", func(given string) error {
		given = strings.ToLower(strings.TrimSpace(given))
		if given != "" && !slices.Contains(allowed, given) {
			return fmt.Errorf("use one of: %s", strings.Join(allowed, ", "))
		}
		*value = given
		return nil
	})
	return value
}

var (
	requestStatuses = []string{"pending", "approved", "denied", "expired", "revoked"}
	sessionStatuses = []string{"active", "ended", "killed", "expired", "failed"}
)
