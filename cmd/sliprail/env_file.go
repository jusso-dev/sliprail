package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

var settingName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// loadEnvFile reads settings from a file such as the one that systemd gives to the server, so that a command on the
// server's command line works with the same ones. A setting that is already in the environment stays as it is.
func loadEnvFile(path string) error {
	raw, err := readBoundedRegularInputFile(path, 1<<20)
	if err != nil {
		return err
	}
	fromFile := map[string]bool{}
	for i, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if name = strings.TrimSpace(name); !ok || !settingName.MatchString(name) {
			return fmt.Errorf("line %d of %s is not a setting such as NAME=value", i+1, path) // without the line, which can be a secret
		}
		// What the environment has already counts. Of two lines in the file, the last one does, as for systemd. Otherwise these commands would
		// not have the settings that the server has.
		if _, set := os.LookupEnv(name); set && !fromFile[name] {
			continue
		}
		fromFile[name] = true
		value = strings.TrimSpace(value)
		if plain := unquote(value); plain == value && strings.Contains(value, `\`) {
			return fmt.Errorf("line %d of %s has a backslash, which systemd would take out; put single quotes around the value of %s", i+1, path, name)
		}
		if err := os.Setenv(name, unquote(value)); err != nil {
			return fmt.Errorf("line %d of %s: %w", i+1, path, err)
		}
	}
	return nil
}

// unquote takes off quotation marks around a whole value, as systemd does.
func unquote(value string) string {
	if n := len(value); n >= 2 && value[0] == value[n-1] && (value[0] == '"' || value[0] == '\'') {
		if value[0] == '\'' {
			return value[1 : n-1]
		}
		return strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\$`, `$`, "\\`", "`").Replace(value[1 : n-1])
	}
	return value
}
