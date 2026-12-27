package main

import "testing"

// Someone who saves a report as evidence.html expects HTML in it.
func TestFormatFor(t *testing.T) {
	for _, c := range []struct{ format, file, want string }{
		{"", "", "summary"},
		{"", "evidence.html", "html"},
		{"", "/tmp/Q4.report/Evidence.CSV ", "csv"},
		{"", "evidence.txt", "summary"},
		{"", "evidence", "summary"},
		{" JSON", "evidence.html", "json"},
		{"xml", "evidence.html", "xml"}, // refused later
	} {
		if got := formatFor(c.format, c.file, "summary", "json", "html", "csv"); got != c.want {
			t.Errorf("--format %q --out %q: %q, want %q", c.format, c.file, got, c.want)
		}
	}
}
