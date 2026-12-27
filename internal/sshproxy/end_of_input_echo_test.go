package sshproxy

import "testing"

func TestEchoOfCtrlDIsNoOutput(t *testing.T) {
	for output, want := range map[string]bool{"^D": false, "^D\b\b": true, "^D\r\nlogout": false, "\b\b": false, "$ ": false, "^C": false} {
		if got := isEchoOfCtrlD([]byte(output)); got != want {
			t.Errorf("%q: %v, want %v", output, got, want)
		}
	}
}
