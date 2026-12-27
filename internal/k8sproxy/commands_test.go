package k8sproxy

import (
	"net/url"
	"strings"
	"testing"
)

func TestReadsCommands(t *testing.T) {
	for command, want := range map[string]bool{
		"sh": true, "/bin/bash -l": true, "env sh": true, "busybox sh": true, "sudo -u app bash": true, "nsenter -t 1 -m -- sh": true, "bash -s -- arg": true, "": true,
		"tar xmf - -C /srv": false, "cat": false, "psql": false, "sh -c cat>/srv/file": false, "bash -ec tee_/x": false,
		"sh -c exec_bash": false, "sh -c exec bash": true, "bash -lc sh": true, "bash --norc -c cat": false,
	} {
		if got := readsCommands(strings.Fields(command)); got != want {
			t.Errorf("readsCommands(%q) = %v, want %v", command, got, want)
		}
	}
}

func TestOptionsAreReadAsTheClusterReadsThem(t *testing.T) {
	for query, want := range map[string]bool{"": false, "tty=true": true, "tty=1": true, "tty=yes": true, "tty=": true, "tty": true, "tty=false": false, "tty=FALSE": false, "tty=0": false, "tty=0&tty=1": false} {
		q, _ := url.ParseQuery(query)
		if got := kubeBool(q, "tty"); got != want {
			t.Errorf("%q: got %v, want %v", query, got, want)
		}
	}
}
