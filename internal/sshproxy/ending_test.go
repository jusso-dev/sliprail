package sshproxy

import (
	"testing"
	"time"
)

func TestEndingCutsTheHostOffBeforeWaitingForAnyone(t *testing.T) {
	NewEnding().Wait() // nothing has started, so there is nothing to wait for

	e := NewEnding()
	hostCut, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	clientClosed := false
	started := time.Now()
	go e.Run(func() { close(hostCut) }, func() { <-release }, func() { clientClosed = true })
	select {
	case <-hostCut:
	case <-time.After(time.Second):
		t.Fatal("the host was not cut off first")
	}
	e.Wait()
	if waited := time.Since(started); !clientClosed || waited > clientNoticeTimeout+time.Second {
		t.Fatalf("a client that never reads held things up for %v, closed %v", waited, clientClosed)
	}
	e.Run(func() { t.Error("a session was ended twice") }, func() {}, func() {})
}

// The emergency freeze must reach every session, even if one of them is slow to end.
func TestKillAllDoesNotWaitForOneSessionBeforeEndingTheNext(t *testing.T) {
	for name, kill := range map[string]func(*SessionRegistry) int{
		"every session": func(r *SessionRegistry) int { return r.KillAll("admin@acme.au", "Freeze") },
		"one grant":     func(r *SessionRegistry) int { return r.KillByGrant("grant", "admin@acme.au", "Revoked", false) },
	} {
		reg := NewSessionRegistry()
		const sessions = 5
		arrived, all := make(chan struct{}, sessions), make(chan struct{})
		for i := range sessions {
			reg.Register(string(rune('a'+i)), "grant", func(string, string, bool) {
				arrived <- struct{}{}
				<-all // stuck until every other session has been told as well
			})
		}
		done := make(chan int, 1)
		go func() { done <- kill(reg) }()
		for i := range sessions {
			select {
			case <-arrived:
			case <-time.After(2 * time.Second):
				t.Fatalf("%s: only %d of %d sessions were ended while one was stuck", name, i, sessions)
			}
		}
		close(all)
		if n := <-done; n != sessions {
			t.Fatalf("%s: ended %d sessions, want %d", name, n, sessions)
		}
	}
}
