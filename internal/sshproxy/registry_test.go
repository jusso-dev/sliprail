package sshproxy

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestSessionRegistryKillAllAndWaitIdle(t *testing.T) {
	reg := NewSessionRegistry()

	var cleaned atomic.Int32
	for _, id := range []string{"ses-1", "ses-2"} {
		sid := id
		reg.Register(sid, "grant-1", func(actorEmail, reason string, expired bool) {
			go func() {
				time.Sleep(40 * time.Millisecond)
				cleaned.Add(1)
				reg.Unregister(sid)
			}()
		})
	}

	if reg.ActiveCount() != 2 {
		t.Fatalf("expected 2 active sessions, got %d", reg.ActiveCount())
	}

	killed := reg.KillAll("system:shutdown", "Graceful shutdown")
	if killed != 2 {
		t.Fatalf("expected 2 killed sessions, got %d", killed)
	}
	if !reg.WaitIdle(2 * time.Second) {
		t.Fatalf("expected WaitIdle to complete before timeout")
	}
	if cleaned.Load() != 2 {
		t.Fatalf("expected WaitIdle to wait until both sessions cleaned up, got %d", cleaned.Load())
	}

	// Stuck session that never calls Unregister must time out cleanly.
	reg.Register("ses-stuck", "grant-2", func(string, string, bool) {})
	if reg.WaitIdle(50 * time.Millisecond) {
		t.Fatalf("expected WaitIdle to return false on timeout")
	}
	reg.Unregister("ses-stuck")
	if !reg.WaitIdle(time.Second) {
		t.Fatalf("expected WaitIdle to succeed after unregistering stuck session")
	}
}

func TestSessionRegistryExclusiveLockBlocksPendingSlotOnSameTarget(t *testing.T) {
	reg := NewSessionRegistry()

	// Session A starts dialling target-1 in non-exclusive mode (occupying pendingSlots).
	metaA := LiveSessionMeta{SessionID: "ses-a", GrantID: "g-a", TargetID: "target-1", UserEmail: "alice@acme.au"}
	if conflict, ok := reg.TryAcquireSessionSlot(metaA, false, 10, 5); !ok || conflict != nil {
		t.Fatalf("expected non-exclusive pending slot acquisition to succeed, got ok=%v conflict=%+v", ok, conflict)
	}

	// Session B requests an exclusive slot on target-1 while Session A is still dialling: must conflict!
	metaB := LiveSessionMeta{SessionID: "ses-b", GrantID: "g-b", TargetID: "target-1", UserEmail: "bob@acme.au"}
	if conflict, ok := reg.TryAcquireSessionSlot(metaB, true, 10, 5); ok || conflict == nil || conflict.Kind != SlotConflictExclusiveTarget || conflict.Holder.SessionID != "ses-a" {
		t.Fatalf("expected exclusive slot to conflict with pending ses-a, got ok=%v conflict=%+v", ok, conflict)
	}
	if holder, ok := reg.TryReserveTarget(metaB); ok || holder.SessionID != "ses-a" {
		t.Fatalf("expected TryReserveTarget to conflict with pending ses-a, got ok=%v holder=%+v", ok, holder)
	}

	// Releasing Session A's pending slot allows Session B to acquire the exclusive lock cleanly.
	reg.ReleaseSessionSlot("target-1", "ses-a")
	if conflict, ok := reg.TryAcquireSessionSlot(metaB, true, 10, 5); !ok || conflict != nil {
		t.Fatalf("expected exclusive slot after ses-a release to succeed, got ok=%v conflict=%+v", ok, conflict)
	}
	reg.ReleaseSessionSlot("target-1", "ses-b")
}
