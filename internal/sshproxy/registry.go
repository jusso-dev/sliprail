package sshproxy

import (
	"strings"
	"sync"
	"time"
)

// KillCallback is invoked when a session is terminated by the kill switch, grant revocation, or expiry reaper.
type KillCallback func(actorEmail, reason string, expired bool)

// ExtendCallback is invoked when an approver extends an active grant's expiry deadline while sessions are live.
type ExtendCallback func(newExpiresAt time.Time, actorEmail, reason string)

// LiveSessionMeta carries read-only context for live session spectators.
type LiveSessionMeta struct {
	SessionID  string
	GrantID    string
	TargetID   string
	TargetName string
	UserEmail  string
	ExpiresAt  string
}

type liveSession struct {
	meta        LiveSessionMeta
	broadcaster *SessionBroadcaster
	killFn      KillCallback
	extendFn    ExtendCallback
}

// SlotConflictKind classifies why a session slot reservation was refused.
type SlotConflictKind string

const (
	SlotConflictExclusiveTarget SlotConflictKind = "exclusive_target"
	SlotConflictGlobalLimit     SlotConflictKind = "global_limit"
	SlotConflictUserLimit       SlotConflictKind = "user_limit"
)

// SlotConflict describes the active lock or concurrency limit that prevented a new session.
type SlotConflict struct {
	Kind         SlotConflictKind
	Holder       LiveSessionMeta
	CurrentCount int
	Limit        int
}

// SessionRegistry tracks live SSH and RDP proxy sessions so approvers, spectators, and the reaper can inspect or terminate them immediately.
type SessionRegistry struct {
	mu           sync.RWMutex
	sessions     map[string]*liveSession
	reserved     map[string]LiveSessionMeta // targetID -> exclusive target lock holder during connect/active window
	pendingSlots map[string]LiveSessionMeta // sessionID -> in-flight connect slot before RegisterObservable
	tracked      map[string]struct{}
	wg           sync.WaitGroup
}

// NewSessionRegistry creates an empty live session registry.
func NewSessionRegistry() *SessionRegistry {
	return &SessionRegistry{
		sessions:     make(map[string]*liveSession),
		reserved:     make(map[string]LiveSessionMeta),
		pendingSlots: make(map[string]LiveSessionMeta),
		tracked:      make(map[string]struct{}),
	}
}

// TryAcquireSessionSlot atomically validates exclusive target locks, global concurrent session limits,
// and per-operator concurrent session limits before dialling an upstream SSH or RDP host.
// Limits <= 0 mean unlimited. Callers must pair a successful call with defer ReleaseSessionSlot.
func (r *SessionRegistry) TryAcquireSessionSlot(meta LiveSessionMeta, exclusiveTarget bool, maxGlobal, maxPerUser int) (*SlotConflict, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if exclusiveTarget {
		if holder, ok := r.reserved[meta.TargetID]; ok && holder.SessionID != meta.SessionID {
			return &SlotConflict{
				Kind:   SlotConflictExclusiveTarget,
				Holder: holder,
			}, false
		}
		for _, ses := range r.sessions {
			if ses.meta.TargetID == meta.TargetID && ses.meta.SessionID != meta.SessionID {
				return &SlotConflict{
					Kind:   SlotConflictExclusiveTarget,
					Holder: ses.meta,
				}, false
			}
		}
		for _, pending := range r.pendingSlots {
			if pending.TargetID == meta.TargetID && pending.SessionID != meta.SessionID {
				return &SlotConflict{
					Kind:   SlotConflictExclusiveTarget,
					Holder: pending,
				}, false
			}
		}
	}

	totalCount := 0
	userCount := 0
	wantUser := strings.ToLower(strings.TrimSpace(meta.UserEmail))
	counted := make(map[string]struct{}, len(r.sessions)+len(r.pendingSlots))
	for id, ses := range r.sessions {
		if id == meta.SessionID {
			continue
		}
		counted[id] = struct{}{}
		totalCount++
		if wantUser != "" && strings.EqualFold(strings.TrimSpace(ses.meta.UserEmail), wantUser) {
			userCount++
		}
	}
	for id, pending := range r.pendingSlots {
		if id == meta.SessionID {
			continue
		}
		if _, dup := counted[id]; dup {
			continue
		}
		totalCount++
		if wantUser != "" && strings.EqualFold(strings.TrimSpace(pending.UserEmail), wantUser) {
			userCount++
		}
	}

	if maxGlobal > 0 && totalCount >= maxGlobal {
		return &SlotConflict{
			Kind:         SlotConflictGlobalLimit,
			CurrentCount: totalCount,
			Limit:        maxGlobal,
		}, false
	}
	if maxPerUser > 0 && wantUser != "" && userCount >= maxPerUser {
		return &SlotConflict{
			Kind:         SlotConflictUserLimit,
			CurrentCount: userCount,
			Limit:        maxPerUser,
		}, false
	}

	r.pendingSlots[meta.SessionID] = meta
	if exclusiveTarget {
		r.reserved[meta.TargetID] = meta
	}
	return nil, true
}

// ReleaseSessionSlot frees an in-flight connect slot and any exclusive target reservation held by sessionID.
func (r *SessionRegistry) ReleaseSessionSlot(targetID, sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.pendingSlots, sessionID)
	if holder, ok := r.reserved[targetID]; ok && holder.SessionID == sessionID {
		delete(r.reserved, targetID)
	}
}

// TryReserveTarget atomically checks whether targetID already has a live session or active exclusive
// reservation. If vacant, it reserves targetID for meta and returns (LiveSessionMeta{}, true).
// If occupied, it returns (holderMeta, false).
func (r *SessionRegistry) TryReserveTarget(meta LiveSessionMeta) (LiveSessionMeta, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if holder, ok := r.reserved[meta.TargetID]; ok && holder.SessionID != meta.SessionID {
		return holder, false
	}
	for _, ses := range r.sessions {
		if ses.meta.TargetID == meta.TargetID && ses.meta.SessionID != meta.SessionID {
			return ses.meta, false
		}
	}
	for _, pending := range r.pendingSlots {
		if pending.TargetID == meta.TargetID && pending.SessionID != meta.SessionID {
			return pending, false
		}
	}
	r.reserved[meta.TargetID] = meta
	return LiveSessionMeta{}, true
}

// ReleaseTargetReservation releases an exclusive target reservation held by sessionID.
func (r *SessionRegistry) ReleaseTargetReservation(targetID, sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if holder, ok := r.reserved[targetID]; ok && holder.SessionID == sessionID {
		delete(r.reserved, targetID)
	}
}

// ActiveSessionForTarget returns the metadata of any currently live session connected to targetID.
func (r *SessionRegistry) ActiveSessionForTarget(targetID string) (LiveSessionMeta, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, ses := range r.sessions {
		if ses.meta.TargetID == targetID {
			return ses.meta, true
		}
	}
	if holder, ok := r.reserved[targetID]; ok {
		return holder, true
	}
	return LiveSessionMeta{}, false
}

// Register adds an active session and its termination callback.
func (r *SessionRegistry) Register(sessionID, grantID string, killFn KillCallback) {
	r.RegisterObservable(LiveSessionMeta{
		SessionID: sessionID,
		GrantID:   grantID,
	}, nil, killFn)
}

// RegisterObservable adds an active session along with its live read-only spectator broadcaster.
func (r *SessionRegistry) RegisterObservable(meta LiveSessionMeta, broadcaster *SessionBroadcaster, killFn KillCallback) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, already := r.tracked[meta.SessionID]; !already {
		r.tracked[meta.SessionID] = struct{}{}
		r.wg.Add(1)
	}
	delete(r.pendingSlots, meta.SessionID)
	r.sessions[meta.SessionID] = &liveSession{
		meta:        meta,
		broadcaster: broadcaster,
		killFn:      killFn,
	}
}

// SetExtendCallback attaches a live grant-extension timer re-arm callback to a registered session.
func (r *SessionRegistry) SetExtendCallback(sessionID string, fn ExtendCallback) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ses, ok := r.sessions[sessionID]; ok {
		ses.extendFn = fn
	}
}

// ExtendByGrant notifies every live session associated with grantID that its expiry deadline was extended.
func (r *SessionRegistry) ExtendByGrant(grantID string, newExpiresAt time.Time, actorEmail, reason string) int {
	expStr := newExpiresAt.UTC().Truncate(time.Millisecond).Format("2006-01-02T15:04:05.000Z")
	r.mu.Lock()
	var cbs []ExtendCallback
	for _, ses := range r.sessions {
		if ses.meta.GrantID == grantID {
			ses.meta.ExpiresAt = expStr
			if ses.extendFn != nil {
				cbs = append(cbs, ses.extendFn)
			}
		}
	}
	r.mu.Unlock()
	for _, fn := range cbs {
		fn(newExpiresAt, actorEmail, reason)
	}
	return len(cbs)
}

// GetObservable looks up a live session's read-only broadcaster and metadata.
func (r *SessionRegistry) GetObservable(sessionID string) (*SessionBroadcaster, LiveSessionMeta, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ses, ok := r.sessions[sessionID]
	if !ok || ses.broadcaster == nil {
		return nil, LiveSessionMeta{}, false
	}
	return ses.broadcaster, ses.meta, true
}

// Unregister removes a session once its handler has sealed its recording and finalised its database state.
func (r *SessionRegistry) Unregister(sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.free(sessionID)
	if _, ok := r.tracked[sessionID]; ok {
		delete(r.tracked, sessionID)
		r.wg.Done()
	}
}

// HostGone lets the next session have the place of one whose host has gone, while its handler still waits for the recording.
// WaitIdle goes on waiting for the handler.
func (r *SessionRegistry) HostGone(sessionID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.free(sessionID)
}

func (r *SessionRegistry) free(sessionID string) {
	delete(r.pendingSlots, sessionID)
	if ses, ok := r.sessions[sessionID]; ok {
		if holder, rOk := r.reserved[ses.meta.TargetID]; rOk && holder.SessionID == sessionID {
			delete(r.reserved, ses.meta.TargetID)
		}
		delete(r.sessions, sessionID)
	} else {
		for targetID, holder := range r.reserved {
			if holder.SessionID == sessionID {
				delete(r.reserved, targetID)
				break
			}
		}
	}
}

// WaitIdle blocks until all registered sessions have called Unregister, or until timeout elapses.
// Returns true if all sessions drained cleanly before the deadline.
func (r *SessionRegistry) WaitIdle(timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	if timeout <= 0 {
		<-done
		return true
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

// ActiveCount returns the number of currently live sessions in memory.
func (r *SessionRegistry) ActiveCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.sessions)
}

// KillSession terminates one live session by ID and returns true if it was active.
func (r *SessionRegistry) KillSession(sessionID, actorEmail, reason string, expired bool) bool {
	r.mu.Lock()
	ses, ok := r.sessions[sessionID]
	if ok {
		delete(r.sessions, sessionID)
	}
	r.mu.Unlock()
	if !ok || ses.killFn == nil {
		return false
	}
	ses.killFn(actorEmail, reason, expired)
	return true
}

// KillByGrant terminates all live sessions associated with a revoked or expired grant.
func (r *SessionRegistry) KillByGrant(grantID, actorEmail, reason string, expired bool) int {
	r.mu.Lock()
	var targets []*liveSession
	for id, ses := range r.sessions {
		if ses.meta.GrantID == grantID {
			targets = append(targets, ses)
			delete(r.sessions, id)
		}
	}
	r.mu.Unlock()
	endAll(targets, actorEmail, reason, expired)
	return len(targets)
}

// endAll ends sessions side by side, so that one that is slow to finish does not hold up the others.
func endAll(sessions []*liveSession, actorEmail, reason string, expired bool) {
	var wg sync.WaitGroup
	for _, ses := range sessions {
		if ses.killFn != nil {
			wg.Go(func() { ses.killFn(actorEmail, reason, expired) })
		}
	}
	wg.Wait()
}

// KillAll cleanly terminates every active session (used during graceful server shutdown).
func (r *SessionRegistry) KillAll(actorEmail, reason string) int {
	r.mu.Lock()
	targets := make([]*liveSession, 0, len(r.sessions))
	for id, ses := range r.sessions {
		targets = append(targets, ses)
		delete(r.sessions, id)
	}
	r.mu.Unlock()
	endAll(targets, actorEmail, reason, false)
	return len(targets)
}
