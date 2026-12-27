package sshproxy

import (
	"sync"
	"sync/atomic"
	"time"
)

// clientNoticeTimeout limits how long it takes to tell an operator why their session was ended.
const clientNoticeTimeout = 2 * time.Second

// Ending cuts a session short, once. The host is always cut off first, because telling the operator why can
// be held up for as long as their computer does not read what it is sent.
type Ending struct {
	once    sync.Once
	started atomic.Bool
	done    chan struct{}
}

// NewEnding prepares the ending of one session.
func NewEnding() *Ending { return &Ending{done: make(chan struct{})} }

// Run calls cutHost, tellClient, and closeClient in that order. It stops waiting for tellClient after
// clientNoticeTimeout. Neither cutHost nor closeClient may wait for the operator or for the host.
// Only the first call does anything. Later calls return once the first has finished.
func (e *Ending) Run(cutHost, tellClient, closeClient func()) {
	e.once.Do(func() {
		defer close(e.done)
		e.started.Store(true)
		cutHost()
		told := make(chan struct{})
		go func() {
			defer close(told)
			tellClient()
		}()
		select {
		case <-told:
		case <-time.After(clientNoticeTimeout):
		}
		closeClient()
	})
}

// WaitFor returns once the streams have finished. After a session has been cut short they get only a little
// longer, because the recording must be sealed whatever happens to them.
func (e *Ending) WaitFor(streams *sync.WaitGroup) {
	finished := make(chan struct{})
	go func() {
		streams.Wait()
		close(finished)
	}()
	select {
	case <-finished:
	case <-e.done:
		select {
		case <-finished:
		case <-time.After(clientNoticeTimeout):
		}
	}
	e.Wait()
}

// Wait returns once an ending that has started is complete, and at once if none has. Call it after the host
// has gone and before closing the client or the recording, so that neither closes before the reason is written.
func (e *Ending) Wait() {
	if e.started.Load() {
		<-e.done
	}
}
