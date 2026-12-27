package audit

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/jusso-dev/sliprail/internal/store"
)

// An approver may close their browser as soon as they have clicked. What they did must still be logged.
func TestRecordIgnoresACallerWhoHasHungUp(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewLogger(st, nil).Record(ctx, Entry{Action: "access.extended"}); err != nil {
		t.Fatalf("the entry was lost: %v", err)
	}
}
