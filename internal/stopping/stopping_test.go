package stopping

import (
	"context"
	"os"
	"syscall"
	"testing"
	"time"
)

// SIGTERM cancels the context instead of ending the process.
func TestContextCatchesSIGTERM(t *testing.T) {
	ctx, stop := Context()
	defer stop()
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("SIGTERM did not cancel the context")
	}
}

func TestUndoOutlivesTheRun(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	undo, done := Undo(ctx)
	defer done()
	if undo.Err() != nil {
		t.Fatal("the undo context ended with the run's")
	}
	if d, ok := undo.Deadline(); !ok || time.Until(d) > undoBound {
		t.Fatalf("deadline %v, want one within %s", d, undoBound)
	}
}
