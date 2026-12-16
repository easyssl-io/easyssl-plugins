// Package stopping is how a Plugin hears that the Agent wants a `deploy` or
// `relocate` to stop, and how it still finishes putting back what it changed.
//
// The Agent asks with SIGTERM to the Plugin's process alone and kills the
// whole process group 30 seconds later, as the contract's OpDeploy says. A
// Plugin that ended on SIGTERM, as Go's default does, could not put a file
// back; one that kept going could be killed halfway through doing so.
package stopping

import (
	"context"
	"os/signal"
	"syscall"
	"time"
)

// undoBound leaves room, within the Agent's 30 seconds, for what a Plugin
// does before it notices the request and after it puts everything back.
const undoBound = 20 * time.Second

// Context is canceled when the Agent asks the Plugin to stop.
func Context() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGTERM)
}

// Undo is the context for putting back what a run changed and reloading with
// it: not canceled with ctx, since a stop is when it matters most, but bounded
// so it ends before the Agent kills the Plugin.
func Undo(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), undoBound)
}
