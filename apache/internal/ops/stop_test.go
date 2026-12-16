package ops

import (
	"bytes"
	"context"
	"io"
	"os"
	"strings"
	"testing"
)

// relocateStopped runs relocate with the test and reload steps given, each
// logging its name to root/log, as runRelocate does with fixed answers.
func relocateStopped(t *testing.T, ctx context.Context, root string, req RelocateRequest, m *master, read configReader,
	test, reload func(context.Context) error) (string, error) {
	t.Helper()
	logTo := func(s string) {
		f, err := os.OpenFile(root+"/log", os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		io.WriteString(f, s+"\n")
	}
	defer func(a, b, c, d any) {
		testMaster = a.(func(context.Context, *master, io.Writer) error)
		reloadMaster = b.(func(context.Context, *master, io.Writer) error)
		confirmReload = c.(func(*master, map[int]bool) error)
		stillRunning = d.(func(*master) bool)
	}(testMaster, reloadMaster, confirmReload, stillRunning)
	testMaster = func(ctx context.Context, _ *master, _ io.Writer) error { logTo("test"); return test(ctx) }
	reloadMaster = func(ctx context.Context, _ *master, _ io.Writer) error { logTo("reload"); return reload(ctx) }
	confirmReload = func(*master, map[int]bool) error { return nil }
	stillRunning = func(*master) bool { return true }
	var out bytes.Buffer
	err := relocate(ctx, catalog.In("en"), req, []*master{m}, read, &out)
	return out.String(), err
}

func TestRelocateAskedToStopFirstChangesNothing(t *testing.T) {
	root, m, rd := certbotHost(t, siteB{})
	before := configs(t, root)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ok := func(context.Context) error { return nil }
	out, err := relocateStopped(t, ctx, root, moveOut(t, root, m, rd), m, rd, ok, ok)
	if err == nil || !strings.Contains(out, "Nothing was changed: the Agent asked this run to stop.") {
		t.Fatalf("relocate = %v\n%s", err, out)
	}
	if configs(t, root) != before {
		t.Error("the configuration was changed")
	}
	if _, err := os.Stat(root + "/log"); !os.IsNotExist(err) {
		t.Error("a step ran")
	}
}

// A stop during the test ends the test and puts the files back.
func TestRelocateAskedToStopDuringTheTestPutsTheFilesBack(t *testing.T) {
	root, m, rd := certbotHost(t, siteB{})
	before := configs(t, root)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	test := func(ctx context.Context) error { cancel(); <-ctx.Done(); return ctx.Err() }
	ok := func(context.Context) error { return nil }
	out, err := relocateStopped(t, ctx, root, moveOut(t, root, m, rd), m, rd, test, ok)
	if err == nil || !strings.Contains(out, "The Agent asked this run to stop, so nothing was reloaded. The original configuration is back.") {
		t.Fatalf("relocate = %v\n%s", err, out)
	}
	if configs(t, root) != before {
		t.Error("the original configuration was not put back")
	}
	if got := read(t, root+"/log"); got != "test\n" {
		t.Errorf("steps ran as %q, want the test alone", got)
	}
}

// A stop during the reload puts the files back and reloads Apache with them,
// which a context canceled with the run's would refuse to do.
func TestRelocateAskedToStopDuringTheReloadReloadsTheOriginal(t *testing.T) {
	root, m, rd := certbotHost(t, siteB{})
	before := configs(t, root)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := false
	reload := func(ctx context.Context) error {
		if !stopped {
			stopped = true
			cancel()
		}
		return ctx.Err()
	}
	ok := func(context.Context) error { return nil }
	out, err := relocateStopped(t, ctx, root, moveOut(t, root, m, rd), m, rd, ok, reload)
	if err == nil || !strings.Contains(out, "The Agent asked this run to stop while Apache (`pid 1`) was reloading. The original configuration is back.") {
		t.Fatalf("relocate = %v\n%s", err, out)
	}
	if configs(t, root) != before {
		t.Error("the original configuration was not put back")
	}
	if got := read(t, root+"/log"); got != "test\nreload\nreload\n" {
		t.Errorf("steps ran as %q, want test, the stopped reload, and the reload of the original", got)
	}
}
