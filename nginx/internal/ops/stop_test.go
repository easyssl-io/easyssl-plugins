package ops

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// relocateUntil runs relocate, canceling its context, as the Agent's SIGTERM
// does, once the file at mark exists.
func relocateUntil(t *testing.T, mark string, req RelocateRequest, in instance) (string, error) {
	t.Helper()
	defer func(f func(instance, reloadMark) error) { confirmReload = f }(confirmReload)
	confirmReload = func(instance, reloadMark) error { return nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(mark); err == nil {
				cancel()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	var out bytes.Buffer
	err := relocate(ctx, catalog.In("en"), req, []instance{in}, &out, &out)
	return out.String(), err
}

func TestRelocateAskedToStopFirstChangesNothing(t *testing.T) {
	root, _ := certbotTree(t)
	in := commandsLogged(load(t, 100, root+"/nginx.conf"), root, 0)
	before := content(t, root+"/nginx.conf") + content(t, root+"/avail/a.conf")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	err := relocate(ctx, catalog.In("en"), moveOut(t, root, in), []instance{in}, &out, &out)
	if err == nil || !strings.Contains(out.String(), "Nothing was changed: the Agent asked this run to stop.") {
		t.Fatalf("relocate = %v\n%s", err, out.String())
	}
	if after := content(t, root+"/nginx.conf") + content(t, root+"/avail/a.conf"); after != before {
		t.Error("the configuration was changed")
	}
	if _, err := os.Stat(root + "/log"); !os.IsNotExist(err) {
		t.Error("a command ran")
	}
}

// A stop during the test ends the test and puts the files back.
func TestRelocateAskedToStopDuringTheTestPutsTheFilesBack(t *testing.T) {
	root, _ := certbotTree(t)
	in := load(t, 100, root+"/nginx.conf")
	in.Test = "echo test >> " + root + "/log; exec sleep 30"
	in.Reload = "echo reload >> " + root + "/log"
	before := content(t, root+"/nginx.conf") + content(t, root+"/avail/a.conf")
	started := time.Now()
	out, err := relocateUntil(t, root+"/log", moveOut(t, root, in), in)
	if err == nil || !strings.Contains(out, "The Agent asked this run to stop, so nothing was reloaded. The original configuration is back.") {
		t.Fatalf("relocate = %v\n%s", err, out)
	}
	if time.Since(started) > 10*time.Second {
		t.Errorf("relocate took %s: the test was not stopped", time.Since(started))
	}
	if after := content(t, root+"/nginx.conf") + content(t, root+"/avail/a.conf"); after != before {
		t.Error("the original configuration was not put back")
	}
	if got := content(t, root+"/log"); got != "test\n" {
		t.Errorf("commands ran as %q, want the test alone", got)
	}
}

// A stop during the reload puts the files back and reloads nginx with them,
// which a context canceled with the run's would refuse to do.
func TestRelocateAskedToStopDuringTheReloadReloadsTheOriginal(t *testing.T) {
	root, _ := certbotTree(t)
	in := load(t, 100, root+"/nginx.conf")
	log, mark := root+"/log", root+"/reloading"
	in.Test = "echo test >> " + log
	in.Reload = "if [ -e " + mark + " ]; then echo reload >> " + log + "; else echo reload >> " + log + "; touch " + mark + "; exec sleep 30; fi"
	before := content(t, root+"/nginx.conf") + content(t, root+"/avail/a.conf")
	out, err := relocateUntil(t, mark, moveOut(t, root, in), in)
	if err == nil || !strings.Contains(out, "The Agent asked this run to stop while nginx (`pid 100`) was reloading. The original configuration is back.") {
		t.Fatalf("relocate = %v\n%s", err, out)
	}
	if after := content(t, root+"/nginx.conf") + content(t, root+"/avail/a.conf"); after != before {
		t.Error("the original configuration was not put back")
	}
	if got := content(t, log); got != "test\nreload\nreload\n" {
		t.Errorf("commands ran as %q, want test, the stopped reload, and the reload of the original", got)
	}
}

// A stop during a Deployment's reload puts the previous pair back, so that no
// later reload picks up one whose Deployment failed, and reloads nginx with it,
// since the stopped command may already have signaled the master.
func TestDeployAskedToStopDuringTheReloadPutsTheFilesBack(t *testing.T) {
	dir := ownedDir(t)
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for p, body := range map[string]string{certPath: "old cert\n", keyPath: "old key\n"} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m := issue(t, "ec", "site.example.test")
	log, mark := filepath.Join(dir, "log"), filepath.Join(dir, "reloading")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(mark); err == nil {
				cancel()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	var out bytes.Buffer
	err := Deploy(ctx, DeployRequest{
		CertificatePem: m.cert, PrivateKeyPem: m.key,
		Settings: map[string]string{
			SettingCertificate: certPath, SettingKey: keyPath,
			SettingTest:   "true",
			SettingReload: "echo reload >> " + log + "; if [ ! -e " + mark + " ]; then touch " + mark + "; exec sleep 30; fi",
		},
	}, &out, &out)
	if err == nil || !strings.Contains(err.Error(), "asked to stop") {
		t.Fatalf("Deploy = %v\n%s", err, out.String())
	}
	if got := content(t, certPath) + content(t, keyPath); got != "old cert\nold key\n" {
		t.Errorf("the previous pair was not put back: %q", got)
	}
	if got := content(t, log); got != "reload\nreload\n" {
		t.Errorf("reloads ran as %q, want the stopped one and one with the previous pair", got)
	}
}
