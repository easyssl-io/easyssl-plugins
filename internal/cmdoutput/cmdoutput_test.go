package cmdoutput_test

import (
	"bytes"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/easyssl-io/easyssl-plugins/internal/cmdoutput"
)

func run(t *testing.T, script string) (stdout, stderr string, err error) {
	t.Helper()
	var out, errs bytes.Buffer
	err = cmdoutput.Run(exec.Command("/bin/sh", "-e", "-c", script), &out, &errs,
		func(line string) bool { return line == "all good" })
	return out.String(), errs.String(), err
}

func TestOnlySuccessLinesMoveToStdout(t *testing.T) {
	out, errs, err := run(t, `echo hello; echo "all good" >&2; echo "all good, but look" >&2; printf "no newline" >&2`)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "hello\n") || !strings.Contains(out, "all good\n") || strings.Contains(out, "look") {
		t.Errorf("stdout %q", out)
	}
	if errs != "all good, but look\nno newline" {
		t.Errorf("stderr %q", errs)
	}
}

func TestExitStatusIsTheCommands(t *testing.T) {
	_, errs, err := run(t, `echo broken >&2; exit 3`)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 || errs != "broken\n" {
		t.Fatalf("err %v, stderr %q", err, errs)
	}
}

// A reload that leaves a daemon holding its output has finished all the same,
// and what it printed first is kept.
func TestADaemonHoldingTheOutputDoesNotBlock(t *testing.T) {
	started := time.Now()
	out, _, err := run(t, `echo started; sleep 20 &`)
	if err != nil || out != "started\n" {
		t.Fatalf("out %q, err %v", out, err)
	}
	if d := time.Since(started); d > 10*time.Second {
		t.Fatalf("waited %v for the daemon", d)
	}
}

func TestALongLineWithoutAnEndIsPassedOn(t *testing.T) {
	out, _, err := run(t, `head -c 200000 /dev/zero | tr '\0' a`)
	if err != nil || len(out) != 200000 {
		t.Fatalf("got %d bytes, err %v", len(out), err)
	}
}
