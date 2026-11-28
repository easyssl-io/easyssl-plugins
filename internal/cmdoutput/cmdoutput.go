// Package cmdoutput runs a command with its output on the Plugin's own streams,
// moving to stdout the lines that report success on stderr.
//
// What a Plugin writes to stderr is what a person should look at, and many
// programs report success there. Which lines those are is the Plugin's to say;
// every other line stays on the stream it came from.
package cmdoutput

import (
	"bytes"
	"errors"
	"io"
	"os/exec"
	"sync"
	"time"
)

// heldOpen bounds how long Run waits, once the command exited, for a process it
// left running to close its output: a reload that starts a daemon may leave it
// holding both streams for as long as it lives.
const heldOpen = 2 * time.Second

// maxLine bounds what is held of a line that does not end.
const maxLine = 64 << 10

// Run runs cmd with its streams on stdout and stderr, a whole line at a time.
// A line of its stderr that success reports is written to stdout.
func Run(cmd *exec.Cmd, stdout, stderr io.Writer, success func(line string) bool) error {
	var mu sync.Mutex
	out := &lines{mu: &mu, to: func(string) io.Writer { return stdout }}
	errs := &lines{mu: &mu, to: func(line string) io.Writer {
		if success(line) {
			return stdout
		}
		return stderr
	}}
	cmd.Stdout, cmd.Stderr = out, errs
	cmd.WaitDelay = heldOpen
	err := cmd.Run()
	out.flush()
	errs.flush()
	if errors.Is(err, exec.ErrWaitDelay) {
		return nil // it exited 0, and only what it left running holds its output
	}
	return err
}

// lines writes each whole line to the writer to names for it. mu is shared by
// the two streams of one command, which would otherwise interleave inside a
// line and race on the writer both can reach.
type lines struct {
	mu   *sync.Mutex
	to   func(line string) io.Writer
	held []byte
}

func (l *lines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.held = append(l.held, p...)
	for {
		i := bytes.IndexByte(l.held, '\n')
		if i < 0 && len(l.held) < maxLine {
			return len(p), nil
		}
		if i < 0 {
			i = len(l.held) - 1
		}
		if err := l.emit(l.held[:i+1]); err != nil {
			return 0, err
		}
		l.held = l.held[i+1:]
	}
}

func (l *lines) emit(line []byte) error {
	_, err := l.to(string(bytes.TrimRight(line, "\r\n"))).Write(line)
	return err
}

func (l *lines) flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.held) > 0 {
		_ = l.emit(l.held)
		l.held = nil
	}
}
