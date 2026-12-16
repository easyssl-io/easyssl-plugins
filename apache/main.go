// Command apache is the easySSL Plugin for the Apache HTTP Server (httpd,
// apache2): it finds the certificates every running Apache master serves,
// installs a Certificate at one of them by writing the files, testing the
// configuration, reloading and checking what is then served, and points the
// configuration at other files.
//
// An Agent drives it over stdio: the operation name is the single argv
// argument, the JSON request rides stdin, and the answer is the exit status,
// with `describe` and `discover` also writing a JSON document to stdout.
// Nothing sensitive is ever on argv or in this process's own environment,
// because /proc/<pid>/cmdline is world-readable.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/easyssl-io/easyssl-plugins/apache/internal/ops"
	"github.com/easyssl-io/easyssl-plugins/internal/hostfile"
	"github.com/easyssl-io/easyssl-plugins/internal/stopping"
)

// maxRequest bounds what is read from stdin. A certificate, its chain and a key
// are a few kilobytes, so this is generous while stopping a malformed or
// hostile caller from making the Plugin allocate freely.
const maxRequest = 1 << 20

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		// stderr is this Plugin's own diagnostics, which the Agent logs and
		// never parses; the non-zero exit is what tells it the operation
		// failed.
		fmt.Fprintf(os.Stderr, "%s: %v\n", ops.Name, err)
		os.Exit(1)
	}
}

// run is main with its edges passed in, so the stdio framing is testable.
func run(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: %s <%s|%s|%s|%s>", ops.Name, ops.OpDescribe, ops.OpDiscover, ops.OpDeploy, ops.OpRelocate)
	}
	switch args[0] {
	case ops.OpDescribe:
		return writeJSON(stdout, ops.Describe())
	case ops.OpDiscover:
		return writeJSON(stdout, ops.Discover())
	case ops.OpDeploy:
		var req ops.DeployRequest
		if err := readJSON(stdin, &req); err != nil {
			return fmt.Errorf("reading the deploy request: %w", err)
		}
		// No response document: the exit status is the answer, and everything the run
		// had to say is already on the two streams.
		ctx, stop := stopping.Context()
		defer stop()
		return ops.Deploy(ctx, req, stdout, os.Stderr)
	case ops.OpRelocate:
		var req ops.RelocateRequest
		if err := readJSON(stdin, &req); err != nil {
			return fmt.Errorf("reading the relocate request: %w", err)
		}
		// Answered like deploy: the exit status, and what happened on stdout.
		ctx, stop := stopping.Context()
		defer stop()
		return ops.Relocate(ctx, req, stdout, os.Stderr)
	case ops.WriteFileFlag:
		// Not an Agent operation: deploy runs this executable again with it, under
		// the credentials of a file's owner, to replace a file in a directory that
		// owner controls (hostfile.WriteAs says why).
		var req hostfile.WriteRequest
		if err := readJSON(stdin, &req); err != nil {
			return fmt.Errorf("reading the write request: %w", err)
		}
		return hostfile.Write(req)
	default:
		// Not an operation of the contract version this build reports, which
		// the Agent never sends; someone ran it by hand.
		return fmt.Errorf("unknown operation %q", args[0])
	}
}

func readJSON(r io.Reader, v any) error {
	if err := json.NewDecoder(io.LimitReader(r, maxRequest)).Decode(v); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("the request body is empty")
		}
		return err
	}
	return nil
}

func writeJSON(w io.Writer, v any) error {
	return json.NewEncoder(w).Encode(v)
}
