package hostfile

import (
	"bytes"
	"errors"
	"os"
	"strings"
)

// ProblemKind is one reason a file cannot be replaced safely.
type ProblemKind int

const (
	// HardLink is a file with Links names, the others of which a replacement
	// would leave with the previous content.
	HardLink ProblemKind = iota + 1
	// ImmutableFile is a file chattr made immutable or append-only.
	ImmutableFile
	// Unsafe is a path a user other than its owner could redirect; Reason says
	// how.
	Unsafe
	// Directory is a path that names a directory, where a file is meant: a
	// Target set up by hand with the directory its files go in. It is the only
	// problem reported for it, since a directory's own link count would read as
	// hard links.
	Directory
	// Unreachable is a file whose writer, the user that owns a directory on the
	// way (WriterFor), cannot get to it: Dir, of mode Mode and owner Owner,
	// does not let Writer through, so every write fails with "permission
	// denied".
	Unreachable
)

// Problem is why a file cannot be replaced safely, as data a Plugin words in
// its own catalog.
type Problem struct {
	Kind   ProblemKind
	Path   string
	Links  uint64
	Reason string
	// Dir, Mode, Owner and Writer describe an Unreachable file.
	Dir           string
	Mode          os.FileMode
	Owner, Writer uint32
}

// Problems is what keeps a file from being replaced safely, for discovery to
// warn about before anyone accepts the suggestion, and for a Deployment to
// refuse on. A file another ACME client manages is not one of them: the Agent
// knows those clients and refuses such a path before running any Plugin, so
// the rule lives in one place.
func Problems(path string) []Problem {
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return []Problem{{Kind: Directory, Path: path}}
	}
	var out []Problem
	if m, err := MetaOf(path); err == nil {
		if m.Nlink > 1 {
			out = append(out, Problem{Kind: HardLink, Path: path, Links: m.Nlink})
		}
		if Immutable(path) {
			out = append(out, Problem{Kind: ImmutableFile, Path: path})
		}
	}
	w, err := WriterFor(path)
	if errors.Is(err, ErrUnsafe) {
		out = append(out, Problem{Kind: Unsafe, Path: path, Reason: strings.TrimPrefix(err.Error(), ErrUnsafe.Error()+": ")})
	}
	if d := unreachable(path); d != nil && w != nil {
		out = append(out, Problem{Kind: Unreachable, Path: path, Dir: d.Path, Mode: d.Mode.Perm(), Owner: d.UID, Writer: w.UID})
	}
	return out
}

// SameContent reports whether every path holds identical bytes: one key in
// several files, which a renewal writing only one of them would split. A key
// is a few kilobytes, so the files are compared rather than hashed.
func SameContent(paths []string) bool {
	if len(paths) < 2 {
		return true
	}
	first, err := os.ReadFile(paths[0])
	if err != nil {
		return false
	}
	for _, p := range paths[1:] {
		b, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(b, first) {
			return false
		}
	}
	return true
}
