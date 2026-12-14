package hostfile

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Resolve is the file path names, through its symlinks, followed as the
// kernel follows them: a `..` applies to the directory reached so far, after
// any link before it. A file that does not exist is os.ErrNotExist, as from
// filepath.EvalSymlinks.
//
// It refuses a path that a user other than the file's writer (WriterFor) can
// point elsewhere: one looked up in that user's directory, or in a sticky one
// through an entry of theirs. WriterFor judges only the directories of the
// file reached, so a symlink in a user's directory to a file of root's would
// have root write whatever file the user points the link at, before a
// Deployment or between its checks and its write.
func Resolve(path string) (string, error) {
	real, changers, err := walk(path)
	if err != nil {
		return "", err
	}
	w, err := WriterFor(real)
	if err != nil {
		// Problems reports this one, about the file itself.
		return real, nil
	}
	var uid uint32
	who := "root"
	if w != nil {
		uid, who = w.UID, fmt.Sprintf("uid %d", w.UID)
	}
	for _, c := range changers {
		if c.uid != 0 && c.uid != uid {
			return "", fmt.Errorf("%w: %s leads to %s through %s, which uid %d can change, while %s is written as %s",
				ErrUnsafe, path, real, c.path, c.uid, real, who)
		}
	}
	return real, nil
}

// changer is a user that can change where a path leads: the owner of a
// directory it is looked up in, or of an entry in a sticky one.
type changer struct {
	path string
	uid  uint32
}

// maxLinks is how many symlinks a lookup follows before giving up, as Linux's
// MAXSYMLINKS.
const maxLinks = 40

// walk follows path component by component, as the kernel does, and returns
// the file reached and every user that could change the way there.
func walk(path string) (string, []changer, error) {
	if !filepath.IsAbs(path) {
		return "", nil, fmt.Errorf("%q is not an absolute path", path)
	}
	var out []changer
	links := 0
	rest := strings.Split(path, "/")
	resolved := "/"
	for len(rest) > 0 {
		c := rest[0]
		rest = rest[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, c)
		dir, err := os.Lstat(resolved)
		if err != nil {
			return "", nil, err
		}
		if !dir.IsDir() {
			return "", nil, &os.PathError{Op: "lstat", Path: next, Err: syscall.ENOTDIR}
		}
		sticky := dir.Mode()&os.ModeSticky != 0
		if dir.Mode().Perm()&0o022 != 0 && !sticky {
			return "", nil, fmt.Errorf("%w: %s can be written by users other than its owner", ErrUnsafe, resolved)
		}
		out = append(out, changer{resolved, uidOf(dir)})
		fi, err := os.Lstat(next)
		if err != nil {
			return "", nil, err
		}
		if sticky {
			// Others may add entries here but replace only their own.
			out = append(out, changer{next, uidOf(fi)})
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			resolved = next
			continue
		}
		if links++; links > maxLinks {
			return "", nil, &os.PathError{Op: "lstat", Path: path, Err: syscall.ELOOP}
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", nil, err
		}
		if filepath.IsAbs(target) {
			resolved = "/"
		}
		rest = append(strings.Split(target, "/"), rest...)
	}
	return resolved, out, nil
}

// uidOf is a file's owner, or no user at all when the platform does not say,
// which Resolve then refuses rather than take for root.
func uidOf(fi os.FileInfo) uint32 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Uid
	}
	return ^uint32(0)
}
