package hostfile

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

// dirStat is what deciding whether a writer reaches a file reads of one
// directory on the way to it.
type dirStat struct {
	Path     string
	Mode     os.FileMode
	UID, GID uint32
	// ACL: a POSIX ACL may grant what the mode bits do not, so the directory
	// is not judged.
	ACL bool
}

// unreachableIn is the first directory of chain, / first, that w may not
// search, or that w may not write when it is the last one, where the file or
// the directories still missing below it are created. Nil when w reaches it.
func unreachableIn(chain []dirStat, w Cred) *dirStat {
	for i, d := range chain {
		if d.ACL {
			continue
		}
		need := os.FileMode(0o1)
		if i == len(chain)-1 {
			need = 0o3
		}
		var bits os.FileMode
		switch {
		case d.UID == w.UID:
			bits = d.Mode.Perm() >> 6
		case d.GID == w.GID || slices.Contains(w.Groups, d.GID):
			bits = d.Mode.Perm() >> 3
		default:
			bits = d.Mode.Perm()
		}
		if bits&need != need {
			return &chain[i]
		}
	}
	return nil
}

// unreachable is the directory keeping path's writer (WriterFor) from it, when
// that writer is not root: a writer that cannot traverse a root-only
// directory above its own fails every write with "permission denied", which
// discovery, run as root, would otherwise never see.
func unreachable(path string) *dirStat {
	w, err := WriterFor(path)
	if err != nil || w == nil {
		return nil
	}
	var chain []dirStat
	for _, d := range ancestors(filepath.Dir(path)) {
		info, err := os.Lstat(d)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if err != nil || !ok {
			return nil
		}
		x, _ := xattrs(d)
		_, acl := x["system.posix_acl_access"]
		chain = append(chain, dirStat{Path: d, Mode: info.Mode(), UID: st.Uid, GID: st.Gid, ACL: acl})
	}
	return unreachableIn(chain, *w)
}
