package hostfile

import (
	"os"
	"testing"
)

func TestUnreachableIn(t *testing.T) {
	hungud := Cred{UID: 1006, GID: 1006, Groups: []uint32{27}}
	dir := func(path string, mode uint32, uid, gid uint32) dirStat {
		return dirStat{Path: path, Mode: os.FileMode(mode), UID: uid, GID: gid}
	}
	for name, tc := range map[string]struct {
		chain []dirStat
		want  string
	}{
		// ch1dmzvmsignappdev01: the user's directory sits below a root-only one.
		"a root-only directory above the writer's own": {[]dirStat{
			dir("/", 0o755, 0, 0), dir("/etc", 0o755, 0, 0), dir("/etc/ssl", 0o755, 0, 0),
			dir("/etc/ssl/private", 0o700, 0, 0), dir("/etc/ssl/private/key", 0o755, 0, 0), dir("/etc/ssl/private/key/wisekey", 0o755, 1006, 1006),
		}, "/etc/ssl/private"},
		"every directory open on the way": {[]dirStat{
			dir("/", 0o755, 0, 0), dir("/srv", 0o755, 0, 0), dir("/srv/certs", 0o750, 1006, 1006),
		}, ""},
		"search through a group the writer is in": {[]dirStat{
			dir("/", 0o755, 0, 0), dir("/srv", 0o710, 0, 27), dir("/srv/certs", 0o700, 1006, 1006),
		}, ""},
		"its own directory it may not write": {[]dirStat{
			dir("/", 0o755, 0, 0), dir("/srv", 0o755, 0, 0), dir("/srv/certs", 0o555, 1006, 1006),
		}, "/srv/certs"},
		"an ACL is not judged": {[]dirStat{
			dir("/", 0o755, 0, 0), {Path: "/srv", Mode: 0o700, ACL: true}, dir("/srv/certs", 0o700, 1006, 1006),
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := ""
			if d := unreachableIn(tc.chain, hungud); d != nil {
				got = d.Path
			}
			if got != tc.want {
				t.Fatalf("unreachable at %q, want %q", got, tc.want)
			}
		})
	}
}
