package hostfile

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/easyssl-io/easyssl-plugins/internal/testroot"
)

// A symlink in a user's directory to a file root writes is refused: the user
// could point it at any of root's files, and root would write that one.
func TestResolveRefusesALinkAnotherUserCanRetarget(t *testing.T) {
	dir := ownedDir(t)
	file := testroot.RootsFileAndAUsersDir(t, dir, ownedDir(t))
	link := filepath.Join(dir, "c.pem")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if got, err := Resolve(link); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("Resolve = %q, %v; want ErrUnsafe", got, err)
	}
	// A directory link on the way is the same.
	sub := filepath.Join(dir, "etc")
	if err := os.Symlink(filepath.Dir(file), sub); err != nil {
		t.Fatal(err)
	}
	if got, err := Resolve(filepath.Join(sub, filepath.Base(file))); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("through a directory link: Resolve = %q, %v; want ErrUnsafe", got, err)
	}
}

// A symlink to a file of the same writer resolves as the kernel follows it:
// relative to the link's directory, a `..` after a link applied to where the
// link led.
func TestResolveFollowsLinksOfTheFilesWriter(t *testing.T) {
	d := ownedDir(t)
	archive := filepath.Join(d, "archive", "x")
	live := filepath.Join(d, "live", "x")
	for _, p := range []string{archive, live} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(archive, "cert1.pem")
	if err := os.WriteFile(file, []byte("c"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../archive/x/cert1.pem", filepath.Join(live, "cert.pem")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(live, filepath.Join(d, "current")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		filepath.Join(live, "cert.pem"),
		filepath.Join(d, "current", "cert.pem"),
		// Not lexically cleaned: `current` leads to live/x, two levels down.
		d + "/current/../../archive/x/cert1.pem",
	} {
		got, err := Resolve(p)
		if err != nil || got != file {
			t.Errorf("Resolve(%s) = %q, %v; want %s", p, got, err, file)
		}
	}
	if _, err := Resolve(filepath.Join(d, "missing.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: %v, want ErrNotExist", err)
	}
	loop := filepath.Join(d, "loop")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	if _, err := Resolve(loop); err == nil {
		t.Error("a link to itself resolved")
	}
}
