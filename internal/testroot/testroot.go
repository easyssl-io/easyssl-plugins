// Package testroot gates the tests that need Linux and root, so that the run
// meant to exercise them cannot pass by skipping them.
package testroot

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// Env is set by the run that executes the Plugins' tests as root. Under it, a
// test that cannot run as intended fails instead of skipping.
const Env = "EASYSSL_TEST_AS_ROOT"

// Require skips t unless it runs on Linux as root, or fails it under Env.
func Require(t testing.TB) {
	t.Helper()
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		return
	}
	Unavailable(t, "needs Linux and root")
}

// Unavailable skips t for something the host lacks, such as a filesystem
// feature, or fails it under Env, where the host is expected to have it.
func Unavailable(t testing.TB, format string, args ...any) {
	t.Helper()
	if os.Getenv(Env) != "" {
		t.Fatalf(format+" (required under "+Env+")", args...)
	}
	t.Skipf(format, args...)
}

// nobody is the user a test run as root hands files and directories to.
const nobody = 65534

// RootsFileAndAUsersDir is a file root writes and userDir handed to a user
// other than root. userDir and rootDir are fresh directories only their owner
// can write. Run as root, the file is new in rootDir and userDir goes to
// nobody; run as anyone else, the file is /etc/hosts and userDir stays this
// user's.
func RootsFileAndAUsersDir(t testing.TB, userDir, rootDir string) string {
	t.Helper()
	if os.Geteuid() != 0 {
		file, err := filepath.EvalSymlinks("/etc/hosts")
		if err != nil {
			t.Skip("no /etc/hosts")
		}
		for _, p := range []string{file, filepath.Dir(file)} {
			fi, err := os.Stat(p)
			if st, ok := fi.Sys().(*syscall.Stat_t); err != nil || !ok || st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
				t.Skipf("%s is not root's alone here", p)
			}
		}
		return file
	}
	file := filepath.Join(rootDir, "root.pem")
	if err := os.WriteFile(file, []byte("root's"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(userDir, nobody, nobody); err != nil {
		t.Fatal(err)
	}
	return file
}
