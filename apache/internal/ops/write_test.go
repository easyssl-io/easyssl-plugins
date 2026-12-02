package ops

import (
	"path/filepath"
	"testing"

	"github.com/easyssl-io/easyssl-contract/l10n"
)

// A directory where a file is meant is said as that, with the file to set
// instead, in place of the hard links every directory has.
func TestPathProblemsNameADirectory(t *testing.T) {
	dir := t.TempDir()
	for key, want := range map[bool]string{
		false: "`" + dir + "` is a directory, and a Deployment writes a file there. Set the certificate file to the file itself, such as `" + filepath.Join(dir, "example.com.pem") + "`.",
		true:  "Its key `" + dir + "` is a directory, and a Deployment writes a file there. Set the key file to the file itself, such as `" + filepath.Join(dir, "example.com.key") + "`.",
	} {
		got := pathProblems(dir, key)
		if len(got) != 1 || got[0](catalog.In(l10n.English)) != want {
			t.Errorf("pathProblems(a directory, key %t) = %d problems, want %q", key, len(got), want)
		}
	}
}
