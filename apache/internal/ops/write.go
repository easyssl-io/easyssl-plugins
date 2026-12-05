package ops

import (
	"fmt"
	"path/filepath"

	"github.com/easyssl-io/easyssl-contract/l10n"
	"github.com/easyssl-io/easyssl-plugins/internal/hostfile"
)

// pathProblems words what keeps a file from being replaced safely
// (hostfile.Problems): the certificate file itself, which a reader sees named
// beside the warning, or a key, which the warning names. Discovery does not
// suggest a certificate with any, and deploy refuses one.
func pathProblems(path string, key bool) []msg {
	var out []msg
	for _, pr := range hostfile.Problems(path) {
		switch {
		case pr.Kind == hostfile.Directory && key:
			out = append(out, func(p l10n.Printer) string {
				return p.T("apache.problem.key_directory",
					"Its key `{key}` is a directory, and a Deployment writes a file there. Set the key file to the file itself, such as `{example}`.",
					"key", pr.Path, "example", filepath.Join(pr.Path, "example.com.key"))
			})
		case pr.Kind == hostfile.Directory:
			out = append(out, func(p l10n.Printer) string {
				return p.T("apache.problem.directory",
					"`{path}` is a directory, and a Deployment writes a file there. Set the certificate file to the file itself, such as `{example}`.",
					"path", pr.Path, "example", filepath.Join(pr.Path, "example.com.pem"))
			})
		case pr.Kind == hostfile.HardLink && key:
			out = append(out, func(p l10n.Printer) string {
				return p.T("apache.problem.key_hard_link",
					"Its key `{key}` has {links} hard links, and replacing it would leave the other names with the previous content.",
					"key", pr.Path, "links", pr.Links)
			})
		case pr.Kind == hostfile.HardLink:
			out = append(out, func(p l10n.Printer) string {
				return p.T("apache.problem.hard_link",
					"The certificate file has {links} hard links, and replacing it would leave the other names with the previous content.",
					"links", pr.Links)
			})
		case pr.Kind == hostfile.ImmutableFile && key:
			out = append(out, func(p l10n.Printer) string {
				return p.T("apache.problem.key_immutable", "Its key `{key}` is immutable or append-only (`chattr +i` or `+a`), so it cannot be replaced.", "key", pr.Path)
			})
		case pr.Kind == hostfile.ImmutableFile:
			out = append(out, func(p l10n.Printer) string {
				return p.T("apache.problem.immutable", "The certificate file is immutable or append-only (`chattr +i` or `+a`), so it cannot be replaced.")
			})
		case pr.Kind == hostfile.Unsafe && key:
			out = append(out, func(p l10n.Printer) string {
				return p.T("apache.problem.key_unsafe_path",
					"Its key `{key}` cannot be replaced safely, because a user other than its owner could change where its path leads: {reason}.",
					"key", pr.Path, "reason", pr.Reason)
			})
		case pr.Kind == hostfile.Unsafe:
			out = append(out, func(p l10n.Printer) string {
				return p.T("apache.problem.unsafe_path",
					"The certificate file cannot be replaced safely, because a user other than its owner could change where its path leads: {reason}.",
					"reason", pr.Reason)
			})
		case pr.Kind == hostfile.Unreachable && key:
			out = append(out, func(p l10n.Printer) string {
				return p.T("apache.problem.key_unreachable",
					"Its key `{key}` would be written as uid {writer}, who owns a directory on its way and cannot get to it: `{dir}` is mode {mode} and belongs to uid {owner}, so every write would fail with \"permission denied\". Give the directories on the way one owner, usually root, and discover again.",
					"key", pr.Path, "dir", pr.Dir, "mode", fmt.Sprintf("%04o", uint32(pr.Mode)), "owner", pr.Owner, "writer", pr.Writer)
			})
		case pr.Kind == hostfile.Unreachable:
			out = append(out, func(p l10n.Printer) string {
				return p.T("apache.problem.unreachable",
					"The certificate file would be written as uid {writer}, who owns a directory on its way and cannot get to it: `{dir}` is mode {mode} and belongs to uid {owner}, so every write would fail with \"permission denied\". Give the directories on the way one owner, usually root, and discover again.",
					"dir", pr.Dir, "mode", fmt.Sprintf("%04o", uint32(pr.Mode)), "owner", pr.Owner, "writer", pr.Writer)
			})
		}
	}
	return out
}
