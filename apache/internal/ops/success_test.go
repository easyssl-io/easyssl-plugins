package ops

import (
	"bytes"
	"context"
	"testing"
)

// The two streams of a command stay apart, and only the line httpd reports a
// passing test with moves to stdout.
func TestOnlySyntaxOKMovesToStdout(t *testing.T) {
	script := `
echo 'AH00558: apache2: Could not reliably determine the server fully qualified domain name' >&2
echo 'Syntax OK' >&2
echo 'Syntax OK, almost' >&2
echo plain`
	var out, errs bytes.Buffer
	if err := runSetting(context.Background(), script, nil, cred{}, &out, &errs); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "plain\nSyntax OK\n" && got != "Syntax OK\nplain\n" {
		t.Errorf("stdout %q", got)
	}
	if want := "AH00558: apache2: Could not reliably determine the server fully qualified domain name\nSyntax OK, almost\n"; errs.String() != want {
		t.Errorf("stderr %q", errs.String())
	}
}
