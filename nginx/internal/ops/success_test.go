package ops

import (
	"bytes"
	"context"
	"testing"
)

// nginx reports a passing test on stderr, which is what a person should look
// at: those two lines go to stdout, and a warning beside them does not.
func TestNginxSuccessLinesGoToStdout(t *testing.T) {
	script := `
echo 'nginx: [warn] "ssl_stapling" ignored, no OCSP responder URL in the certificate "/etc/ssl/a.pem"' >&2
echo 'nginx: the configuration file /etc/nginx/nginx.conf syntax is ok' >&2
echo 'nginx: configuration file /etc/nginx/nginx.conf test is successful' >&2`
	var out, errs bytes.Buffer
	if err := runScript(context.Background(), script, nil, &out, &errs); err != nil {
		t.Fatal(err)
	}
	if want := "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\nnginx: configuration file /etc/nginx/nginx.conf test is successful\n"; out.String() != want {
		t.Errorf("stdout %q", out.String())
	}
	if want := "nginx: [warn] \"ssl_stapling\" ignored, no OCSP responder URL in the certificate \"/etc/ssl/a.pem\"\n"; errs.String() != want {
		t.Errorf("stderr %q", errs.String())
	}
}

func TestOnlyNginxOwnSuccessLinesCount(t *testing.T) {
	for line, want := range map[string]bool{
		"nginx: the configuration file /opt/my nginx/nginx.conf syntax is ok":                                                true,
		"nginx: configuration file /etc/nginx/nginx.conf test is successful":                                                 true,
		"nginx: configuration file /etc/nginx/nginx.conf test failed":                                                        false,
		"nginx: [emerg] syntax is ok":                                                                                        false,
		"2026/11/29 11:31:17 [notice] 7605#7605: signal process started":                                                     true,
		"2026/11/29 11:31:17 [error] 7605#7605: signal process started":                                                      false,
		"2026/11/29 11:31:17 [notice] 7605#7605: signal process started by cron":                                             true,
		"2026/12/05 20:49:30 [notice] 3152907#3152907: ModSecurity-nginx v1.0.4 (rules loaded inline/local/remote: 2/922/0)": true,
		"2026/12/05 20:49:30 [info] 1#1: using inherited sockets":                                                            true,
		"2026/12/05 20:49:30 [warn] 1#1: conflicting server name \"a\" on 0.0.0.0:443, ignored":                              false,
		"2026/12/05 20:49:30 [emerg] 1#1: cannot load certificate":                                                           false,
		"signal process started": false,
		"sudo: nginx: configuration file /etc/nginx/nginx.conf test is successful": false,
	} {
		if reportsSuccess(line) != want {
			t.Errorf("reportsSuccess(%q) = %t", line, !want)
		}
	}
}
