package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jusso-dev/sliprail/internal/sshproxy"
)

func TestCLIFileCopyCommands(t *testing.T) {
	ticket := sshproxy.BastionTicket{Token: "bstr_x", TargetName: "syd-files-01", BastionHost: "pam.example.com.au", BastionPort: 22222, FileTransfer: "both"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"ticket": ticket})
	}))
	defer srv.Close()
	dir := t.TempDir()
	session, tool := filepath.Join(dir, "session.json"), filepath.Join(dir, "tool")
	raw, _ := json.Marshal(cliSession{Server: srv.URL, Cookie: "c"})
	if err := os.WriteFile(session, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tool, []byte("#!/bin/sh\necho \"$@\"\nexit 7\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := runCLIWithIO(args, cliIO{Out: &out, Err: &errOut})
		return code, strings.TrimSpace(out.String()), errOut.String()
	}
	prefix := "-o StrictHostKeyChecking=accept-new -P 22222 "
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"sftp"}, prefix + "-- bstr_x@pam.example.com.au"},
		{[]string{"scp", "report.csv", ":/srv/"}, prefix + "-s -- ./report.csv bstr_x@pam.example.com.au:/srv/"},
		{[]string{"scp", "-r", ":/var/log/app", "-odd:name"}, prefix + "-s -r -- bstr_x@pam.example.com.au:/var/log/app ./-odd:name"},
	} {
		args := append([]string{tc.args[0], "--grant", "g", "--session-file", session, "--" + tc.args[0] + "-bin", tool}, tc.args[1:]...)
		if code, out, errOut := run(args...); code != 7 || out != tc.want {
			t.Errorf("%v: exit %d, ran %q, want %q\n%s", tc.args, code, out, tc.want, errOut)
		}
	}

	// A newer server also gives its key, and OpenSSH must then accept no other.
	ticket.HostPublicKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti"
	show := "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in UserKnownHostsFile=*) f=${a#*=}; f=${f#?}; cat \"${f%?}\"; echo \"$f\";; Strict*) echo \"$a\";; esac; done\n"
	if err := os.WriteFile(tool, []byte(show), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ssh", "sftp"} {
		_, out, errOut := run(name, "--grant", "g", "--session-file", session, "--"+name+"-bin", tool)
		lines := strings.Split(out, "\n")
		if len(lines) != 3 || lines[0] != "StrictHostKeyChecking=yes" || lines[1] != "sliprail "+ticket.HostPublicKey {
			t.Fatalf("%s did not pin the host key: %q %s", name, out, errOut)
		}
		if _, err := os.Stat(strings.TrimSuffix(lines[2], `"`)); !os.IsNotExist(err) {
			t.Errorf("%s left its known_hosts file behind: %v", name, err)
		}
	}

	for _, args := range [][]string{{"scp", "--grant", "g", "a", "b"}, {"scp", "--grant", "g", ":/a", ":/b"}, {"scp", "a", ":/b"}, {"sftp"}} {
		if code, _, errOut := run(args...); code != 2 || !strings.Contains(errOut, "usage:") {
			t.Errorf("%v: expected usage help, got exit %d %q", args, code, errOut)
		}
	}
	ticket.FileTransfer = ""
	if code, out, errOut := run("sftp", "--grant", "g", "--session-file", session, "--sftp-bin", tool); code != 1 || out != "" || !strings.Contains(errOut, "does not allow files") {
		t.Errorf("expected a clear refusal, got exit %d %q %q", code, out, errOut)
	}
}

func TestCLICanUseAnAutomationToken(t *testing.T) {
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		_, _ = w.Write([]byte(`{"credentials":[]}`))
	}))
	defer srv.Close()
	t.Setenv("SLIPRAIL_CLI_SESSION_FILE", filepath.Join(t.TempDir(), "none.json"))
	run := func() (int, string) {
		var out, errOut bytes.Buffer
		return runCLIWithIO([]string{"credentials"}, cliIO{Out: &out, Err: &errOut}), errOut.String()
	}
	t.Setenv("SLIPRAIL_CLI_TOKEN", "slp_abc")
	if code, errOut := run(); code == 0 || !strings.Contains(errOut, "SLIPRAIL_CLI_SERVER") {
		t.Fatalf("a token without a server: exit %d, %q", code, errOut)
	}
	t.Setenv("SLIPRAIL_CLI_SERVER", srv.URL)
	if code, errOut := run(); code != 0 || got.Get("Authorization") != "Bearer slp_abc" || got.Get("Cookie") != "" {
		t.Fatalf("exit %d, sent %v, %q", code, got, errOut)
	}
	t.Setenv("SLIPRAIL_CLI_TOKEN", "sliprail_session=stolen")
	if code, errOut := run(); code == 0 || strings.Contains(errOut, "stolen") {
		t.Fatalf("something else in place of a token: exit %d, %q", code, errOut)
	}
}
