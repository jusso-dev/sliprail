package sshproxy_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// startSFTPHost runs OpenSSH's own SFTP server behind a small SSH server.
func startSFTPHost(t *testing.T) (host string, port int) {
	t.Helper()
	var server string
	for _, path := range []string{"/usr/libexec/sftp-server", "/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server", "/usr/lib/ssh/sftp-server"} {
		if _, err := os.Stat(path); err == nil {
			server = path
		}
	}
	for _, tool := range []string{"sftp", "scp"} {
		if _, err := exec.LookPath(tool); err != nil || server == "" {
			t.Skip("needs the OpenSSH client and SFTP server")
		}
	}
	return startHost(t, func(ch ssh.Channel, req *ssh.Request) {
		if req.Type != "subsystem" {
			_ = req.Reply(false, nil)
			return
		}
		_ = req.Reply(true, nil)
		cmd := exec.Command(server)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, ch.Stderr()
		_ = cmd.Run()
		_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
		_ = ch.Close()
	})
}

func allowFiles(mode pam.FileTransfer) func(*config.Config, *pam.TargetInput) {
	return func(_ *config.Config, in *pam.TargetInput) {
		in.Metadata = map[string]string{pam.MetadataFileTransfer: string(mode)}
	}
}

// openssh runs a real OpenSSH client through Sliprail. HOST in the arguments becomes the address.
func (n *nativeSSH) openssh(tool, stdin string, args ...string) (string, error) {
	n.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	full := []string{"-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-P", strconv.Itoa(n.addr.Port)}
	address := n.ticket().Token + "@127.0.0.1"
	for _, arg := range args {
		full = append(full, strings.ReplaceAll(arg, "HOST", address))
	}
	cmd := exec.CommandContext(ctx, tool, full...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		n.Fatalf("%s did not finish: %s", tool, out)
	}
	return string(out), err
}

// events returns the audit events with exactly this action, oldest first.
func (n *nativeSSH) events(action string) []audit.Event {
	n.Helper()
	found, err := n.audit.Query(context.Background(), audit.QueryFilter{Action: action, Limit: 500}, true)
	if err != nil {
		n.Fatalf("read the audit log: %v", err)
	}
	return slices.DeleteFunc(found, func(e audit.Event) bool { return e.Action != action })
}

func fileSum(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestRealSFTPClientTransfersAreCheckedAndLogged(t *testing.T) {
	host, port := startSFTPHost(t)
	n := newNativeSSH(t, host, port, allowFiles(pam.FileTransferBoth))
	remote, local := t.TempDir(), t.TempDir()
	contents := bytes.Repeat([]byte("Sovereign by design.\n"), 100_000) // about 2 MB, so many packets are in flight
	source, back := filepath.Join(local, "source.txt"), filepath.Join(local, "back.txt")
	if err := os.WriteFile(source, contents, 0o600); err != nil {
		t.Fatal(err)
	}

	batch := fmt.Sprintf("cd %s\nput %s up.txt\nget up.txt %s\nmkdir old\nrename up.txt old/moved.txt\nls old\nrm old/moved.txt\nrmdir old\nbye\n", remote, source, back)
	out, err := n.openssh("sftp", batch, "-b", "-", "HOST")
	if err != nil {
		t.Fatalf("sftp: %v\n%s", err, out)
	}
	if got, _ := os.ReadFile(back); !bytes.Equal(got, contents) {
		t.Fatalf("the file came back different: %d bytes, want %d", len(got), len(contents))
	}
	if strings.Contains(out, "closed by remote host") {
		t.Errorf("a transfer that worked should not look like a dropped connection:\n%s", out)
	}
	if !strings.Contains(out, "old/moved.txt") {
		t.Fatalf("expected a directory listing, got %s", out)
	}

	ses := n.sealedSession()
	if ses.Status != pam.SessionEnded {
		t.Fatalf("expected an ordinary end, got %+v", ses)
	}
	moved := n.events("session.file_transferred")
	if len(moved) != 2 {
		t.Fatalf("expected an upload and a download, got %+v", moved)
	}
	for i, direction := range []string{"upload", "download"} {
		d := moved[i].Details
		if d["direction"] != direction || d["sha256"] != fileSum(contents) || d["bytes"] != float64(len(contents)) ||
			d["client_mode"] != "native_sftp" || moved[i].SessionID != ses.ID || !strings.HasSuffix(fmt.Sprint(d["path"]), "/up.txt") {
			t.Errorf("%s: unexpected event %+v", direction, moved[i])
		}
	}
	commands, err := n.pam.ListSessionCommands(context.Background(), ses.ID)
	if err != nil {
		t.Fatal(err)
	}
	var verbs []string
	for _, c := range commands {
		verbs = append(verbs, strings.Fields(c.Command)[1])
	}
	for _, want := range []string{"put", "get", "mkdir", "rename", "ls", "rm", "rmdir"} {
		if !slices.Contains(verbs, want) {
			t.Errorf("%s was not logged, got %q", want, verbs)
		}
	}
	recording, verified, err := readBack(n.pam, ses.ID)
	if err != nil || !strings.Contains(recording, "Uploaded ") || !strings.Contains(recording, fileSum(contents)) {
		t.Errorf("the recording does not describe the transfers: %v\n%s", err, recording)
	}
	if !verified {
		t.Error("the recording does not verify")
	}
}

func TestRealSCPFollowsTheTargetsFileTransferSetting(t *testing.T) {
	host, port := startSFTPHost(t)
	remote := filepath.Join(t.TempDir(), "remote.txt")
	local := filepath.Join(t.TempDir(), "local.txt")
	if err := os.WriteFile(remote, []byte("from the host"), 0o600); err != nil {
		t.Fatal(err)
	}
	for mode, allowed := range map[pam.FileTransfer]struct{ down, up bool }{
		pam.FileTransferOff: {}, pam.FileTransferDownload: {down: true}, pam.FileTransferUpload: {up: true}, pam.FileTransferBoth: {true, true},
	} {
		t.Run(string(mode), func(t *testing.T) {
			n := newNativeSSH(t, host, port, allowFiles(mode))
			got := filepath.Join(t.TempDir(), "got.txt")
			if out, err := n.openssh("scp", "", "HOST:"+remote, got); (err == nil) != allowed.down {
				t.Errorf("download allowed %v, got %v\n%s", allowed.down, err, out)
			}
			if _, err := os.Stat(got); (err == nil) != allowed.down {
				t.Errorf("download allowed %v, but the local file says otherwise: %v", allowed.down, err)
			}
			if err := os.WriteFile(local, []byte("from "+string(mode)), 0o600); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(t.TempDir(), "sent.txt")
			if out, err := n.openssh("scp", "", local, "HOST:"+dest); (err == nil) != allowed.up {
				t.Errorf("upload allowed %v, got %v\n%s", allowed.up, err, out)
			}
			if _, err := os.Stat(dest); (err == nil) != allowed.up {
				t.Errorf("upload allowed %v, but the host's file says otherwise: %v", allowed.up, err)
			}
			refused := len(n.events("session.file_refused")) + len(n.events("session.bastion_channel_refused"))
			if want := 2 - len(n.events("session.file_transferred")); refused != want {
				t.Errorf("expected %d refusals to be logged, got %d", want, refused)
			}
		})
	}
}

func TestCommandRulesAlsoStopFileTransfers(t *testing.T) {
	host, port := startSFTPHost(t)
	n := newNativeSSH(t, host, port, allowFiles(pam.FileTransferBoth))
	secret := filepath.Join(t.TempDir(), "payroll.csv")
	if err := os.WriteFile(secret, []byte("salaries"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := n.pam.CreateCommandPolicy(context.Background(), n.admin, "", pam.CreateCommandPolicyInput{
		Name: "no-payroll", Pattern: `payroll\.csv`, Action: pam.PolicyActionKill, Reason: "Payroll must stay on the host",
	}); err != nil {
		t.Fatal(err)
	}
	got := filepath.Join(t.TempDir(), "got.csv")
	out, err := n.openssh("scp", "", "HOST:"+secret, got)
	if err == nil || !strings.Contains(out, "Payroll must stay on the host") {
		t.Fatalf("expected the rule to stop the copy and say why, got %v\n%s", err, out)
	}
	if b, _ := os.ReadFile(got); len(b) > 0 {
		t.Fatalf("contents got through: %q", b)
	}
	if ses := n.sealedSession(); ses.Status != pam.SessionKilled || ses.TerminatedBy != "system:policy" {
		t.Fatalf("expected the session to be killed by the rule, got %+v", ses)
	}
	if len(n.events("session.policy_killed")) != 1 || len(n.events("session.file_transferred")) != 0 {
		t.Fatal("expected one policy event and no transfer")
	}
}
