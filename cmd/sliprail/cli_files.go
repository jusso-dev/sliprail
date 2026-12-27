package main

import (
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/sshproxy"
)

// runCLISFTP opens an interactive sftp session to a target.
func runCLISFTP(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli sftp", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	grantID := fs.String("grant", "", "Approved access request ID")
	bin := fs.String("sftp-bin", "sftp", "Path to the OpenSSH sftp client")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*grantID) == "" || fs.NArg() > 0 {
		fmt.Fprintln(streams.Err, "usage: sliprail cli sftp --grant <request-id>")
		return 2
	}
	ticket, err := fileTransferTicket(*sessionFile, *grantID)
	if err != nil {
		fmt.Fprintf(streams.Err, "sftp error: %v\n", err)
		return 1
	}
	return runFileTool(streams, *bin, ticket, nil, []string{ticket.SFTPAddress()})
}

// runCLISCP copies files to or from a target.
func runCLISCP(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli scp", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	grantID := fs.String("grant", "", "Approved access request ID")
	recursive := fs.Bool("r", false, "Copy a folder and everything in it")
	bin := fs.String("scp-bin", "scp", "Path to the OpenSSH scp client")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	source, destination := fs.Arg(0), fs.Arg(1)
	if strings.TrimSpace(*grantID) == "" || fs.NArg() != 2 || strings.HasPrefix(source, ":") == strings.HasPrefix(destination, ":") {
		fmt.Fprint(streams.Err, "usage: sliprail cli scp --grant <request-id> [-r] <source> <destination>\n"+
			"Start the path on the host with a colon, for example: report.csv :/srv/reports/\n")
		return 2
	}
	ticket, err := fileTransferTicket(*sessionFile, *grantID)
	if err != nil {
		fmt.Fprintf(streams.Err, "scp error: %v\n", err)
		return 1
	}
	paths := []string{source, destination}
	for i, path := range paths {
		if strings.HasPrefix(path, ":") {
			paths[i] = ticket.SFTPAddress() + path
		} else if !strings.HasPrefix(path, "/") {
			paths[i] = "./" + path // so that scp does not read a colon or a dash in a local name as something else
		}
	}
	options := []string{"-s"} // always use SFTP, which older versions of scp do not
	if *recursive {
		options = append(options, "-r")
	}
	return runFileTool(streams, *bin, ticket, options, paths)
}

func fileTransferTicket(sessionFile, grantID string) (sshproxy.BastionTicket, error) {
	sess, _, err := loadCLISession(sessionFile)
	if err != nil {
		return sshproxy.BastionTicket{}, err
	}
	var out struct {
		Ticket sshproxy.BastionTicket `json:"ticket"`
	}
	path := fmt.Sprintf("/api/v1/requests/%s/ssh-bastion-ticket", url.PathEscape(strings.TrimSpace(grantID)))
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, path, nil, &out); err != nil {
		return sshproxy.BastionTicket{}, err
	}
	if out.Ticket.FileTransfer == "" {
		return sshproxy.BastionTicket{}, fmt.Errorf("%s does not allow files to be copied; an admin can turn it on in the target's settings", out.Ticket.TargetName)
	}
	return out.Ticket, nil
}

// pinHostKey returns the options that make OpenSSH accept only the key that Sliprail's API gave for its native
// SSH port. Without them, OpenSSH trusts whichever key it sees first. The operator's known_hosts is not touched.
func pinHostKey(ticket sshproxy.BastionTicket) (options []string, forget func(), err error) {
	if ticket.HostPublicKey == "" { // an older server
		return []string{"-o", "StrictHostKeyChecking=accept-new"}, func() {}, nil
	}
	if _, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ticket.HostPublicKey)); err != nil || strings.ContainsAny(ticket.HostPublicKey, "\r\n") {
		return nil, nil, errors.New("the server sent a host key that cannot be read")
	}
	dir, err := os.MkdirTemp("", "sliprail-ssh-")
	if err != nil {
		return nil, nil, err
	}
	forget = func() { _ = os.RemoveAll(dir) }
	file := filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(file, []byte("sliprail "+ticket.HostPublicKey+"\n"), 0o600); err != nil {
		forget()
		return nil, nil, err
	}
	return []string{
		"-o", "StrictHostKeyChecking=yes",
		"-o", "HostKeyAlias=sliprail",
		"-o", `UserKnownHostsFile="` + file + `"`,
		"-o", "GlobalKnownHostsFile=/dev/null",
	}, forget, nil
}

func runFileTool(streams cliIO, bin string, ticket sshproxy.BastionTicket, options, operands []string) int {
	fmt.Fprintf(streams.Err, "Connecting to %s through Sliprail (host key %s)\n", ticket.TargetName, ticket.HostFingerprint)
	hostKey, forget, err := pinHostKey(ticket)
	if err != nil {
		fmt.Fprintf(streams.Err, "%v\n", err)
		return 1
	}
	defer forget()
	args := append(append(hostKey, "-P", strconv.Itoa(ticket.BastionPort)), options...)
	cmd := exec.Command(bin, append(append(args, "--"), operands...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, streams.Out, streams.Err
	err = cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.ExitCode()
	}
	fmt.Fprintf(streams.Err, "could not run %s: %v\n", bin, err)
	return 1
}
