package rdp

import (
	"strconv"
	"strings"
)

// guacdErrors has a sentence for each error that guacd sends about a remote desktop, by how its text starts. The code of an error
// is not enough: a certificate that is not trusted and a name that does not exist have the same one.
// The texts are in src/protocols/rdp/error.c of guacamole-server.
var guacdErrors = []struct{ starts, means string }{
	{"Authentication failure", "The server did not accept the username or the password. Ask an administrator to check the credential of this target."},
	{"Credentials expired", "The password of this account has expired on the server. Ask an administrator to change it there and in the vault."},
	{"Access denied", "The server does not let this account in. Ask an administrator to check that it is not locked or disabled."},
	{"Insufficient privileges", "This account may not use remote desktop on the server. Ask an administrator to allow it there."},
	{"SSL/TLS connection failed", "The certificate of the server is not trusted, so the desktop was not opened. Ask an administrator to check it."},
	{"DNS lookup failed", "The name of the server was not found. Ask an administrator to check the host of this target."},
	{"Security negotiation failed", "The server did not agree to Network Level Authentication, which Sliprail needs. Ask an administrator to turn it on."},
	{"Server refused connection (", "The server did not accept the connection. Ask an administrator to check the host and the port, and that remote desktop is on."},
	{"Connection failed", "The server did not answer. Ask an administrator to check the host and the port, and that guacd can reach them."},
	{"Server refused connection", "The server refused to open a desktop. It may have too many open already."},

	{"Forcibly disconnected", "The desktop was disconnected on the server"},
	{"Logged off", "The account was signed out on the server"},
	{"Idle session time limit", "The server closed the desktop, because it was not used for too long"},
	{"Active session time limit", "The server closed the desktop at its own time limit"},
	{"Disconnected by other connection", "Someone else signed in to the server with the same account"},
}

// lostGuacd is for a desktop that ends because guacd has stopped, or was restarted.
const lostGuacd = "Sliprail lost the connection to guacd, the service that opens remote desktops. Open the desktop again. If that does not work, ask an administrator to check guacd."

// explainGuacdError turns an error from guacd into a sentence for the person at the desktop. A desktop that the server closed in the
// ordinary way, for example because someone signed out, has not failed.
func explainGuacdError(instr []string) (reason string, failed bool) {
	text, code := "", 0
	if len(instr) > 1 {
		text = strings.TrimSpace(instr[1])
	}
	if len(instr) > 2 {
		code, _ = strconv.Atoi(instr[2])
	}
	failed = code < 521 || code > 523 // 521 to 523: another connection took over, a time limit, and closed
	for _, known := range guacdErrors {
		if strings.HasPrefix(text, known.starts) {
			return known.means, failed
		}
	}
	return "The desktop was closed because of an error. Ask an administrator to check the log of guacd, the service that opens remote desktops.", failed
}
