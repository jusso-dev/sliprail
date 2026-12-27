package rdp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/pam"
)

const checkTimeout = 8 * time.Second

// TestConnection checks what a desktop needs before anyone signs in: guacd, Network Level Authentication, and a certificate that this
// server trusts. It sends no password, because a sign-in can end the session of somebody who uses the same account.
func (s *Service) TestConnection(ctx context.Context, _ *auth.User, target pam.Target, _ string) (summary string, err error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	if addr := strings.TrimSpace(s.cfg.GuacdAddr); addr != "" {
		conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
		if err != nil {
			return "The host answers, but guacd does not. Check that guacd is running, and SLIPRAIL_GUACD_ADDR", err
		}
		_ = conn.Close()
	}
	return checkDesktop(ctx, target.Hostname, target.Port, authorities(), time.Now())
}

// authorities returns the certificate authorities that this server trusts now. Go reads them only once, so without this, somebody who has
// just added one would have to restart Sliprail and end every session. It returns nil for the list of Go.
func authorities() *x509.CertPool {
	if runtime.GOOS != "linux" {
		return nil
	}
	for _, file := range []string{os.Getenv("SSL_CERT_FILE"), "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"} {
		if raw, err := os.ReadFile(file); err == nil {
			if pool := x509.NewCertPool(); pool.AppendCertsFromPEM(raw) {
				return pool
			}
		}
	}
	return nil
}

// What a client and a server of Remote Desktop agree on first, from [MS-RDPBCGR] 2.2.1.1 and 2.2.1.2.
const (
	protocolTLS    = 1
	protocolNLA    = 2
	protocolNLAEx  = 8
	negotiationYes = 2
	negotiationNo  = 3

	errorNoCertificate = 3
)

// checkDesktop looks at how a host wants to talk, and at its certificate. Without roots, it uses the authorities that this server trusts.
func checkDesktop(ctx context.Context, host string, port int, roots *x509.CertPool, now time.Time) (summary string, err error) {
	host = strings.Trim(strings.TrimSpace(host), "[]")
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return "The host no longer answers", err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	kind, value, err := negotiate(conn)
	switch {
	case err != nil:
		return "The port answers, but not like Remote Desktop. Check the port", err
	case kind == negotiationNo && value == errorNoCertificate:
		return "Remote Desktop has no certificate on this host. Give it one, as the remote desktop guide says", errors.New("the host reports SSL_CERT_NOT_ON_SERVER")
	case kind == negotiationNo:
		return "The host refuses a secure connection. Check its settings for Remote Desktop", fmt.Errorf("the host reports the negotiation failure %d", value)
	case value != protocolNLA && value != protocolNLAEx:
		return "The host does not offer Network Level Authentication, which Sliprail needs. Turn it on there", fmt.Errorf("the host chose protocol %d", value)
	}

	secure := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12, Time: func() time.Time { return now }})
	if err := secure.HandshakeContext(ctx); err != nil {
		var refused *tls.CertificateVerificationError
		if errors.As(err, &refused) && len(refused.UnverifiedCertificates) > 0 {
			return explainCertificate(refused.UnverifiedCertificates[0], host, now, refused.Err), refused.Err
		}
		return "The host and Sliprail could not agree on a secure connection", err
	}
	certificate := secure.ConnectionState().PeerCertificates[0]
	until := certificate.NotAfter.Format("2 January 2006")
	if left := certificate.NotAfter.Sub(now); left < 14*24*time.Hour {
		// A desktop still opens. But as a mere remark, nobody would see it among many targets.
		return fmt.Sprintf("The certificate of the host ends on %s. Renew it before then, or no desktop will open", until), fmt.Errorf("the certificate has %d days left", int(left.Hours()/24))
	}
	return fmt.Sprintf("The host is ready: Network Level Authentication is on, and this server trusts its certificate until %s. The password is not tested", until), nil
}

// negotiate asks for TLS or Network Level Authentication. The answer is what the host has chosen, or why it refuses.
func negotiate(conn io.ReadWriter) (kind byte, value uint32, err error) {
	request := []byte{
		3, 0, 0, 19, // the length of all of this
		14, 0xe0, 0, 0, 0, 0, 0, // a request to connect
		1, 0, 8, 0, protocolTLS | protocolNLA, 0, 0, 0,
	}
	if _, err := conn.Write(request); err != nil {
		return 0, 0, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return 0, 0, fmt.Errorf("no answer to the request to connect: %w", err)
	}
	length := int(binary.BigEndian.Uint16(head[2:]))
	if head[0] != 3 || length < 11 || length > 512 {
		return 0, 0, fmt.Errorf("the answer begins with % x", head)
	}
	rest := make([]byte, length-4)
	if _, err := io.ReadFull(conn, rest); err != nil {
		return 0, 0, fmt.Errorf("the answer is not complete: %w", err)
	}
	if rest[1]&0xf0 != 0xd0 {
		return 0, 0, fmt.Errorf("the host did not accept the connection (% x)", rest)
	}
	if len(rest) < 15 { // a very old host answers without choosing anything
		return negotiationYes, 0, nil
	}
	return rest[7], binary.LittleEndian.Uint32(rest[11:]), nil
}

// explainCertificate says what is wrong with a certificate and what to do about it.
func explainCertificate(certificate *x509.Certificate, host string, now time.Time, err error) string {
	var wrongName x509.HostnameError
	var unknown x509.UnknownAuthorityError
	switch {
	case now.After(certificate.NotAfter):
		return fmt.Sprintf("The certificate of the host ended on %s. Renew it", certificate.NotAfter.Format("2 January 2006"))
	case now.Before(certificate.NotBefore):
		return fmt.Sprintf("The certificate of the host is valid only from %s. Check the clocks of both servers", certificate.NotBefore.Format("2 January 2006"))
	case slices.Equal(certificate.RawIssuer, certificate.RawSubject):
		return "The host uses a certificate that it made itself. Give it one from your certificate authority, as the remote desktop guide says"
	case errors.As(err, &wrongName) && len(certificate.DNSNames)+len(certificate.IPAddresses) == 0:
		return "The certificate of the host has no name for clients (subject alternative name). Issue another one with " + host + " in it"
	case errors.As(err, &wrongName):
		names := slices.Clone(certificate.DNSNames)
		for _, ip := range certificate.IPAddresses {
			names = append(names, ip.String())
		}
		return fmt.Sprintf("The certificate is for %s, not for %s. Use that name as the host of this target, or issue another certificate", strings.Join(names[:min(len(names), 5)], ", "), host)
	case errors.As(err, &unknown):
		return fmt.Sprintf("This server does not trust the authority of the certificate, %s. Add it, as the remote desktop guide says", certificate.Issuer.String())
	}
	return "This server does not trust the certificate of the host"
}
