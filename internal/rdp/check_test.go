package rdp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// issue makes a certificate, signed by an authority or by itself.
func issue(t *testing.T, name string, names []string, from, until time.Time, by *tls.Certificate) *tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, DNSNames: names, NotBefore: from, NotAfter: until,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	parent, signer := template, any(key)
	if by != nil {
		parent, signer = by.Leaf, by.PrivateKey
	} else if len(names) == 0 {
		template.IsCA, template.BasicConstraintsValid, template.KeyUsage = true, true, x509.KeyUsageCertSign
		template.ExtKeyUsage = nil
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key, Leaf: leaf}
}

// desktopHost answers as Remote Desktop does at the start, and then shows a certificate.
func desktopHost(t *testing.T, answer []byte, certificate *tls.Certificate) (port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		request := make([]byte, 19)
		if _, err := io.ReadFull(conn, request); err != nil || request[5] != 0xe0 {
			return
		}
		_, _ = conn.Write(answer)
		if certificate != nil {
			_ = tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*certificate}, MinVersion: tls.VersionTLS12}).Handshake()
		}
		_, _ = io.Copy(io.Discard, conn)
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func chosen(kind, value byte) []byte {
	return []byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, kind, 0, 8, 0, value, 0, 0, 0}
}

func TestCheckDesktop(t *testing.T) {
	now := time.Now()
	from, until := now.Add(-time.Hour), now.Add(90*24*time.Hour)
	authority := issue(t, "Example Root CA", nil, from, until, nil)
	other := issue(t, "Another CA", nil, from, until, nil)
	roots := x509.NewCertPool()
	roots.AddCert(authority.Leaf)
	nla := chosen(negotiationYes, protocolNLA)
	for name, c := range map[string]struct {
		answer      []byte
		certificate *tls.Certificate
		ok          bool
		says        string
	}{
		"ready":                    {nla, issue(t, "win-01", []string{"localhost"}, from, until, authority), true, "trusts its certificate until " + until.UTC().Format("2 January 2006")},
		"ready, a newer host":      {chosen(negotiationYes, protocolNLAEx), issue(t, "win-01", []string{"localhost"}, from, until, authority), true, "The host is ready"},
		"ends soon":                {nla, issue(t, "win-01", []string{"localhost"}, from, now.Add(48*time.Hour), authority), false, "Renew it before then"},
		"made by Windows itself":   {nla, issue(t, "win-01", []string{"win-01"}, from, until, nil), false, "a certificate that it made itself"},
		"of an unknown authority":  {nla, issue(t, "win-01", []string{"localhost"}, from, until, other), false, "does not trust the authority of the certificate, CN=Another CA"},
		"for another name":         {nla, issue(t, "win-01", []string{"win-01.corp.example", "win-01"}, from, until, authority), false, "is for win-01.corp.example, win-01, not for localhost"},
		"without a name":           {nla, issue(t, "localhost", nil, from, until, authority), false, "has no name for clients"},
		"expired":                  {nla, issue(t, "win-01", []string{"localhost"}, from, now.Add(-time.Minute), authority), false, "ended on"},
		"not valid yet":            {nla, issue(t, "win-01", []string{"localhost"}, now.Add(time.Hour), until, authority), false, "is valid only from"},
		"without NLA":              {chosen(negotiationYes, protocolTLS), nil, false, "does not offer Network Level Authentication"},
		"an old host":              {[]byte{3, 0, 0, 11, 6, 0xd0, 0, 0, 0x12, 0x34, 0}, nil, false, "does not offer Network Level Authentication"},
		"no certificate at all":    {chosen(negotiationNo, errorNoCertificate), nil, false, "has no certificate on this host"},
		"refuses a secure channel": {chosen(negotiationNo, 2), nil, false, "refuses a secure connection"},
		"an SSH server":            {[]byte("SSH-2.0-OpenSSH_9.9\r\n"), nil, false, "not like Remote Desktop"},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			summary, err := checkDesktop(ctx, "localhost", desktopHost(t, c.answer, c.certificate), roots, now)
			if (err == nil) != c.ok || !strings.Contains(summary, c.says) {
				t.Errorf("got %q, %v, want %q", summary, err, c.says)
			}
		})
	}
}
