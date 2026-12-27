package broker

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Destination is where a session is about to send a credential.
type Destination struct {
	TargetID   string
	TargetName string
	Host       string
	Port       int
}

// ErrHostNotAllowed means that whoever stored a credential limited it to other hosts.
var ErrHostNotAllowed = errors.New("this credential may not be used for that host")

const maxAllowedHosts = 100

var hostPattern = regexp.MustCompile(`^(\*\.)?[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$`)

// normaliseAllowedHosts tidies a list of hosts such as "db-01.example.com.au, *.corp.example:22, 10.0.0.5". An
// empty list means any host. The port is optional.
func normaliseAllowedHosts(raw string) (string, error) {
	fields := strings.FieldsFunc(strings.ToLower(raw), func(r rune) bool { return r == ',' || r == ';' || r <= ' ' })
	if len(fields) > maxAllowedHosts {
		return "", fmt.Errorf("a credential can be limited to %d hosts at most", maxAllowedHosts)
	}
	for i, field := range fields {
		host, port := splitHost(field)
		_, ipErr := netip.ParseAddr(host)
		if len(host) > 253 || ipErr != nil && !hostPattern.MatchString(host) {
			return "", fmt.Errorf("%q is not a host name or address; use one such as db-01.example.com.au, *.example.com.au, or 10.0.0.5:22", field)
		}
		if port != "" {
			if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
				return "", fmt.Errorf("%q has an invalid port", field)
			}
			host = net.JoinHostPort(host, port)
		}
		fields[i] = host
	}
	return strings.Join(fields, ","), nil
}

func splitHost(entry string) (host, port string) {
	if h, p, err := net.SplitHostPort(entry); err == nil {
		return strings.TrimSuffix(h, "."), p
	}
	return strings.TrimSuffix(strings.Trim(entry, "[]"), "."), ""
}

// hostAllowed reports whether a credential limited to some hosts may be sent to this one.
func hostAllowed(allowed, host string, port int) bool {
	if allowed == "" {
		return true
	}
	host = strings.TrimSuffix(strings.Trim(strings.ToLower(strings.TrimSpace(host)), "[]"), ".")
	addr, ipErr := netip.ParseAddr(host)
	for _, entry := range strings.Split(allowed, ",") {
		want, wantPort := splitHost(entry)
		if wantPort != "" && wantPort != strconv.Itoa(port) {
			continue
		}
		if wantAddr, err := netip.ParseAddr(want); err == nil {
			if ipErr == nil && addr.Unmap() == wantAddr.Unmap() {
				return true
			}
			continue
		}
		if suffix, wildcard := strings.CutPrefix(want, "*"); wildcard && ipErr != nil && strings.HasSuffix(host, suffix) || want == host {
			return true
		}
	}
	return false
}
