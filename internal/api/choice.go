package api

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/jusso-dev/sliprail/internal/pam"
)

var (
	requestStatuses = []string{string(pam.RequestPending), string(pam.RequestApproved), string(pam.RequestDenied), string(pam.RequestExpired), string(pam.RequestRevoked)}
	sessionStatuses = []string{string(pam.SessionActive), string(pam.SessionEnded), string(pam.SessionKilled), string(pam.SessionExpired), string(pam.SessionFailed)}
	protocols       = []string{string(pam.ProtocolSSH), string(pam.ProtocolRDP), string(pam.ProtocolKubernetes), string(pam.ProtocolCloudCLI)}
)

// choice reads a filter that only takes certain values. Anything else is an error, because an empty list or an empty export would look like
// a true answer.
func choice(q url.Values, name string, allowed []string) (string, error) {
	value := strings.ToLower(strings.TrimSpace(q.Get(name)))
	if value != "" && !slices.Contains(allowed, value) {
		return "", fmt.Errorf("%s must be one of: %s", name, strings.Join(allowed, ", "))
	}
	return value, nil
}

// sessionChoices reads the filters of a list of sessions.
func sessionChoices(q url.Values) (status, protocol string, err error) {
	if status, err = choice(q, "status", sessionStatuses); err != nil {
		return "", "", err
	}
	protocol, err = choice(q, "protocol", protocols)
	return status, protocol, err
}
