package k8sproxy

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// checkTimeout is how long the whole test of a cluster takes at most.
const checkTimeout = 10 * time.Second

// TestConnection signs in to a cluster as an operator would, and changes nothing there. The summary says in plain words what works, or
// what to put right. The error is what the cluster or the network answered.
func (s *Service) TestConnection(ctx context.Context, user *auth.User, target pam.Target, clientIP string) (summary string, err error) {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	if target.CredentialID == "" {
		return "The cluster answers, but the target has no token", errors.New("this target has no stored credential")
	}
	transport, err := newTransport(target)
	if err != nil {
		return "The CA certificate of this target cannot be read", err
	}
	defer transport.CloseIdleConnections()
	secret, meta, err := s.broker.Resolve(ctx, broker.ActorContext{UserID: user.ID, Email: user.Email, Role: string(user.Role), ClientIP: clientIP},
		target.CredentialID, broker.Destination{TargetID: target.ID, TargetName: target.Name, Host: target.Hostname, Port: target.Port}, "healthcheck", "")
	if err != nil {
		return "The cluster answers, but Sliprail could not read the token", err
	}
	defer secret.Wipe()
	if meta.Kind != broker.KindKubeToken || len(secret.Token) == 0 {
		return "The credential of this target is not a Kubernetes token", errors.New("it is a " + string(meta.Kind))
	}
	c := &checkClient{http: &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		base: "https://" + net.JoinHostPort(strings.Trim(target.Hostname, "[]"), strconv.Itoa(target.Port)), token: string(secret.Token)}
	group := impersonatedGroup(target)
	namespace := cmp.Or(strings.TrimSpace(target.Metadata["namespace"]), "default")

	// What may the operators' group do? The answer also shows that the token is accepted, and that it may act for a person.
	var rules reviewedRules
	status, message, err := c.review(ctx, "selfsubjectrulesreviews", "SelfSubjectRulesReview", map[string]any{"namespace": namespace}, http.Header{
		"Impersonate-User": {user.Email}, "Impersonate-Group": {group}}, &rules)
	switch {
	case err != nil:
		return describeTLS(err, target), err
	case status == http.StatusUnauthorized:
		return "The cluster does not accept the token", errors.New(message)
	case status == http.StatusForbidden && strings.Contains(message, `"groups"`):
		return fmt.Sprintf("The token may not use the group %s. Add it to resourceNames in the cluster role of Sliprail", group), errors.New(message)
	case status == http.StatusForbidden:
		return fmt.Sprintf("The cluster accepts the token, but the token may not act for %s. Check the cluster role of Sliprail and its binding. If the role lists people, add this one", user.Email), errors.New(message)
	case status != http.StatusCreated && status != http.StatusOK, rules.Kind != "SelfSubjectRulesReview":
		return "This does not look like the API server of a Kubernetes cluster", fmt.Errorf("HTTP %d %s", status, message)
	}

	// Could the token do more than it should? Then somebody who gets hold of it can bypass the cluster's permissions.
	var access struct {
		Status struct {
			Allowed bool `json:"allowed"`
		} `json:"status"`
	}
	status, message, err = c.review(ctx, "selfsubjectaccessreviews", "SelfSubjectAccessReview", map[string]any{
		"resourceAttributes": map[string]any{"verb": "impersonate", "resource": "groups", "name": "system:masters"}}, nil, &access)
	if err != nil || status != http.StatusCreated && status != http.StatusOK {
		return "Sliprail can sign in, but the cluster did not say what else the token may do", cmp.Or(err, fmt.Errorf("HTTP %d %s", status, message))
	}
	if access.Status.Allowed {
		return "Sliprail can sign in, but the token is too powerful: it may use any group, also system:masters. Limit the cluster role of Sliprail with resourceNames",
			errors.New("the token may impersonate the group system:masters, which bypasses the permissions of the cluster")
	}

	// The person who tests is often an administrator of the cluster too. So what counts is what somebody unknown may do in the group. If
	// the token may only act for certain people, there is no way to ask that.
	var others reviewedRules
	if status, _, err := c.review(ctx, "selfsubjectrulesreviews", "SelfSubjectRulesReview", map[string]any{"namespace": namespace}, http.Header{
		"Impersonate-User": {"sliprail-connection-test"}, "Impersonate-Group": {group}}, &others); err == nil && status == http.StatusCreated && others.Kind == rules.Kind {
		rules = others
	}
	summary = "Sliprail can sign in to the cluster"
	if !rules.useful() && !rules.Status.Incomplete {
		summary += fmt.Sprintf(", but the group %s may do nothing in the namespace %s yet. Bind a role to it", group, namespace)
	}
	return summary, nil
}

// reviewedRules is what a cluster says about the permissions of someone.
type reviewedRules struct {
	Kind   string `json:"kind"`
	Status struct {
		Incomplete    bool `json:"incomplete"`
		ResourceRules []struct {
			APIGroups []string `json:"apiGroups"`
		} `json:"resourceRules"`
	} `json:"status"`
}

// useful reports whether these are more than what everyone may do, which is to ask about themselves.
func (r reviewedRules) useful() bool {
	for _, rule := range r.Status.ResourceRules {
		if slices.ContainsFunc(rule.APIGroups, func(g string) bool { return g != "authorization.k8s.io" && g != "authentication.k8s.io" }) {
			return true
		}
	}
	return false
}

func impersonatedGroup(target pam.Target) string {
	return cmp.Or(strings.TrimSpace(target.Metadata["impersonate_group"]), defaultGroup)
}

type checkClient struct {
	http        *http.Client
	base, token string
}

// review asks the cluster a question about the one who asks. It returns the message of the cluster if the answer is no.
func (c *checkClient) review(ctx context.Context, resource, kind string, spec map[string]any, as http.Header, out any) (status int, message string, err error) {
	body, err := json.Marshal(map[string]any{"apiVersion": "authorization.k8s.io/v1", "kind": kind, "spec": spec})
	if err != nil {
		return 0, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/apis/authorization.k8s.io/v1/"+resource, bytes.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	for name, values := range as {
		req.Header[name] = values
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 4<<20))
	if err != nil {
		return 0, "", err
	}
	if res.StatusCode == http.StatusOK || res.StatusCode == http.StatusCreated {
		if err := json.Unmarshal(raw, out); err != nil {
			return http.StatusBadGateway, "the answer is not JSON", nil
		}
		return res.StatusCode, "", nil
	}
	var problem struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(raw, &problem)
	message = strings.ReplaceAll(problem.Message, c.token, "[the token]") // it goes into the audit log
	return res.StatusCode, strings.ToValidUTF8(message[:min(len(message), 1000)], ""), nil
}

// describeTLS says why there is no secure connection.
func describeTLS(err error, target pam.Target) string {
	var unknown x509.UnknownAuthorityError
	var name x509.HostnameError
	var invalid x509.CertificateInvalidError
	var record tls.RecordHeaderError
	switch {
	case errors.As(err, &unknown) && target.Metadata[pam.MetadataCACertificate] == "":
		return "The cluster has a certificate from a CA of its own. Add the cluster's CA certificate to the target"
	case errors.As(err, &unknown):
		return "The certificate of the cluster does not belong to the CA certificate of this target"
	case errors.As(err, &name):
		return fmt.Sprintf("The certificate of the cluster is not for %s. Use a name or an address that is in it", target.Hostname)
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "The certificate of the cluster has expired, or a clock is wrong"
	case errors.As(err, &record), strings.Contains(err.Error(), "server gave HTTP response to HTTPS client"):
		return "The port answers without TLS, so it is not the API server"
	case errors.Is(err, context.DeadlineExceeded):
		return "The cluster did not answer in time"
	}
	return "The port answers, but there is no secure connection to the cluster"
}
