package sshproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/api"
	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// ConnectionTestResult reports end-to-end TCP, SSH host-key, and server-side credential handshake health.
type ConnectionTestResult struct {
	TargetID           string `json:"target_id"`
	TargetName         string `json:"target_name"`
	Protocol           string `json:"protocol"`
	Hostname           string `json:"hostname"`
	Port               int    `json:"port"`
	OK                 bool   `json:"ok"`
	TCPReachable       bool   `json:"tcp_reachable"`
	LatencyMS          int64  `json:"latency_ms"`
	HostKeyFingerprint string `json:"host_key_fingerprint,omitempty"`
	HostKeyMatched     *bool  `json:"host_key_matched,omitempty"`
	AuthVerified       *bool  `json:"auth_verified,omitempty"`
	AuthMethod         string `json:"auth_method,omitempty"`
	Summary            string `json:"summary"`
	Error              string `json:"error,omitempty"`
}

// HostKeyProbeResult carries the SSH host key details retrieved from a remote server during key exchange.
type HostKeyProbeResult struct {
	Hostname    string `json:"hostname"`
	Port        int    `json:"port"`
	Fingerprint string `json:"fingerprint"`
	KeyType     string `json:"key_type"`
	PublicKey   string `json:"public_key"`
}

var errHostKeyCaptured = errors.New("host key captured")

// ProbeHostKey performs an unauthenticated SSH-2 key exchange against hostname:port to capture
// the server's presented public host key and SHA-256 fingerprint for administrator verification and pinning.
func ProbeHostKey(ctx context.Context, hostname string, port int) (HostKeyProbeResult, error) {
	hostname = strings.Trim(strings.TrimSpace(hostname), "[]")
	if hostname == "" || port < 1 || port > 65535 {
		return HostKeyProbeResult{}, errors.New("valid hostname and port are required")
	}

	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	addr := net.JoinHostPort(hostname, strconv.Itoa(port))
	var d net.Dialer
	netConn, err := d.DialContext(probeCtx, "tcp", addr)
	if err != nil {
		return HostKeyProbeResult{}, fmt.Errorf("connect to %s: %w", addr, err)
	}
	defer netConn.Close()

	if deadline, ok := probeCtx.Deadline(); ok {
		_ = netConn.SetDeadline(deadline)
	}

	var captured ssh.PublicKey
	cfg := &ssh.ClientConfig{
		User:              "sliprail-hostkey-probe",
		HostKeyAlgorithms: slices.Concat(hostKeyKinds...),
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			captured = key
			return errHostKeyCaptured
		},
		Timeout: 5 * time.Second,
	}

	c, _, _, handshakeErr := ssh.NewClientConn(netConn, addr, cfg)
	if c != nil {
		_ = c.Close()
	}
	if captured == nil {
		if handshakeErr != nil {
			return HostKeyProbeResult{}, fmt.Errorf("SSH host key handshake failed: %w", handshakeErr)
		}
		return HostKeyProbeResult{}, errors.New("remote host did not present an SSH host key")
	}

	return HostKeyProbeResult{
		Hostname:    hostname,
		Port:        port,
		Fingerprint: ssh.FingerprintSHA256(captured),
		KeyType:     captured.Type(),
		PublicKey:   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(captured))),
	}, nil
}

func (g *Gateway) handleProbeTargetHostKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	targetID := r.PathValue("id")

	target, err := g.pam.GetTarget(ctx, targetID)
	if err != nil {
		if errors.Is(err, pam.ErrTargetNotFound) {
			api.WriteError(w, http.StatusNotFound, err.Error())
			return
		}
		api.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}
	if target.Protocol != pam.ProtocolSSH {
		api.WriteError(w, http.StatusBadRequest, "host key probing is only supported for SSH targets")
		return
	}

	res, err := ProbeHostKey(ctx, target.Hostname, target.Port)
	if err != nil {
		if g.audit != nil {
			_, _ = g.audit.Record(ctx, audit.Entry{
				Action:     "target.host_key_probed",
				Outcome:    "failed",
				Severity:   "low",
				ActorID:    user.ID,
				ActorEmail: user.Email,
				ActorRole:  string(user.Role),
				TargetID:   target.ID,
				TargetName: target.Name,
				ClientIP:   auth.ClientIP(r),
				Details:    map[string]any{"error": err.Error()},
			})
		}
		api.WriteError(w, http.StatusBadGateway, "host key probe failed: "+err.Error())
		return
	}

	if g.audit != nil {
		_, _ = g.audit.Record(ctx, audit.Entry{
			Action:     "target.host_key_probed",
			Outcome:    "success",
			Severity:   "info",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			TargetID:   target.ID,
			TargetName: target.Name,
			ClientIP:   auth.ClientIP(r),
			Details: map[string]any{
				"hostname":    res.Hostname,
				"port":        res.Port,
				"key_type":    res.KeyType,
				"fingerprint": res.Fingerprint,
			},
		})
	}

	api.WriteJSON(w, http.StatusOK, map[string]any{"probe": res})
}

// FleetHealthReport has the results of the connection test for every SSH and RDP target.
type FleetHealthReport struct {
	CheckedAt       string                 `json:"checked_at"`
	Checked         int                    `json:"checked"`
	Passed          int                    `json:"passed"`
	Failed          int                    `json:"failed"`
	HostKeyDrift    int                    `json:"host_key_drift"`
	SkippedDisabled int                    `json:"skipped_disabled"`
	NotChecked      int                    `json:"not_checked"` // more than one run can do in time
	Results         []ConnectionTestResult `json:"results"`
}

func (g *Gateway) handleTestTargetConnection(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	clientIP := auth.ClientIP(r)
	targetID := r.PathValue("id")

	target, err := g.pam.GetTarget(ctx, targetID)
	if err != nil {
		if errors.Is(err, pam.ErrTargetNotFound) {
			api.WriteError(w, http.StatusNotFound, err.Error())
			return
		}
		api.WriteError(w, http.StatusBadRequest, err.Error())
		return
	}

	res := g.probeTargetConnection(ctx, user, target, clientIP)
	g.auditConnectionTest(ctx, user, target, clientIP, res)
	api.WriteJSON(w, http.StatusOK, map[string]any{"result": res})
}

func (g *Gateway) handleFleetHealthCheck(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	user := auth.UserFromContext(ctx)
	clientIP := auth.ClientIP(r)

	targets, err := g.pam.ListTargets(ctx)
	if err != nil {
		api.WriteError(w, http.StatusInternalServerError, "failed to load target inventory")
		return
	}

	const maxFleetTargets, atOnce = 300, 25 // so that it ends within the two minutes that a reverse proxy waits
	var toCheck []pam.Target
	skippedDisabled, notChecked := 0, 0
	for _, t := range targets {
		if t.Protocol != pam.ProtocolSSH && t.Protocol != pam.ProtocolRDP {
			continue
		}
		if !t.Enabled {
			skippedDisabled++
			continue
		}
		if len(toCheck) >= maxFleetTargets {
			notChecked++
			continue
		}
		toCheck = append(toCheck, t)
	}

	results := make([]ConnectionTestResult, len(toCheck))
	sem := make(chan struct{}, atOnce)
	var wg sync.WaitGroup
	aborted := false
	for i, target := range toCheck {
		select {
		case <-ctx.Done():
			aborted = true
		case sem <- struct{}{}:
			wg.Add(1)
			go func(idx int, tgt pam.Target) {
				defer wg.Done()
				defer func() { <-sem }()
				results[idx] = g.probeTargetConnection(ctx, user, tgt, clientIP)
			}(i, target)
		}
		if aborted {
			break
		}
	}
	wg.Wait()
	if aborted || ctx.Err() != nil {
		return
	}

	report := FleetHealthReport{
		CheckedAt:       time.Now().UTC().Format(time.RFC3339),
		Checked:         len(results),
		SkippedDisabled: skippedDisabled,
		NotChecked:      notChecked,
		Results:         results,
	}
	var failedNames []string
	for _, res := range results {
		if res.OK {
			report.Passed++
		} else {
			report.Failed++
			if len(failedNames) < 20 {
				failedNames = append(failedNames, res.TargetName)
			}
		}
		if res.HostKeyMatched != nil && !*res.HostKeyMatched {
			report.HostKeyDrift++
		}
	}

	if g.audit != nil {
		outcome := "success"
		severity := "info"
		if report.HostKeyDrift > 0 {
			outcome = "failed"
			severity = "high"
		} else if report.Failed > 0 {
			outcome = "failed"
			severity = "medium"
		}
		_, _ = g.audit.Record(ctx, audit.Entry{
			Action:     "targets.health_checked",
			Outcome:    outcome,
			Severity:   severity,
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			ClientIP:   clientIP,
			Reason: fmt.Sprintf(
				"Checked %d SSH and RDP targets: %d are ready, %d have a problem, %d have another host key, %d are paused, %d were not checked",
				report.Checked, report.Passed, report.Failed, report.HostKeyDrift, report.SkippedDisabled, report.NotChecked,
			),
			Details: map[string]any{
				"checked":          report.Checked,
				"passed":           report.Passed,
				"failed":           report.Failed,
				"host_key_drift":   report.HostKeyDrift,
				"skipped_disabled": report.SkippedDisabled,
				"not_checked":      report.NotChecked,
				"failed_targets":   failedNames,
			},
		})
	}

	api.WriteJSON(w, http.StatusOK, map[string]any{"report": report})
}

// ConnectionTest tries to sign in to a target of another type than SSH.
type ConnectionTest func(ctx context.Context, user *auth.User, target pam.Target, clientIP string) (summary string, err error)

// AddConnectionTest sets how to test targets of a type. Call it before the server starts.
func (g *Gateway) AddConnectionTest(protocol pam.Protocol, test ConnectionTest) {
	if g.connectionTests == nil {
		g.connectionTests = map[pam.Protocol]ConnectionTest{}
	}
	g.connectionTests[protocol] = test
}

func (g *Gateway) probeTargetConnection(ctx context.Context, user *auth.User, target pam.Target, clientIP string) ConnectionTestResult {
	res := ConnectionTestResult{
		TargetID:   target.ID,
		TargetName: target.Name,
		Protocol:   string(target.Protocol),
		Hostname:   target.Hostname,
		Port:       target.Port,
	}

	if err := ctx.Err(); err != nil {
		res.Error = "connection test cancelled: " + err.Error()
		res.Summary = "The test was cancelled"
		return res
	}

	testCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()

	addr := net.JoinHostPort(strings.Trim(strings.TrimSpace(target.Hostname), "[]"), strconv.Itoa(target.Port))
	start := time.Now()
	var dialer net.Dialer
	netConn, dialErr := dialer.DialContext(testCtx, "tcp", addr)
	res.LatencyMS = time.Since(start).Milliseconds()
	if dialErr != nil {
		res.Error = fmt.Sprintf("TCP connection to %s failed: %v", addr, dialErr)
		res.Summary = fmt.Sprintf("Nothing answers at %s", net.JoinHostPort(target.Hostname, strconv.Itoa(target.Port)))
		return res
	}
	res.TCPReachable = true

	if test := g.connectionTests[target.Protocol]; test != nil {
		_ = netConn.Close()
		summary, err := test(ctx, user, target, clientIP)
		res.OK, res.Summary = err == nil, summary
		if err != nil {
			res.Error = err.Error()
		}
		return res
	}
	if target.Protocol != pam.ProtocolSSH {
		_ = netConn.Close()
		res.OK = true
		res.Summary = fmt.Sprintf("Port %d answers (%d ms). Sliprail cannot test the sign-in for this type of target", target.Port, res.LatencyMS)
		return res
	}

	defer netConn.Close()
	if deadline, ok := testCtx.Deadline(); ok {
		_ = netConn.SetDeadline(deadline)
	}

	pinned := strings.TrimSpace(target.HostKeyFingerprint)
	if g.cfg.SSHStrictHostKey && pinned == "" {
		matched := false
		res.HostKeyMatched = &matched
		res.Error = "SSH strict host key pinning is enabled and this target has no pinned SHA-256 host key fingerprint; probe and pin it first"
		res.Summary = "The host answers, but its host key is not saved, so Sliprail did not send the credential"
		return res
	}

	actorCtx := broker.ActorContext{
		UserID:   user.ID,
		Email:    user.Email,
		Role:     string(user.Role),
		ClientIP: clientIP,
	}

	var (
		authMethods []ssh.AuthMethod
		sshUser     string
		wipeAuth    func()
	)
	if target.UseSSHCA {
		issued, certErr := g.broker.IssueEphemeralUserCert(
			testCtx, actorCtx, target.SSHCertPrincipal, target.ID, target.Name, "healthcheck", "", time.Now().UTC().Add(30*time.Second),
		)
		if certErr != nil {
			res.Error = "could not create an SSH certificate: " + certErr.Error()
			res.Summary = "The host answers, but Sliprail could not make a certificate"
			return res
		}
		defer issued.Wipe()
		sshUser = issued.Principal
		authMethods = []ssh.AuthMethod{ssh.PublicKeys(issued.Signer)}
		res.AuthMethod = "ssh_user_ca"
	} else if target.CredentialID != "" {
		payload, meta, resErr := g.broker.Resolve(testCtx, actorCtx, target.CredentialID, destination(target), "healthcheck", "")
		if resErr != nil {
			res.Error = "Credential brokering failed: " + resErr.Error()
			res.Summary = "The host answers, but Sliprail could not read the credential"
			return res
		}
		var buildErr error
		authMethods, sshUser, wipeAuth, buildErr = buildSSHAuthMethods(payload, meta)
		payload.Wipe()
		if buildErr != nil {
			res.Error = "SSH auth setup failed: " + buildErr.Error()
			res.Summary = "The host answers, but the credential does not work for SSH"
			return res
		}
		defer wipeAuth()
		res.AuthMethod = string(meta.Provider)
	} else {
		res.Error = "this target has no stored credential and does not use SSH certificates"
		res.Summary = "The host answers, but the target has no credential"
		return res
	}

	client, shown, hsErr := dialTarget(testCtx, netConn, addr, ssh.ClientConfig{User: sshUser, Auth: authMethods, Timeout: 5 * time.Second}, pinned)
	if wipeAuth != nil {
		wipeAuth()
	}
	if res.HostKeyFingerprint = shown; shown != "" {
		matched := !errors.Is(hsErr, errHostKeyMismatch)
		res.HostKeyMatched = &matched
	}
	if hsErr != nil {
		authOK := false
		res.AuthVerified = &authOK
		res.Error = hsErr.Error()
		if errors.Is(hsErr, errHostKeyMismatch) {
			res.Summary = "The host key is not the one that was saved"
		} else {
			res.Summary = g.whyNotAccepted(testCtx, hsErr, target)
		}
		return res
	}
	_ = client.Close()

	authOK := true
	res.AuthVerified = &authOK
	res.OK = true
	res.Summary = fmt.Sprintf("Sliprail can sign in (%d ms)", res.LatencyMS)
	return res
}

// whyNotAccepted says why a host that answers did not let Sliprail in.
func (g *Gateway) whyNotAccepted(ctx context.Context, err error, target pam.Target) string {
	switch text := err.Error(); {
	case strings.Contains(text, "no common algorithm"):
		return "The host answers, but its SSH settings and those of Sliprail have nothing in common"
	case !strings.Contains(text, "unable to authenticate"):
		return "The host answers, but the SSH connection failed"
	case target.UseSSHCA:
		if ca, caErr := g.broker.GetSSHCAInfo(ctx); caErr == nil && ca.Algorithm == ssh.KeyAlgoED25519 {
			return "The host did not accept the certificate. Run the setup script on it, and check that the user name exists there. If it is in FIPS mode, Sliprail needs an ECDSA signing key: see Hosts in FIPS mode in the deployment guide"
		}
		return "The host did not accept the certificate. Run the setup script on it, and check that the user name exists there"
	}
	return "The host answers, but it did not accept the credential"
}

func (g *Gateway) auditConnectionTest(ctx context.Context, user *auth.User, target pam.Target, clientIP string, res ConnectionTestResult) {
	if g.audit == nil {
		return
	}
	outcome := "success"
	severity := "info"
	if !res.OK {
		outcome = "failed"
		severity = "low"
	}
	_, _ = g.audit.Record(ctx, audit.Entry{
		Action:     "target.connection_tested",
		Outcome:    outcome,
		Severity:   severity,
		ActorID:    user.ID,
		ActorEmail: user.Email,
		ActorRole:  string(user.Role),
		TargetID:   target.ID,
		TargetName: target.Name,
		ClientIP:   clientIP,
		Reason:     res.Summary,
		Details: map[string]any{
			"tcp_reachable":        res.TCPReachable,
			"latency_ms":           res.LatencyMS,
			"auth_method":          res.AuthMethod,
			"host_key_fingerprint": res.HostKeyFingerprint,
			"error":                res.Error,
		},
	})
}

func destination(t pam.Target) broker.Destination {
	return broker.Destination{TargetID: t.ID, TargetName: t.Name, Host: t.Hostname, Port: t.Port}
}
