package broker

import (
	"bytes"
	"context"
	"fmt"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/jusso-dev/sliprail/internal/audit"
)

// readableNotTested is honest about the limits of a credential test: it does not contact the host.
const readableNotTested = "The secret is there and is not empty. To check that a host accepts it, test the target."

// label names a provider in messages for people.
func (p ProviderType) label() string {
	switch p {
	case ProviderLocal:
		return "Sliprail's own storage"
	case ProviderKeyring:
		return "Keyring"
	case ProviderAzureKeyVault:
		return "Azure Key Vault"
	}
	return string(p)
}

// CredentialTestResult summarises a zero-exposure server-side credential resolution and parsing probe.
// No secret material is ever returned in this struct.
type CredentialTestResult struct {
	CredentialID   string         `json:"credential_id"`
	CredentialName string         `json:"credential_name"`
	Provider       ProviderType   `json:"provider"`
	Kind           CredentialKind `json:"kind"`
	Username       string         `json:"username,omitempty"`
	Fingerprint    string         `json:"fingerprint,omitempty"`
	OK             bool           `json:"ok"`
	LatencyMS      int64          `json:"latency_ms"`
	Summary        string         `json:"summary"`
	Error          string         `json:"error,omitempty"`
}

// TestResolve resolves a credential through its configured vault/external provider, verifies the secret
// parses cleanly (computing SSH public-key fingerprint for keys), immediately wipes decrypted bytes from
// memory, and records an audited credential.tested event without ever returning secret material.
func (b *Broker) TestResolve(ctx context.Context, actor ActorContext, id string) (CredentialTestResult, error) {
	started := time.Now()
	rec, err := b.getRecord(ctx, id)
	if err != nil {
		return CredentialTestResult{}, err
	}

	res := CredentialTestResult{
		CredentialID:   rec.ID,
		CredentialName: rec.Name,
		Provider:       rec.Provider,
		Kind:           rec.Kind,
		Username:       rec.Username,
		Fingerprint:    rec.Fingerprint,
	}

	recordAudit := func() {
		if b.audit == nil {
			return
		}
		outcome := "failed"
		severity := "medium"
		if res.OK {
			outcome = "success"
			severity = "info"
		}
		_, _ = b.audit.Record(ctx, audit.Entry{
			Action:     "credential.tested",
			Outcome:    outcome,
			Severity:   severity,
			ActorID:    actor.UserID,
			ActorEmail: actor.Email,
			ActorRole:  actor.Role,
			ClientIP:   actor.ClientIP,
			Details: map[string]any{
				"credential_id":   rec.ID,
				"credential_name": rec.Name,
				"provider":        string(rec.Provider),
				"kind":            string(rec.Kind),
				"ok":              res.OK,
				"latency_ms":      res.LatencyMS,
				"fingerprint":     res.Fingerprint,
				"error":           res.Error,
			},
		})
	}

	provider, ok := b.getProvider(rec.Provider)
	if !ok {
		res.LatencyMS = time.Since(started).Milliseconds()
		res.Summary = "This server is not set up to read secrets from " + rec.Provider.label() + "."
		res.Error = res.Summary
		recordAudit()
		return res, nil
	}

	payload, err := provider.Resolve(ctx, rec)
	if err != nil {
		res.LatencyMS = time.Since(started).Milliseconds()
		res.Summary = "The secret could not be read from " + rec.Provider.label() + "."
		res.Error = err.Error()
		recordAudit()
		return res, nil
	}
	defer payload.Wipe()

	if payload.Username != "" {
		res.Username = payload.Username
	}

	switch rec.Kind {
	case KindSSHPrivateKey:
		if len(payload.PrivateKey) == 0 {
			res.LatencyMS = time.Since(started).Milliseconds()
			res.Summary = "The secret does not contain a private key."
			res.Error = res.Summary
			recordAudit()
			return res, nil
		}
		var signer ssh.Signer
		if len(payload.Passphrase) > 0 {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(payload.PrivateKey, payload.Passphrase)
		} else {
			signer, err = ssh.ParsePrivateKey(payload.PrivateKey)
		}
		if err != nil {
			res.LatencyMS = time.Since(started).Milliseconds()
			res.Summary = "The private key could not be read. Check that it is complete and that its passphrase is right."
			res.Error = err.Error()
			recordAudit()
			return res, nil
		}
		res.Fingerprint = ssh.FingerprintSHA256(signer.PublicKey())
		res.OK = true
		res.LatencyMS = time.Since(started).Milliseconds()
		res.Summary = fmt.Sprintf("The private key is valid (%s, %s). To check that a host accepts it, test the target.", signer.PublicKey().Type(), res.Fingerprint)
	case KindSSHPassword, KindRDPPassword:
		if len(bytes.TrimSpace(payload.Password)) == 0 {
			res.LatencyMS = time.Since(started).Milliseconds()
			res.Summary = "The password is empty."
			res.Error = res.Summary
			recordAudit()
			return res, nil
		}
		res.OK = true
		res.LatencyMS = time.Since(started).Milliseconds()
		res.Summary = readableNotTested
	case KindCloudToken, KindKubeToken:
		if len(bytes.TrimSpace(payload.Token)) == 0 {
			res.LatencyMS = time.Since(started).Milliseconds()
			res.Summary = "The token is empty."
			res.Error = res.Summary
			recordAudit()
			return res, nil
		}
		res.OK = true
		res.LatencyMS = time.Since(started).Milliseconds()
		res.Summary = readableNotTested
	default:
		res.OK = true
		res.LatencyMS = time.Since(started).Milliseconds()
		res.Summary = readableNotTested
	}

	recordAudit()
	return res, nil
}
