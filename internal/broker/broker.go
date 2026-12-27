package broker

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/google/uuid"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

// ProviderType identifies which credential backend holds the secret material.
type ProviderType string

const (
	ProviderLocal         ProviderType = "local"
	ProviderKeyring       ProviderType = "keyring"
	ProviderAzureKeyVault ProviderType = "azure_key_vault"
)

// CredentialKind classifies the secret protocol type.
type CredentialKind string

const (
	KindSSHPrivateKey CredentialKind = "ssh_private_key"
	KindSSHPassword   CredentialKind = "ssh_password"
	KindRDPPassword   CredentialKind = "rdp_password"
	KindCloudToken    CredentialKind = "cloud_token"
	KindKubeToken     CredentialKind = "kube_token"
)

// ErrNotFound is returned when a credential record does not exist.
var (
	// ErrNotFound indicates a requested credential ID does not exist.
	ErrNotFound = errors.New("credential not found")
	// ErrCredentialChanged refuses a change that is based on an older version of the credential, or on one that is gone.
	ErrCredentialChanged = errors.New("someone else has changed this credential, so look at it again before you change it")
	// ErrCredentialInUse indicates deletion was refused because one or more targets still reference this credential.
	ErrCredentialInUse = errors.New("credential is currently bound to one or more targets")
)

// CredentialMetadata is the API-safe representation of a credential.
// It deliberately omits all secret material so raw secrets are never exposed to clients.
type CredentialMetadata struct {
	ID                string         `json:"id"`
	Name              string         `json:"name"`
	Provider          ProviderType   `json:"provider"`
	Kind              CredentialKind `json:"kind"`
	Username          string         `json:"username"`
	ExternalRef       string         `json:"external_ref,omitempty"`
	Fingerprint       string         `json:"fingerprint,omitempty"`
	Description       string         `json:"description,omitempty"`
	AllowedHosts      string         `json:"allowed_hosts,omitempty"` // empty means any host
	CreatedBy         string         `json:"created_by,omitempty"`
	CreatedAt         string         `json:"created_at"`
	RotatedAt         string         `json:"rotated_at"`
	TargetsUsingCount int            `json:"targets_using_count"`
	BoundTargets      []string       `json:"bound_targets,omitempty"`
	ApprovalsEnded    int            `json:"approvals_ended,omitempty"` // by the change that was just made
}

// CredentialRecord is the internal database record including encrypted bytes for local vault entries.
type CredentialRecord struct {
	CredentialMetadata
	Ciphertext []byte
	Nonce      []byte
}

// SecretPayload holds decrypted or externally fetched secret material strictly in backend memory.
// Fields carry `json:"-"` to prevent accidental serialisation in API responses or logs.
type SecretPayload struct {
	Username   string `json:"-"`
	Domain     string `json:"-"`
	Password   []byte `json:"-"`
	PrivateKey []byte `json:"-"`
	Passphrase []byte `json:"-"`
	Token      []byte `json:"-"`

	allowedHosts string // for local credentials, sealed together with the secret
}

// Wipe zeros out in-memory secret buffers after handshake or brokering completes.
func (s *SecretPayload) Wipe() {
	if s == nil {
		return
	}
	vault.ZeroBytes(s.Password)
	vault.ZeroBytes(s.PrivateKey)
	vault.ZeroBytes(s.Passphrase)
	vault.ZeroBytes(s.Token)
	s.Password = nil
	s.PrivateKey = nil
	s.Passphrase = nil
	s.Token = nil
}

// localSecretEnvelope is the JSON structure sealed inside AES-256-GCM for ProviderLocal credentials.
type localSecretEnvelope struct {
	Username   string `json:"username,omitempty"`
	Domain     string `json:"domain,omitempty"`
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
	Token      string `json:"token,omitempty"`

	// AllowedHosts is sealed with the secret, so that changing the database does not widen it.
	AllowedHosts string `json:"allowed_hosts,omitempty"`
}

// CreateInput holds parameters for registering a new vaulted or external credential reference.
type CreateInput struct {
	Name        string         `json:"name"`
	Provider    ProviderType   `json:"provider"`
	Kind        CredentialKind `json:"kind"`
	Username    string         `json:"username"`
	Domain      string         `json:"domain,omitempty"`
	ExternalRef string         `json:"external_ref,omitempty"`
	Description string         `json:"description,omitempty"`
	Password    string         `json:"password,omitempty"`
	PrivateKey  string         `json:"private_key,omitempty"`
	Passphrase  string         `json:"passphrase,omitempty"`
	Token       string         `json:"token,omitempty"`

	// AllowedHosts limits where the credential may be sent, for example "db-01.example.com.au, *.corp.example:22".
	AllowedHosts string `json:"allowed_hosts,omitempty"`
}

// RotateInput updates the secret material or external reference of an existing credential.
type RotateInput struct {
	Username    string `json:"username,omitempty"`
	Domain      string `json:"domain,omitempty"`
	ExternalRef string `json:"external_ref,omitempty"`
	Password    string `json:"password,omitempty"`
	PrivateKey  string `json:"private_key,omitempty"`
	Passphrase  string `json:"passphrase,omitempty"`
	Token       string `json:"token,omitempty"`

	AllowedHosts *string `json:"allowed_hosts,omitempty"` // nil keeps the present limit
}

// ActorContext captures who initiated a credential operation for audit logging.
type ActorContext struct {
	UserID   string
	Email    string
	Role     string
	ClientIP string
}

// Provider resolves a CredentialRecord into in-memory secret material for server-side injection.
type Provider interface {
	Type() ProviderType
	Resolve(ctx context.Context, rec CredentialRecord) (*SecretPayload, error)
}

// Broker manages credential storage, encryption, rotation, and pluggable server-side resolution.
type Broker struct {
	db        *sql.DB
	cipher    *vault.Cipher
	audit     *audit.Logger
	mu        sync.RWMutex
	providers map[ProviderType]Provider

	accountChange func(ctx context.Context, tx *sql.Tx, actor ActorContext, credentialID, what string) (ended int, finish func(), err error)
}

// NewBroker constructs a credential broker with the built-in local AES-256-GCM provider
// plus any supplied external providers (such as Keyring and Azure Key Vault).
func NewBroker(st *store.Store, cipher *vault.Cipher, auditLog *audit.Logger, extraProviders ...Provider) *Broker {
	b := &Broker{
		db:        st.DB(),
		cipher:    cipher,
		audit:     auditLog,
		providers: make(map[ProviderType]Provider),
	}
	b.providers[ProviderLocal] = &LocalVaultProvider{cipher: cipher}
	for _, p := range extraProviders {
		if p != nil {
			b.providers[p.Type()] = p
		}
	}
	return b
}

// RegisterProvider attaches or replaces a credential provider adapter.
func (b *Broker) RegisterProvider(p Provider) {
	if p == nil {
		return
	}
	b.mu.Lock()
	b.providers[p.Type()] = p
	b.mu.Unlock()
}

func (b *Broker) getProvider(pt ProviderType) (Provider, bool) {
	b.mu.RLock()
	p, ok := b.providers[pt]
	b.mu.RUnlock()
	return p, ok
}

// Create validates and stores a credential (encrypted at rest for local vault entries).
func (b *Broker) Create(ctx context.Context, actor ActorContext, in CreateInput) (CredentialMetadata, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.Username = strings.TrimSpace(in.Username)
	in.Domain = strings.TrimSpace(in.Domain)
	in.ExternalRef = strings.TrimSpace(in.ExternalRef)
	in.Description = strings.TrimSpace(in.Description)

	if in.Name == "" {
		return CredentialMetadata{}, errors.New("credential name is required")
	}
	if len([]rune(in.Name)) > 128 || hasControlChar(in.Name) {
		return CredentialMetadata{}, errors.New("credential name must be at most 128 characters without control characters")
	}
	if len([]rune(in.Username)) > 128 || hasControlChar(in.Username) {
		return CredentialMetadata{}, errors.New("credential username must be at most 128 characters without control characters")
	}
	if len([]rune(in.Domain)) > 128 || hasControlChar(in.Domain) {
		return CredentialMetadata{}, errors.New("credential domain must be at most 128 characters without control characters")
	}
	if len([]rune(in.Description)) > 500 {
		return CredentialMetadata{}, errors.New("credential description cannot exceed 500 characters")
	}
	if len(in.ExternalRef) > 1024 || hasControlChar(in.ExternalRef) {
		return CredentialMetadata{}, errors.New("external_ref must be at most 1024 characters without control characters")
	}
	if err := validateProviderAndKind(in.Provider, in.Kind); err != nil {
		return CredentialMetadata{}, err
	}

	allowedHosts, err := normaliseAllowedHosts(in.AllowedHosts)
	if err != nil {
		return CredentialMetadata{}, err
	}
	in.AllowedHosts = allowedHosts

	id := uuid.NewString()
	now := store.FormatTime(store.NowUTC())

	var (
		ciphertext  []byte
		nonce       []byte
		fingerprint string
	)

	if in.Provider == ProviderLocal {
		ciphertext, nonce, fingerprint, err = b.sealLocalInput(id, in)
		if err != nil {
			return CredentialMetadata{}, err
		}
	} else {
		if in.ExternalRef == "" {
			return CredentialMetadata{}, fmt.Errorf("external_ref is required for %s credentials", in.Provider)
		}
	}

	_, err = b.db.ExecContext(ctx, `
		INSERT INTO credentials (
			id, name, provider, kind, username, external_ref, fingerprint,
			ciphertext, nonce, description, created_by, created_at, rotated_at, allowed_hosts
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, in.Name, string(in.Provider), string(in.Kind), in.Username, in.ExternalRef, fingerprint,
		ciphertext, nonce, in.Description, actor.Email, now, now, in.AllowedHosts,
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return CredentialMetadata{}, fmt.Errorf("credential name %q already exists", in.Name)
		}
		return CredentialMetadata{}, fmt.Errorf("store credential: %w", err)
	}

	meta := CredentialMetadata{
		ID:          id,
		Name:        in.Name,
		Provider:    in.Provider,
		Kind:        in.Kind,
		Username:    in.Username,
		ExternalRef: in.ExternalRef,
		Fingerprint: fingerprint,
		Description: in.Description,
		CreatedBy:   actor.Email,
		CreatedAt:   now,
		RotatedAt:   now,

		AllowedHosts: in.AllowedHosts,
	}

	if b.audit != nil {
		_, _ = b.audit.Record(ctx, audit.Entry{
			Action:     "credential.created",
			Outcome:    "success",
			ActorID:    actor.UserID,
			ActorEmail: actor.Email,
			ActorRole:  actor.Role,
			ClientIP:   actor.ClientIP,
			Details: map[string]any{
				"credential_id":   meta.ID,
				"credential_name": meta.Name,
				"provider":        string(meta.Provider),
				"kind":            string(meta.Kind),
				"fingerprint":     meta.Fingerprint,
				"allowed_hosts":   meta.AllowedHosts,
			},
		})
	}
	return meta, nil
}

// Rotate replaces the secret material (or external reference) of an existing credential.
func (b *Broker) Rotate(ctx context.Context, actor ActorContext, id string, in RotateInput) (CredentialMetadata, error) {
	rec, err := b.getRecord(ctx, id)
	if err != nil {
		return CredentialMetadata{}, err
	}

	now := store.FormatTime(store.NowUTC())
	username := rec.Username
	if strings.TrimSpace(in.Username) != "" {
		username = strings.TrimSpace(in.Username)
		if len([]rune(username)) > 128 || hasControlChar(username) {
			return CredentialMetadata{}, errors.New("credential username must be at most 128 characters without control characters")
		}
	}
	domain, domainBefore := strings.TrimSpace(in.Domain), ""
	if len([]rune(domain)) > 128 || hasControlChar(domain) {
		return CredentialMetadata{}, errors.New("credential domain must be at most 128 characters without control characters")
	}
	allowedHosts := rec.AllowedHosts
	if in.AllowedHosts != nil {
		if allowedHosts, err = normaliseAllowedHosts(*in.AllowedHosts); err != nil {
			return CredentialMetadata{}, err
		}
	}
	externalRef := rec.ExternalRef
	fingerprint := rec.Fingerprint
	ciphertext := rec.Ciphertext
	nonce := rec.Nonce

	if rec.Provider == ProviderLocal {
		// Keep the present domain and host limits unless they are replaced. The sealed copy is the one to trust.
		if b.cipher != nil && len(rec.Ciphertext) > 0 && len(rec.Nonce) > 0 {
			if existingPlain, openErr := b.cipher.Open(credentialAAD(rec.ID, rec.Kind), rec.Ciphertext, rec.Nonce); openErr == nil {
				var existingEnv localSecretEnvelope
				if json.Unmarshal(existingPlain, &existingEnv) == nil {
					domainBefore = strings.TrimSpace(existingEnv.Domain)
					if domain == "" {
						domain = domainBefore
					}
					if in.AllowedHosts == nil {
						allowedHosts = existingEnv.AllowedHosts
					}
				}
				vault.ZeroBytes(existingPlain)
			}
		}
		createIn := CreateInput{
			Name:       rec.Name,
			Provider:   rec.Provider,
			Kind:       rec.Kind,
			Username:   username,
			Domain:     domain,
			Password:   in.Password,
			PrivateKey: in.PrivateKey,
			Passphrase: in.Passphrase,
			Token:      in.Token,

			AllowedHosts: allowedHosts,
		}
		ciphertext, nonce, fingerprint, err = b.sealLocalInput(rec.ID, createIn)
		if err != nil {
			return CredentialMetadata{}, err
		}
	} else {
		if strings.TrimSpace(in.ExternalRef) == "" {
			return CredentialMetadata{}, errors.New("external_ref is required when updating an external credential")
		}
		externalRef = strings.TrimSpace(in.ExternalRef)
		if len(externalRef) > 1024 || hasControlChar(externalRef) {
			return CredentialMetadata{}, errors.New("external_ref must be at most 1024 characters without control characters")
		}
	}

	changes := map[string][2]string{}
	for name, value := range map[string][2]string{
		"username": {rec.Username, username}, "domain": {domainBefore, domain}, "external_ref": {rec.ExternalRef, externalRef},
	} {
		if value[0] != value[1] && !(name == "external_ref" && sameSecret(value[0], value[1])) {
			changes[name] = value
		}
	}
	hostsBefore, before := rec.AllowedHosts, rec
	rec.Username, rec.ExternalRef, rec.Fingerprint, rec.RotatedAt, rec.AllowedHosts = username, externalRef, fingerprint, now, allowedHosts
	finish := func() {}
	err = audit.Change(ctx, b.db, b.audit, func(tx *sql.Tx) ([]audit.Entry, error) {
		res, err := tx.ExecContext(ctx, `
			UPDATE credentials
			SET username = ?, external_ref = ?, fingerprint = ?, ciphertext = ?, nonce = ?, rotated_at = ?, allowed_hosts = ?
			WHERE id = ? AND username = ? AND external_ref = ? AND fingerprint = ?`,
			username, externalRef, fingerprint, ciphertext, nonce, now, allowedHosts, id, before.Username, before.ExternalRef, before.Fingerprint,
		)
		if err != nil {
			return nil, fmt.Errorf("rotate credential: %w", err)
		}
		if n, err := res.RowsAffected(); err == nil && n == 0 {
			return nil, ErrCredentialChanged
		}
		details := map[string]any{
			"credential_id":   rec.ID,
			"credential_name": rec.Name,
			"provider":        string(rec.Provider),
			"fingerprint":     rec.Fingerprint,
			"allowed_hosts":   rec.AllowedHosts,
			"previous_hosts":  hostsBefore,
		}
		if len(changes) > 0 { // it signs in to another account, which nobody has approved
			details["changes"] = changes
			if rec.ApprovalsEnded, finish, err = b.endApprovals(ctx, tx, actor, id, strings.Join(slices.Sorted(maps.Keys(changes)), ", ")); err != nil {
				return nil, err
			}
			details["approvals_ended"] = rec.ApprovalsEnded
		}
		return []audit.Entry{b.entry(actor, "credential.rotated", details)}, nil
	})
	if err != nil {
		return CredentialMetadata{}, err
	}
	finish()
	return rec.CredentialMetadata, nil
}

// List returns metadata for all registered credentials (never secret material).
func (b *Broker) List(ctx context.Context) ([]CredentialMetadata, error) {
	rows, err := b.db.QueryContext(ctx, `
		SELECT id, name, provider, kind, username, external_ref, fingerprint,
			description, created_by, created_at, rotated_at, allowed_hosts
		FROM credentials
		ORDER BY name ASC`)
	if err != nil {
		return nil, fmt.Errorf("list credentials: %w", err)
	}
	defer rows.Close()

	out := make([]CredentialMetadata, 0)
	for rows.Next() {
		var m CredentialMetadata
		var prov, kind string
		if err := rows.Scan(
			&m.ID, &m.Name, &prov, &kind, &m.Username, &m.ExternalRef, &m.Fingerprint,
			&m.Description, &m.CreatedBy, &m.CreatedAt, &m.RotatedAt, &m.AllowedHosts,
		); err != nil {
			return nil, fmt.Errorf("scan credential: %w", err)
		}
		m.Provider = ProviderType(prov)
		m.Kind = CredentialKind(kind)
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Populate bound target counts in a single lightweight pass (zero N+1 queries).
	usage := make(map[string][]string)
	uRows, uErr := b.db.QueryContext(ctx, `SELECT credential_id, name FROM targets WHERE credential_id IS NOT NULL AND credential_id != '' ORDER BY name ASC`)
	if uErr != nil {
		return nil, fmt.Errorf("list credential target bindings: %w", uErr)
	}
	defer uRows.Close()
	for uRows.Next() {
		var cid, tname string
		if err := uRows.Scan(&cid, &tname); err != nil {
			return nil, fmt.Errorf("scan credential target binding: %w", err)
		}
		usage[cid] = append(usage[cid], tname)
	}
	if err := uRows.Err(); err != nil {
		return nil, fmt.Errorf("iterate credential target bindings: %w", err)
	}
	for i := range out {
		if names := usage[out[i].ID]; len(names) > 0 {
			out[i].TargetsUsingCount = len(names)
			out[i].BoundTargets = names
		}
	}
	return out, nil
}

// Get returns API-safe metadata for one credential.
func (b *Broker) Get(ctx context.Context, id string) (CredentialMetadata, error) {
	rec, err := b.getRecord(ctx, id)
	if err != nil {
		return CredentialMetadata{}, err
	}
	return rec.CredentialMetadata, nil
}

// Delete removes a credential from the store, refusing if still bound to any target.
func (b *Broker) Delete(ctx context.Context, actor ActorContext, id string) error {
	return b.DeleteWithForce(ctx, actor, id, false)
}

// DeleteWithForce removes a credential from the store. When force is false and one or more targets
// reference the credential, it fails closed with ErrCredentialInUse. When force is true, bound
// targets are cleanly unbound before deletion in a single transaction.
func (b *Broker) DeleteWithForce(ctx context.Context, actor ActorContext, id string, force bool) error {
	rec, err := b.getRecord(ctx, id)
	if err != nil {
		return err
	}

	var boundTargets []string
	finish := func() {}
	err = audit.Change(ctx, b.db, b.audit, func(tx *sql.Tx) ([]audit.Entry, error) {
		rows, err := tx.QueryContext(ctx, `SELECT name FROM targets WHERE credential_id = ? ORDER BY name ASC`, id)
		if err != nil {
			return nil, fmt.Errorf("query bound targets: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				return nil, fmt.Errorf("scan bound targets: %w", err)
			}
			boundTargets = append(boundTargets, name)
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("iterate bound targets: %w", err)
		}
		details := map[string]any{
			"credential_id":   rec.ID,
			"credential_name": rec.Name,
			"provider":        string(rec.Provider),
		}
		if len(boundTargets) > 0 {
			if !force {
				return nil, fmt.Errorf("%w: %s (pass force=true to unbind and delete)", ErrCredentialInUse, strings.Join(boundTargets, ", "))
			}
			details["forced"], details["unbound_targets"] = true, boundTargets
			if details["approvals_ended"], finish, err = b.endApprovals(ctx, tx, actor, id, "deleted"); err != nil {
				return nil, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE targets SET credential_id = NULL WHERE credential_id = ?`, id); err != nil {
				return nil, fmt.Errorf("unbind credential from targets: %w", err)
			}
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM credentials WHERE id = ?`, id)
		if err != nil {
			return nil, fmt.Errorf("delete credential: %w", err)
		}
		if n, err := res.RowsAffected(); err == nil && n == 0 {
			return nil, ErrNotFound
		}
		return []audit.Entry{b.entry(actor, "credential.deleted", details)}, nil
	})
	if errors.Is(err, ErrCredentialInUse) && b.audit != nil {
		refused := b.entry(actor, "credential.delete_refused", map[string]any{"credential_id": rec.ID, "credential_name": rec.Name, "bound_targets": boundTargets})
		refused.Outcome, refused.Severity, refused.Reason = "refused", "medium", "Credential is still bound to active targets"
		_, _ = b.audit.Record(ctx, refused)
	}
	if err != nil {
		return err
	}
	finish()
	return nil
}

// secretVersion matches the version at the end of the address of a secret in Key Vault.
var secretVersion = regexp.MustCompile(`/[0-9a-fA-F]{32}/?$`)

// sameSecret reports whether two addresses are versions of one secret. A new version is a new password for the same
// account.
func sameSecret(a, b string) bool {
	return secretVersion.ReplaceAllString(a, "") == secretVersion.ReplaceAllString(b, "")
}

// OnAccountChange sets what happens to the approvals of the targets that use a credential when it starts to sign in to
// another account, or is deleted. It runs inside the transaction of that change. The function that it returns runs
// afterwards, and ends the open sessions.
func (b *Broker) OnAccountChange(fn func(ctx context.Context, tx *sql.Tx, actor ActorContext, credentialID, what string) (ended int, finish func(), err error)) {
	b.accountChange = fn
}

func (b *Broker) endApprovals(ctx context.Context, tx *sql.Tx, actor ActorContext, credentialID, what string) (ended int, finish func(), err error) {
	if b.accountChange == nil {
		return 0, func() {}, nil
	}
	return b.accountChange(ctx, tx, actor, credentialID, what)
}

func (b *Broker) entry(actor ActorContext, action string, details map[string]any) audit.Entry {
	return audit.Entry{Action: action, Outcome: "success", ActorID: actor.UserID, ActorEmail: actor.Email, ActorRole: actor.Role, ClientIP: actor.ClientIP, Details: details}
}

// Resolve retrieves secret material strictly for backend session brokering and logs an audit event.
// Callers MUST invoke payload.Wipe() once authentication completes.
func (b *Broker) Resolve(ctx context.Context, actor ActorContext, credentialID string, to Destination, sessionID, grantID string) (*SecretPayload, CredentialMetadata, error) {
	rec, err := b.getRecord(ctx, credentialID)
	if err != nil {
		return nil, CredentialMetadata{}, err
	}
	provider, ok := b.getProvider(rec.Provider)
	if !ok {
		return nil, CredentialMetadata{}, fmt.Errorf("credential provider %q is not configured", rec.Provider)
	}

	var payload *SecretPayload
	allowed := hostAllowed(rec.AllowedHosts, to.Host, to.Port)
	if allowed {
		if payload, err = provider.Resolve(ctx, rec); err == nil && !hostAllowed(payload.allowedHosts, to.Host, to.Port) {
			payload.Wipe()
			allowed = false
		}
	}
	if !allowed {
		if b.audit != nil {
			_, _ = b.audit.Record(ctx, audit.Entry{
				Action: "credential.host_refused", Outcome: "refused", Severity: "high", Reason: ErrHostNotAllowed.Error(),
				ActorID: actor.UserID, ActorEmail: actor.Email, ActorRole: actor.Role, ClientIP: actor.ClientIP,
				TargetID: to.TargetID, TargetName: to.TargetName, SessionID: sessionID, GrantID: grantID,
				Details: map[string]any{"credential_id": rec.ID, "credential_name": rec.Name, "host": to.Host, "port": to.Port, "allowed_hosts": rec.AllowedHosts},
			})
		}
		return nil, CredentialMetadata{}, fmt.Errorf("%w: %s is limited to %s", ErrHostNotAllowed, rec.Name, rec.AllowedHosts)
	}
	if err != nil {
		if b.audit != nil {
			_, _ = b.audit.Record(ctx, audit.Entry{
				Action:     "credential.brokered",
				Outcome:    "failed",
				Severity:   "medium",
				ActorID:    actor.UserID,
				ActorEmail: actor.Email,
				ActorRole:  actor.Role,
				TargetID:   to.TargetID,
				TargetName: to.TargetName,
				SessionID:  sessionID,
				GrantID:    grantID,
				ClientIP:   actor.ClientIP,
				Details: map[string]any{
					"credential_id": rec.ID,
					"provider":      string(rec.Provider),
					"error":         err.Error(),
				},
			})
		}
		return nil, CredentialMetadata{}, err
	}

	if payload.Username == "" {
		payload.Username = rec.Username
	}

	if b.audit != nil {
		if _, err := b.audit.Record(ctx, audit.Entry{
			Action:     "credential.brokered",
			Outcome:    "success",
			ActorID:    actor.UserID,
			ActorEmail: actor.Email,
			ActorRole:  actor.Role,
			TargetID:   to.TargetID,
			TargetName: to.TargetName,
			SessionID:  sessionID,
			GrantID:    grantID,
			ClientIP:   actor.ClientIP,
			Details: map[string]any{
				"credential_id":   rec.ID,
				"credential_name": rec.Name,
				"provider":        string(rec.Provider),
				"kind":            string(rec.Kind),
				"host":            to.Host,
				"port":            to.Port,
			},
		}); err != nil {
			payload.Wipe()
			return nil, CredentialMetadata{}, fmt.Errorf("the credential was not used, because its use could not be logged: %w", err)
		}
	}
	return payload, rec.CredentialMetadata, nil
}

func (b *Broker) getRecord(ctx context.Context, id string) (CredentialRecord, error) {
	var rec CredentialRecord
	var prov, kind string
	err := b.db.QueryRowContext(ctx, `
		SELECT id, name, provider, kind, username, external_ref, fingerprint,
			ciphertext, nonce, description, created_by, created_at, rotated_at, allowed_hosts
		FROM credentials WHERE id = ?`, id,
	).Scan(
		&rec.ID, &rec.Name, &prov, &kind, &rec.Username, &rec.ExternalRef, &rec.Fingerprint,
		&rec.Ciphertext, &rec.Nonce, &rec.Description, &rec.CreatedBy, &rec.CreatedAt, &rec.RotatedAt, &rec.AllowedHosts,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return CredentialRecord{}, ErrNotFound
	}
	if err != nil {
		return CredentialRecord{}, fmt.Errorf("load credential: %w", err)
	}
	rec.Provider = ProviderType(prov)
	rec.Kind = CredentialKind(kind)
	return rec, nil
}

func (b *Broker) sealLocalInput(id string, in CreateInput) (ciphertext, nonce []byte, fingerprint string, err error) {
	if b.cipher == nil {
		return nil, nil, "", errors.New("local vault cipher is not configured")
	}
	env := localSecretEnvelope{
		Username: in.Username,
		Domain:   strings.TrimSpace(in.Domain),

		AllowedHosts: in.AllowedHosts,
	}

	switch in.Kind {
	case KindSSHPrivateKey:
		if strings.TrimSpace(in.PrivateKey) == "" {
			return nil, nil, "", errors.New("private_key is required for ssh_private_key credentials")
		}
		keyBytes := []byte(in.PrivateKey)
		passBytes := []byte(in.Passphrase)
		fp, fpErr := vault.SSHKeyFingerprint(keyBytes, passBytes)
		vault.ZeroBytes(keyBytes)
		vault.ZeroBytes(passBytes)
		if fpErr != nil {
			return nil, nil, "", fpErr
		}
		fingerprint = fp
		env.PrivateKey = in.PrivateKey
		env.Passphrase = in.Passphrase
	case KindSSHPassword, KindRDPPassword:
		if in.Password == "" {
			return nil, nil, "", fmt.Errorf("password is required for %s credentials", in.Kind)
		}
		env.Password = in.Password
	case KindCloudToken, KindKubeToken:
		if in.Token == "" {
			return nil, nil, "", fmt.Errorf("token is required for %s credentials", in.Kind)
		}
		env.Token = in.Token
	default:
		return nil, nil, "", fmt.Errorf("unsupported credential kind: %s", in.Kind)
	}

	raw, err := json.Marshal(env)
	if err != nil {
		return nil, nil, "", fmt.Errorf("marshal local secret envelope: %w", err)
	}
	defer vault.ZeroBytes(raw)

	aad := credentialAAD(id, in.Kind)
	ciphertext, nonce, err = b.cipher.Seal(aad, raw)
	if err != nil {
		return nil, nil, "", err
	}
	return ciphertext, nonce, fingerprint, nil
}

func credentialAAD(id string, kind CredentialKind) []byte {
	return []byte("sliprail:credential:" + id + ":" + string(kind))
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validateProviderAndKind(p ProviderType, k CredentialKind) error {
	switch p {
	case ProviderLocal, ProviderKeyring, ProviderAzureKeyVault:
	default:
		return fmt.Errorf("unsupported credential provider %q", p)
	}
	switch k {
	case KindSSHPrivateKey, KindSSHPassword, KindRDPPassword, KindCloudToken, KindKubeToken:
	default:
		return fmt.Errorf("unsupported credential kind %q", k)
	}
	return nil
}

// LocalVaultProvider decrypts credentials stored inside Sliprail's SQLite database.
type LocalVaultProvider struct {
	cipher *vault.Cipher
}

func (p *LocalVaultProvider) Type() ProviderType {
	return ProviderLocal
}

func (p *LocalVaultProvider) Resolve(_ context.Context, rec CredentialRecord) (*SecretPayload, error) {
	if p.cipher == nil {
		return nil, errors.New("local vault cipher is not initialised")
	}
	if len(rec.Ciphertext) == 0 || len(rec.Nonce) == 0 {
		return nil, errors.New("local credential has no encrypted payload")
	}
	plain, err := p.cipher.Open(credentialAAD(rec.ID, rec.Kind), rec.Ciphertext, rec.Nonce)
	if err != nil {
		return nil, err
	}
	defer vault.ZeroBytes(plain)

	var env localSecretEnvelope
	if err := json.Unmarshal(plain, &env); err != nil {
		return nil, fmt.Errorf("decode vaulted credential payload: %w", err)
	}
	payload := &SecretPayload{
		Username:     env.Username,
		Domain:       env.Domain,
		allowedHosts: env.AllowedHosts,
	}
	if env.Password != "" {
		payload.Password = []byte(env.Password)
	}
	if env.PrivateKey != "" {
		payload.PrivateKey = []byte(env.PrivateKey)
	}
	if env.Passphrase != "" {
		payload.Passphrase = []byte(env.Passphrase)
	}
	if env.Token != "" {
		payload.Token = []byte(env.Token)
	}
	return payload, nil
}
