package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/store"
	"github.com/jusso-dev/sliprail/internal/vault"
)

const (
	totpPeriodSeconds = 30
	totpDigits        = 6
)

var (
	// ErrMFARequired signals that a local account has TOTP MFA enrolled and requires a 6-digit code.
	ErrMFARequired = errors.New("MFA verification code required")
	// ErrInvalidMFACode signals an invalid or already-used (replayed) 6-digit TOTP code.
	ErrInvalidMFACode = errors.New("invalid or already-used MFA verification code")
)

// TOTPEnrolment holds one-time setup material returned when a user begins enrolling an authenticator app.
type TOTPEnrolment struct {
	Secret     string `json:"secret"`
	OTPAuthURI string `json:"otpauth_uri"`
	Issuer     string `json:"issuer"`
	Account    string `json:"account"`
	Period     int    `json:"period"`
	Digits     int    `json:"digits"`
}

// GenerateTOTPSecret creates a fresh 160-bit Base32 TOTP secret (RFC 4226 / RFC 6238).
func GenerateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate totp entropy: %w", err)
	}
	defer vault.ZeroBytes(raw)
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

// ComputeTOTP calculates the RFC 6238 6-digit HMAC-SHA1 TOTP code for a given time step (unix / 30).
func ComputeTOTP(secretBase32 string, step int64) (string, error) {
	buf := []byte(secretBase32)
	defer vault.ZeroBytes(buf)
	return computeTOTPBytes(buf, step)
}

func computeTOTPBytes(secretBase32 []byte, step int64) (string, error) {
	if step < 0 {
		return "", errors.New("totp time step must be non-negative")
	}
	norm := make([]byte, 0, len(secretBase32))
	for _, b := range secretBase32 {
		switch b {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			if b >= 'a' && b <= 'z' {
				b -= 'a' - 'A'
			}
			norm = append(norm, b)
		}
	}
	defer vault.ZeroBytes(norm)

	noPad := base32.StdEncoding.WithPadding(base32.NoPadding)
	key := make([]byte, noPad.DecodedLen(len(norm)))
	defer vault.ZeroBytes(key)
	n, err := noPad.Decode(key, norm)
	if err != nil {
		n, err = base32.StdEncoding.Decode(key, norm)
		if err != nil {
			return "", fmt.Errorf("decode totp secret: %w", err)
		}
	}
	key = key[:n]
	if len(key) < 10 {
		return "", errors.New("totp secret must decode to at least 80 bits")
	}

	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))

	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(counter[:])
	sum := mac.Sum(nil)
	defer vault.ZeroBytes(sum)

	offset := sum[len(sum)-1] & 0x0f
	codeInt := (int(sum[offset]&0x7f) << 24) |
		(int(sum[offset+1]&0xff) << 16) |
		(int(sum[offset+2]&0xff) << 8) |
		int(sum[offset+3]&0xff)
	return fmt.Sprintf("%06d", codeInt%1_000_000), nil
}

// VerifyTOTP validates a 6-digit code within +/-1 30-second window and rejects any step <= lastUsedStep
// to prevent replay attacks within the same time step.
func VerifyTOTP(secretBase32, code string, now time.Time, lastUsedStep int64) (int64, bool) {
	buf := []byte(secretBase32)
	defer vault.ZeroBytes(buf)
	return verifyTOTPBytes(buf, code, now, lastUsedStep)
}

func verifyTOTPBytes(secretBase32 []byte, code string, now time.Time, lastUsedStep int64) (int64, bool) {
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' {
			return -1
		}
		return r
	}, strings.TrimSpace(code))
	if len(clean) != totpDigits {
		return 0, false
	}
	for i := 0; i < len(clean); i++ {
		if clean[i] < '0' || clean[i] > '9' {
			return 0, false
		}
	}

	curStep := now.UTC().Unix() / totpPeriodSeconds
	for delta := int64(-1); delta <= 1; delta++ {
		step := curStep + delta
		if step <= 0 || step <= lastUsedStep {
			continue
		}
		expected, err := computeTOTPBytes(secretBase32, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(clean), []byte(expected)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// BuildOTPAuthURI constructs a standard otpauth:// URI compatible with Microsoft Authenticator, 1Password, and Google Authenticator.
func BuildOTPAuthURI(issuer, accountEmail, secretBase32 string) string {
	cleanIssuer := strings.Map(func(r rune) rune {
		if r == ':' {
			return '-'
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(issuer))
	if cleanIssuer == "" {
		cleanIssuer = "Sliprail"
	}
	label := url.PathEscape(cleanIssuer + ":" + strings.TrimSpace(accountEmail))
	qs := url.Values{}
	qs.Set("secret", secretBase32)
	qs.Set("issuer", cleanIssuer)
	qs.Set("algorithm", "SHA1")
	qs.Set("digits", "6")
	qs.Set("period", "30")
	return "otpauth://totp/" + label + "?" + qs.Encode()
}

func totpSecretAAD(userID string) []byte {
	return []byte("sliprail:user_totp:" + userID)
}

// BeginTOTPEnrolment generates a new AES-256-GCM encrypted TOTP secret for user (pending confirmation).
func (s *Service) BeginTOTPEnrolment(ctx context.Context, user *User) (TOTPEnrolment, error) {
	if user == nil {
		return TOTPEnrolment{}, ErrSessionInvalid
	}
	if s.vaultCipher == nil {
		return TOTPEnrolment{}, errors.New("vault cipher is not configured for MFA secret encryption")
	}
	fresh, err := s.GetUserByID(ctx, user.ID)
	if err != nil {
		return TOTPEnrolment{}, ErrSessionInvalid
	}
	if fresh.TOTPEnabled {
		return TOTPEnrolment{}, errors.New("MFA is already active on this account; disable existing MFA with a valid code before re-enrolling")
	}

	secret, err := GenerateTOTPSecret()
	if err != nil {
		return TOTPEnrolment{}, err
	}
	secretBytes := []byte(secret)
	ct, nonce, err := s.vaultCipher.Seal(totpSecretAAD(user.ID), secretBytes)
	vault.ZeroBytes(secretBytes)
	if err != nil {
		return TOTPEnrolment{}, fmt.Errorf("encrypt totp secret: %w", err)
	}

	nowStr := store.FormatTime(store.NowUTC())
	res, err := s.db.ExecContext(ctx, `
		UPDATE users
		SET totp_secret_ct = ?, totp_secret_nonce = ?, totp_enabled = 0, totp_last_step = 0, updated_at = ?
		WHERE id = ? AND totp_enabled = 0`,
		ct, nonce, nowStr, user.ID,
	)
	if err != nil {
		return TOTPEnrolment{}, fmt.Errorf("store pending totp secret: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return TOTPEnrolment{}, errors.New("MFA is already active on this account; disable existing MFA with a valid code before re-enrolling")
	}

	issuer := "Sliprail"
	if s.cfg != nil && strings.TrimSpace(s.cfg.OrgName) != "" {
		issuer = "Sliprail (" + strings.TrimSpace(s.cfg.OrgName) + ")"
	}
	return TOTPEnrolment{
		Secret:     secret,
		OTPAuthURI: BuildOTPAuthURI(issuer, user.Email, secret),
		Issuer:     issuer,
		Account:    user.Email,
		Period:     totpPeriodSeconds,
		Digits:     totpDigits,
	}, nil
}

// ConfirmTOTPEnrolment validates the user's first live 6-digit authenticator code and activates MFA.
func (s *Service) ConfirmTOTPEnrolment(ctx context.Context, user *User, clientIP, code string) error {
	if user == nil {
		return ErrSessionInvalid
	}
	step, err := s.verifyUserTOTPCode(ctx, user.ID, code, false)
	if err != nil {
		if errors.Is(err, ErrInvalidMFACode) {
			if s.emailLimiter != nil {
				s.emailLimiter.RecordFailure(strings.ToLower(strings.TrimSpace(user.Email)))
			}
			if s.ipLimiter != nil && strings.TrimSpace(clientIP) != "" {
				s.ipLimiter.RecordFailure(clientIP)
			}
		}
		return err
	}

	nowStr := store.FormatTime(store.NowUTC())
	res, err := s.db.ExecContext(ctx, `
		UPDATE users SET totp_enabled = 1, totp_last_step = ?, updated_at = ?
		WHERE id = ? AND totp_enabled = 0 AND totp_secret_ct IS NOT NULL AND totp_secret_nonce IS NOT NULL`,
		step, nowStr, user.ID,
	)
	if err != nil {
		return fmt.Errorf("activate totp mfa: %w", err)
	}
	if affected, _ := res.RowsAffected(); affected == 0 {
		return errors.New("MFA is already active on this account")
	}
	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "auth.mfa_enrolled",
			Outcome:    "success",
			Severity:   "medium",
			ActorID:    user.ID,
			ActorEmail: user.Email,
			ActorRole:  string(user.Role),
			ClientIP:   clientIP,
			Details:    map[string]any{"mfa_method": "totp_rfc6238"},
		})
	}
	return nil
}

// DisableTOTP disables authenticator MFA for targetUserID (requires valid code for self, or admin recovery role).
func (s *Service) DisableTOTP(ctx context.Context, actor *User, clientIP, targetUserID, code string) error {
	if actor == nil {
		return ErrSessionInvalid
	}
	if strings.TrimSpace(targetUserID) == "" {
		targetUserID = actor.ID
	}
	isSelf := targetUserID == actor.ID
	if !isSelf && actor.Role != RoleAdmin {
		return errors.New("administrator privileges required to reset another user's MFA")
	}
	target, err := s.GetUserByID(ctx, targetUserID)
	if err != nil {
		return errors.New("user not found")
	}

	if isSelf && target.TOTPEnabled {
		defer s.oneSignInAtATime(strings.ToLower(strings.TrimSpace(actor.Email)))()
		if allowed, retry := s.CheckLoginRateLimit(ctx, actor.Email, clientIP); !allowed {
			return &RateLimitedError{retry}
		}
		if _, vErr := s.verifyUserTOTPCode(ctx, target.ID, code, true); vErr != nil {
			if errors.Is(vErr, ErrInvalidMFACode) {
				s.recordFailure(actor.Email, clientIP)
			}
			return vErr
		}
		// This does not clear the count of wrong passwords. Someone with a stolen cookie could set up their own MFA for that.
	}

	nowStr := store.FormatTime(store.NowUTC())
	if _, err := s.db.ExecContext(ctx, `
		UPDATE users
		SET totp_enabled = 0, totp_secret_ct = NULL, totp_secret_nonce = NULL, totp_last_step = 0, updated_at = ?
		WHERE id = ?`,
		nowStr, target.ID,
	); err != nil {
		return fmt.Errorf("disable totp mfa: %w", err)
	}
	if !isSelf { // a lost phone, or a stolen account, so whoever is signed in now has to sign in again
		if _, err := s.db.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id = ?`, target.ID); err != nil {
			return fmt.Errorf("end sign-ins after mfa reset: %w", err)
		}
	}

	if s.audit != nil {
		_, _ = s.audit.Record(ctx, audit.Entry{
			Action:     "auth.mfa_disabled",
			Outcome:    "success",
			Severity:   "high",
			ActorID:    actor.ID,
			ActorEmail: actor.Email,
			ActorRole:  string(actor.Role),
			ClientIP:   clientIP,
			Details: map[string]any{
				"target_user_id":    target.ID,
				"target_user_email": target.Email,
				"admin_recovery":    !isSelf,
			},
		})
	}
	return nil
}

func (s *Service) verifyUserTOTPCode(ctx context.Context, userID, code string, requireEnabled bool) (int64, error) {
	if s.vaultCipher == nil {
		return 0, errors.New("vault cipher is not configured for MFA verification")
	}
	var (
		enabled      int
		ct, nonce    []byte
		lastUsedStep int64
	)
	err := s.db.QueryRowContext(ctx, `
		SELECT totp_enabled, totp_secret_ct, totp_secret_nonce, totp_last_step
		FROM users WHERE id = ?`, userID,
	).Scan(&enabled, &ct, &nonce, &lastUsedStep)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrInvalidMFACode
	}
	if err != nil {
		return 0, fmt.Errorf("load user totp secret: %w", err)
	}
	if requireEnabled && enabled != 1 {
		return 0, errors.New("MFA is not enabled on this account")
	}
	if len(ct) == 0 || len(nonce) == 0 {
		return 0, errors.New("MFA enrolment has not been initiated")
	}

	plain, err := s.vaultCipher.Open(totpSecretAAD(userID), ct, nonce)
	if err != nil {
		return 0, fmt.Errorf("decrypt totp secret: %w", err)
	}
	defer vault.ZeroBytes(plain)

	step, ok := verifyTOTPBytes(plain, code, time.Now().UTC(), lastUsedStep)
	if !ok {
		return 0, ErrInvalidMFACode
	}
	return step, nil
}
