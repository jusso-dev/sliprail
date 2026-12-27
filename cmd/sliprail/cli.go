package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jusso-dev/sliprail/internal/audit"
	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/compliance"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
	"github.com/jusso-dev/sliprail/internal/sshproxy"
	"github.com/jusso-dev/sliprail/internal/store"
)

type cliSession struct {
	Server  string `json:"server"`
	Email   string `json:"email"`
	Role    string `json:"role"`
	Cookie  string `json:"cookie"`
	SavedAt string `json:"saved_at"`
}

type cliIO struct {
	Out io.Writer
	Err io.Writer
}

func defaultCLIIO() cliIO {
	return cliIO{Out: os.Stdout, Err: os.Stderr}
}

func runCLI(args []string) int {
	return runCLIWithIO(args, defaultCLIIO())
}

func runCLIWithIO(args []string, streams cliIO) int {
	if len(args) == 0 {
		printCLIUsage(streams.Out)
		return 2
	}
	switch args[0] {
	case "login":
		return runCLILogin(args[1:], streams)
	case "whoami":
		return runCLIWhoami(args[1:], streams)
	case "logout":
		return runCLILogout(args[1:], streams)
	case "targets":
		return runCLITargets(args[1:], streams)
	case "requests":
		return runCLIRequests(args[1:], streams)
	case "request":
		return runCLIRequest(args[1:], streams)
	case "break-glass":
		return runCLIBreakGlass(args[1:], streams)
	case "approve":
		return runCLIApproveOrDeny(args[1:], true, streams)
	case "deny":
		return runCLIApproveOrDeny(args[1:], false, streams)
	case "extend":
		return runCLIExtend(args[1:], streams)
	case "revoke":
		return runCLIRevoke(args[1:], streams)
	case "ssh":
		return runCLISSH(args[1:], streams)
	case "sftp":
		return runCLISFTP(args[1:], streams)
	case "scp":
		return runCLISCP(args[1:], streams)
	case "kubeconfig":
		return runCLIKubeconfig(args[1:], streams)
	case "sessions":
		return runCLISessions(args[1:], streams)
	case "sessions-export":
		return runCLISessionsExport(args[1:], streams)
	case "requests-export":
		return runCLIRequestsExport(args[1:], streams)
	case "credentials":
		return runCLICredentials(args[1:], streams)
	case "ssh-ca":
		return runCLISSHCA(args[1:], streams)
	case "kill":
		return runCLIKill(args[1:], streams)
	case "posture":
		return runCLIPosture(args[1:], streams)
	case "checkpoint":
		return runCLICheckpoint(args[1:], streams)
	case "archive":
		return runCLIArchive(args[1:], streams)
	case "health-check":
		return runCLIHealthCheck(args[1:], streams)
	case "verify-recordings":
		return runCLIVerifyRecordings(args[1:], streams)
	case "unlock":
		return runCLIUnlock(args[1:], streams)
	case "users":
		return runCLIUsers(args[1:], streams)
	case "access-review":
		return runCLIAccessReview(args[1:], streams)
	case "revalidate":
		return runCLIRevalidate(args[1:], streams)
	case "tokens":
		return runCLITokens(args[1:], streams)
	case "token-create":
		return runCLITokenCreate(args[1:], streams)
	case "token-revoke":
		return runCLITokenRevoke(args[1:], streams)
	case "target-maintenance":
		return runCLITargetMaintenance(args[1:], streams)
	case "audit":
		return runCLIAudit(args[1:], streams)
	case "audit-export":
		return runCLIAuditExport(args[1:], streams)
	case "evidence":
		return runCLIEvidence(args[1:], streams)
	case "krl":
		return runCLIKRL(args[1:], streams)
	case "revoke-cert":
		return runCLIRevokeCert(args[1:], streams)
	case "transcript":
		return runCLITranscript(args[1:], streams)
	case "commands":
		return runCLICommands(args[1:], streams)
	case "compliance":
		return runCLICompliance(args[1:], streams)
	case "freeze":
		return runCLIFreeze(args[1:], streams)
	case "targets-export":
		return runCLITargetsExport(args[1:], streams)
	case "targets-import":
		return runCLITargetsImport(args[1:], streams)
	case "policies-export":
		return runCLIPoliciesExport(args[1:], streams)
	case "policies-import":
		return runCLIPoliciesImport(args[1:], streams)
	case "policy-test":
		return runCLIPolicyTest(args[1:], streams)
	case "completion":
		return runCLICompletion(args[1:], streams)
	case "help", "-h", "--help":
		printCLIUsage(streams.Out)
		return 0
	default:
		fmt.Fprintf(streams.Err, "unknown cli subcommand: %s\n", args[0])
		printCLIUsage(streams.Err)
		return 2
	}
}

func printCLIUsage(w io.Writer) {
	fmt.Fprintln(w, `Sliprail command line: ask for access, approve it, and connect

Usage:
  sliprail cli login    --server <url> --email <email> [--password-env VAR | --demo] [--totp 123456]
  sliprail cli whoami   [--session-file <path>] [--json]
  sliprail cli logout   [--session-file <path>]
  sliprail cli targets  [--protocol ssh|rdp|kubernetes|cloud_cli] [--env production|staging|development] [--tag <tag>] [--status active|maintenance] [--json]
  sliprail cli requests    [--status pending|approved|denied|expired|revoked] [--search <text>] [--limit <n>] [--mine] [--json]
  sliprail cli request     --target <name-or-id> --reason <text> [--duration 15] [--ticket CHG-...] [--starts-at RFC3339] [--wait] [--json]
  sliprail cli break-glass --target <name-or-id> --ticket <INC-...> --reason <text> [--duration 15] [--json]
  sliprail cli approve     --id <request-id> [--note <text>] [--json]
  sliprail cli deny        --id <request-id> [--note <text>] [--json]
  sliprail cli extend      --id <grant-id> --add-minutes <5..60> [--note <text>] [--json]
  sliprail cli revoke      --id <grant-id> [--reason <text>] [--json]
  sliprail cli ssh         --grant <request-id> [--print-only] [--json]
  sliprail cli sftp        --grant <request-id>
  sliprail cli scp         --grant <request-id> [-r] <source> <destination>   (write the host's side as :/path)
  sliprail cli kubeconfig  --grant <request-id> --out <kubeconfig.yaml>
  sliprail cli sessions    [--active] [--search <text>] [--limit <n>] [--json]
  sliprail cli sessions-export [--status active|ended|killed|expired|failed] [--out <sessions.csv>]
  sliprail cli requests-export [--status pending|approved|denied|expired|revoked] [--out <requests.csv>]
  sliprail cli credentials [--provider local|keyring|azure_key_vault] [--stale] [--max-age-days 90] [--json]
  sliprail cli ssh-ca      [--out <sliprail_ca.pub>] [--json]
  sliprail cli kill        --session <session-id> [--reason <text>] [--json]
  sliprail cli posture            [--strict] [--json]
  sliprail cli checkpoint         [--out <checkpoint.json>]
  sliprail cli archive            --out <audit-archive.zip> [--since YYYY-MM-DD|RFC3339] [--until YYYY-MM-DD|RFC3339]
  sliprail cli health-check       [--json]
  sliprail cli verify-recordings  [--json]
  sliprail cli users              [--role admin|approver|auditor|operator] [--locked] [--disabled] [--no-mfa] [--json]
  sliprail cli unlock             --user <email-or-id> [--json]
  sliprail cli access-review      [--due] [--json]
  sliprail cli revalidate         --user <email-or-id>[,<email-or-id>...] --note <text> [--json]
  sliprail cli tokens             [--active] [--json]
  sliprail cli token-create       --name <label> --scopes <csv> [--days 90] [--out <0600-file>] [--json]
  sliprail cli token-revoke       --id <token-id-or-name> [--json]
  sliprail cli target-maintenance --target <name-or-id> (--pause | --resume) [--kill-sessions] [--reason <text>] [--json]
  sliprail cli audit              [--action <act>] [--severity <lvl>] [--outcome <out>] [--actor <email>] [--q <text>] [--limit 50] [--json]
  sliprail cli audit-export       [--format jsonl|cef|csv] [--action <act>] [--severity <lvl>] [--outcome <out>] [--actor <email>] [--q <text>] [--since YYYY-MM-DD|RFC3339] [--until YYYY-MM-DD|RFC3339] [--out <file>]
  sliprail cli evidence           --session <session-id> --out <evidence-bundle.zip>
  sliprail cli krl                [--out <sliprail-krl.spec>]
  sliprail cli revoke-cert        --serial <N> [--reason <text>] [--json]
  sliprail cli transcript         --session <session-id> [--out <transcript.txt>]
  sliprail cli commands           --session <session-id> [--flagged] [--csv] [--out <file.csv>] [--json]
  sliprail cli compliance         [--days 30] [--framework essential-eight|asd-essentials] [--format summary|json|html|csv] [--out <file>] [--json]
  sliprail cli freeze             [status | enable --reason <text> [--kill-sessions] [--block-break-glass] | lift [--reason <text>]] [--json]
  sliprail cli targets-export     [--out <targets.json>]
  sliprail cli targets-import     --file <targets.json> [--dry-run] [--json]
  sliprail cli policies-export    [--out <policies.json>]
  sliprail cli policies-import    --file <policies.json> [--dry-run] [--json]
  sliprail cli policy-test        --cmd <shell-cmd> [--tier 0|1|2] [--draft-pattern <re2>] [--draft-action alert|kill] [--fail-on-match] [--json]
  sliprail cli completion         <bash|zsh>

Environment variables:
  SLIPRAIL_CLI_SERVER        Default Sliprail server URL (e.g. https://pam.example.au)
  SLIPRAIL_CLI_SESSION_FILE  Override stored session path (default ~/.config/sliprail/session.json)
  SLIPRAIL_CLI_PASSWORD      Password read by 'login' when --password-env is unset`)
}

func defaultSessionFilePath(override string) (string, error) {
	if p := strings.TrimSpace(override); p != "" {
		return p, nil
	}
	if env := strings.TrimSpace(os.Getenv("SLIPRAIL_CLI_SESSION_FILE")); env != "" {
		return env, nil
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(cfgDir, "sliprail", "session.json"), nil
}

func saveCLISession(path string, sess cliSession) error {
	raw, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return err
	}
	return writePrivateOutputFile(path, raw)
}

// tokenSession lets a scheduled job use an automation token in place of a sign-in, which would expire.
func tokenSession() (cliSession, bool, error) {
	token := strings.TrimSpace(os.Getenv("SLIPRAIL_CLI_TOKEN"))
	if token == "" {
		return cliSession{}, false, nil
	}
	if !strings.HasPrefix(token, auth.TokenPrefix) || hasControlChar(token) {
		return cliSession{}, false, errors.New("SLIPRAIL_CLI_TOKEN is not a Sliprail automation token")
	}
	server, err := normaliseServerURL("")
	if err != nil {
		return cliSession{}, false, errors.New("set SLIPRAIL_CLI_SERVER to the server that SLIPRAIL_CLI_TOKEN is for")
	}
	return cliSession{Server: server, Email: "automation token", Cookie: "Bearer " + token}, true, nil
}

// setCLIAuth adds a session cookie or an automation token to a request.
func setCLIAuth(req *http.Request, credential string) {
	if strings.HasPrefix(credential, "Bearer ") {
		req.Header.Set("Authorization", credential)
		return
	}
	req.Header.Set("Cookie", credential)
}

func loadCLISession(override string) (cliSession, string, error) {
	if strings.TrimSpace(override) == "" {
		if sess, ok, err := tokenSession(); ok || err != nil {
			return sess, "", err
		}
	}
	path, err := defaultSessionFilePath(override)
	if err != nil {
		return cliSession{}, "", err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cliSession{}, path, errors.New("not signed in; run 'sliprail cli login' first")
		}
		return cliSession{}, path, err
	}
	if !fi.Mode().IsRegular() {
		return cliSession{}, path, fmt.Errorf("refusing to read non-regular session file %s", path)
	}
	const maxSessionFileBytes = 64 * 1024
	if fi.Size() > maxSessionFileBytes {
		return cliSession{}, path, fmt.Errorf("session file %s exceeds %d byte limit", path, maxSessionFileBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return cliSession{}, path, err
	}
	defer f.Close()
	// Verify opened fd matches Lstat to prevent symlink-swap TOCTOU races.
	fStat, err := f.Stat()
	if err != nil {
		return cliSession{}, path, err
	}
	if !fStat.Mode().IsRegular() || !os.SameFile(fi, fStat) {
		return cliSession{}, path, fmt.Errorf("refusing to read non-regular session file %s", path)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSessionFileBytes+1))
	if err != nil {
		return cliSession{}, path, err
	}
	if len(raw) > maxSessionFileBytes {
		return cliSession{}, path, fmt.Errorf("session file %s exceeds %d byte limit", path, maxSessionFileBytes)
	}
	var sess cliSession
	if err := json.Unmarshal(raw, &sess); err != nil {
		return cliSession{}, path, fmt.Errorf("parse session file %s: %w", path, err)
	}
	normServer, err := normaliseServerURL(sess.Server)
	if err != nil {
		return cliSession{}, path, fmt.Errorf("stored CLI session has invalid server URL: %w", err)
	}
	sess.Server = normServer
	if strings.TrimSpace(sess.Cookie) == "" || hasControlChar(sess.Cookie) {
		return cliSession{}, path, errors.New("stored CLI session is incomplete or malformed; run 'sliprail cli login' again")
	}
	return sess, path, nil
}

func hasControlChar(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func normaliseServerURL(raw string) (string, error) {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if s == "" {
		s = strings.TrimRight(strings.TrimSpace(os.Getenv("SLIPRAIL_CLI_SERVER")), "/")
	}
	if s == "" {
		return "", errors.New("--server (or SLIPRAIL_CLI_SERVER) is required")
	}
	if hasControlChar(s) {
		return "", fmt.Errorf("invalid server URL %q (contains control characters)", s)
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", fmt.Errorf("invalid server URL %q (expected http:// or https://)", s)
	}
	return s, nil
}

// checkAllTargets connects to many hosts, and some of them may not answer.
const (
	checkAllTargets = "/api/v1/targets/health-check"
	auditArchive    = "/api/v1/audit/archive"
)

func cliHTTPClient(path string) *http.Client {
	timeout := 30 * time.Second
	switch {
	case path == checkAllTargets:
		timeout = 2 * time.Minute
	case strings.HasPrefix(path, auditArchive): // the server reads and checks the whole audit log first
		timeout = time.Hour
	}
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func cliDoRaw(server, cookie, method, path string, maxBytes int64) (int, []byte, http.Header, error) {
	resp, err := cliRequest(server, cookie, method, path)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return resp.StatusCode, nil, resp.Header, err
	}
	if int64(len(raw)) > maxBytes {
		return resp.StatusCode, nil, resp.Header, fmt.Errorf("response exceeded %d byte safety limit", maxBytes)
	}
	return resp.StatusCode, raw, resp.Header, cliRefusal(resp.StatusCode, raw)
}

func cliRequest(server, cookie, method, path string) (*http.Response, error) {
	req, err := http.NewRequest(method, strings.TrimRight(server, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "sliprail-cli/"+config.Version)
	if cookie != "" {
		setCLIAuth(req, cookie)
	}
	return cliHTTPClient(path).Do(req)
}

// cliRefusal returns the reason that the server gives if it did not do what was asked.
func cliRefusal(status int, body []byte) error {
	if status >= 200 && status < 300 {
		return nil
	}
	var refusal struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &refusal) == nil && refusal.Error != "" {
		return errors.New(refusal.Error)
	}
	return fmt.Errorf("HTTP %d: %s", status, strings.TrimSpace(string(body)))
}

// cliDownload saves something of any size to a file. A download that breaks off leaves the file as it was.
func cliDownload(server, cookie, path, dest string) (size int64, err error) {
	resp, err := cliRequest(server, cookie, http.MethodGet, path)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return 0, cliRefusal(resp.StatusCode, body)
	}
	err = writePrivateOutput(dest, func(w io.Writer) error {
		size, err = io.Copy(w, resp.Body)
		return err
	})
	return size, err
}

func writePrivateOutputFile(path string, data []byte) error {
	return writePrivateOutput(path, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// writePrivateOutput writes a file that only this person can read. The old file stays until the new one is complete.
func writePrivateOutput(path string, write func(io.Writer) error) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to write over symlink: %s", path)
		}
		if fi.IsDir() {
			return fmt.Errorf("refusing to overwrite directory: %s", path)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular file: %s", path)
		}
	}
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	if dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create output directory: %w", err)
		}
	}
	tmpFile, err := os.CreateTemp(dir, ".sliprail-out-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp output file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("chmod output file: %w", err)
	}
	if err := write(tmpFile); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("write output file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("sync output file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("close output file: %w", err)
	}
	if fi, err := os.Lstat(path); err == nil {
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite symlink or non-regular file: %s", path)
		}
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("finalise output file: %w", err)
	}
	cleanup = false
	return nil
}

func cliDoJSON(server, cookie, method, path string, reqBody any, respOut any) (int, []*http.Cookie, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, strings.TrimRight(server, "/")+path, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", "sliprail-cli/"+config.Version)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != "" {
		setCLIAuth(req, cookie)
	}

	resp, err := cliHTTPClient(path).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()

	const maxJSONRespBytes = 4 << 20
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONRespBytes+1))
	if err != nil {
		return resp.StatusCode, resp.Cookies(), err
	}
	if len(rawResp) > maxJSONRespBytes {
		return resp.StatusCode, resp.Cookies(), fmt.Errorf("JSON response exceeded %d byte safety limit", maxJSONRespBytes)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errPayload struct {
			Error       string `json:"error"`
			MFARequired bool   `json:"mfa_required"`
		}
		if json.Unmarshal(rawResp, &errPayload) == nil && errPayload.Error != "" {
			if errPayload.MFARequired {
				return resp.StatusCode, resp.Cookies(), fmt.Errorf("%s (supply --totp <code>)", errPayload.Error)
			}
			return resp.StatusCode, resp.Cookies(), errors.New(errPayload.Error)
		}
		return resp.StatusCode, resp.Cookies(), fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}
	if respOut != nil && len(rawResp) > 0 {
		if err := json.Unmarshal(rawResp, respOut); err != nil {
			return resp.StatusCode, resp.Cookies(), fmt.Errorf("decode response: %w", err)
		}
	}
	return resp.StatusCode, resp.Cookies(), nil
}

func extractSessionCookie(cookies []*http.Cookie) string {
	for _, c := range cookies {
		if c.Name == auth.SessionCookieName && c.Value != "" {
			return c.Name + "=" + c.Value
		}
	}
	return ""
}

func runCLILogin(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli login", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	serverFlag := fs.String("server", "", "Sliprail server base URL (e.g. https://pam.example.au)")
	email := fs.String("email", "", "Account email address")
	demo := fs.Bool("demo", false, "Sign in using Sliprail demo persona auth (dev/demo mode only)")
	password := fs.String("password", "", "Local account password (prefer --password-env in shared shells)")
	passwordEnv := fs.String("password-env", "SLIPRAIL_CLI_PASSWORD", "Environment variable holding local password")
	totp := fs.String("totp", "", "Optional 6-digit TOTP MFA verification code")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	server, err := normaliseServerURL(*serverFlag)
	if err != nil {
		fmt.Fprintf(streams.Err, "login error: %v\n", err)
		return 2
	}
	if strings.TrimSpace(*email) == "" {
		fmt.Fprintln(streams.Err, "login error: --email is required")
		return 2
	}

	var endpoint string
	var payload any
	if *demo {
		endpoint = "/api/v1/auth/demo"
		payload = map[string]any{"email": strings.TrimSpace(*email)}
	} else {
		pw := *password
		if pw == "" && strings.TrimSpace(*passwordEnv) != "" {
			pw = os.Getenv(strings.TrimSpace(*passwordEnv))
		}
		if pw == "" {
			fmt.Fprintf(streams.Err, "login error: supply --password, set %s, or use --demo\n", *passwordEnv)
			return 2
		}
		endpoint = "/api/v1/auth/login"
		payload = map[string]any{
			"email":     strings.TrimSpace(*email),
			"password":  pw,
			"totp_code": strings.TrimSpace(*totp),
		}
	}

	var out struct {
		User auth.User `json:"user"`
	}
	_, cookies, err := cliDoJSON(server, "", http.MethodPost, endpoint, payload, &out)
	if err != nil {
		fmt.Fprintf(streams.Err, "login failed: %v\n", err)
		return 1
	}
	cookieHeader := extractSessionCookie(cookies)
	if cookieHeader == "" {
		fmt.Fprintln(streams.Err, "login failed: server did not return a session cookie")
		return 1
	}

	path, err := defaultSessionFilePath(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "session path error: %v\n", err)
		return 1
	}
	sess := cliSession{
		Server:  server,
		Email:   out.User.Email,
		Role:    string(out.User.Role),
		Cookie:  cookieHeader,
		SavedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if err := saveCLISession(path, sess); err != nil {
		fmt.Fprintf(streams.Err, "save session failed: %v\n", err)
		return 1
	}

	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(map[string]any{
			"server":       server,
			"user":         out.User,
			"session_file": path,
		})
		return 0
	}
	fmt.Fprintf(streams.Out, "Signed in to %s as %s (%s)\nOnly you can read the saved sign-in: %s\n", server, out.User.Email, out.User.Role, path)
	return 0
}

func runCLIWhoami(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli whoami", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "whoami error: %v\n", err)
		return 1
	}
	var out struct {
		User auth.User `json:"user"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/auth/me", nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "whoami failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(map[string]any{"server": sess.Server, "user": out.User})
		return 0
	}
	fmt.Fprintf(streams.Out, "Server:  %s\nUser:    %s (%s)\nRole:    %s\nMFA:     %v\n", sess.Server, out.User.DisplayName, out.User.Email, out.User.Role, out.User.TOTPEnabled)
	return 0
}

func runCLILogout(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli logout", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, path, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "logout error: %v\n", err)
		return 1
	}
	_, _, apiErr := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, "/api/v1/auth/logout", nil, nil)
	_ = os.Remove(path)
	if apiErr != nil {
		fmt.Fprintf(streams.Err, "warning: server logout returned error (%v); local session removed\n", apiErr)
		return 0
	}
	fmt.Fprintf(streams.Out, "Signed out of %s and removed %s\n", sess.Server, path)
	return 0
}

func runCLITargets(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli targets", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	proto := choiceFlag(fs, "protocol", "Filter by protocol", "ssh", "rdp", "kubernetes", "cloud_cli")
	env := choiceFlag(fs, "env", "Filter by environment", "production", "staging", "development")
	tagFilter := fs.String("tag", "", "Filter by target tag (case-insensitive)")
	statusFilter := choiceFlag(fs, "status", "Filter by target status", "active", "maintenance")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "targets error: %v\n", err)
		return 1
	}
	var out struct {
		Targets []pam.Target `json:"targets"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/targets", nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "list targets failed: %v\n", err)
		return 1
	}
	wantTag := strings.ToLower(strings.TrimSpace(*tagFilter))
	wantStatus := strings.ToLower(strings.TrimSpace(*statusFilter))
	filtered := make([]pam.Target, 0, len(out.Targets))
	for _, t := range out.Targets {
		if *proto != "" && !strings.EqualFold(string(t.Protocol), strings.TrimSpace(*proto)) {
			continue
		}
		if *env != "" && !strings.EqualFold(string(t.Environment), strings.TrimSpace(*env)) {
			continue
		}
		if wantStatus == "active" && !t.Enabled {
			continue
		}
		if wantStatus == "maintenance" && t.Enabled {
			continue
		}
		if wantTag != "" {
			matched := false
			for _, tg := range t.Tags {
				if strings.ToLower(strings.TrimSpace(tg)) == wantTag {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
		}
		filtered = append(filtered, t)
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(map[string]any{"targets": filtered})
		return 0
	}
	tw := tabwriter.NewWriter(streams.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tPROTOCOL\tENV\tSTATUS\tENDPOINT\tAPPROVALS\tID")
	for _, t := range filtered {
		approvals := fmt.Sprintf("%d", t.ApprovalsRequired)
		if !t.RequireApproval {
			approvals = "auto"
		}
		stLabel := "active"
		if !t.Enabled {
			stLabel = "maintenance"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s:%d\t%s\t%s\n", t.Name, t.Protocol, t.Environment, stLabel, t.Hostname, t.Port, approvals, t.ID)
	}
	_ = tw.Flush()
	return 0
}

// listFlags are the flags of commands that show the newest part of a long list.
type listFlags struct {
	limit  *int
	search *string
}

func addListFlags(fs *flag.FlagSet, searchIn string) listFlags {
	return listFlags{
		limit:  fs.Int("limit", 200, "How many to show, up to 1000"),
		search: fs.String("search", "", "Only show those with this text in the "+searchIn),
	}
}

func (l listFlags) query(status string) string {
	q := url.Values{"limit": {strconv.Itoa(*l.limit)}}
	if status != "" {
		q.Set("status", status)
	}
	if search := strings.TrimSpace(*l.search); search != "" {
		q.Set("q", search)
	}
	return q.Encode()
}

// warnAboutMore goes to the error stream, so that scripts still get a clean list.
func (l listFlags) warnAboutMore(w io.Writer) {
	fmt.Fprintln(w, "Only the newest are shown. Use --limit, --search, or an export to see more.")
}

func runCLIRequests(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli requests", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	status := choiceFlag(fs, "status", "Filter by status", requestStatuses...)
	mine := fs.Bool("mine", false, "Only show requests submitted by the currently signed-in user")
	list := addListFlags(fs, "target, person, ticket, or reason")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "requests error: %v\n", err)
		return 1
	}
	var out struct {
		Requests []pam.AccessRequest `json:"requests"`
		More     bool                `json:"more"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/requests?"+list.query(strings.TrimSpace(*status)), nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "list requests failed: %v\n", err)
		return 1
	}
	if *mine {
		own := make([]pam.AccessRequest, 0, len(out.Requests))
		for _, r := range out.Requests {
			if strings.EqualFold(r.RequesterEmail, sess.Email) {
				own = append(own, r)
			}
		}
		out.Requests = own
	}
	if out.More {
		list.warnAboutMore(streams.Err)
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	tw := tabwriter.NewWriter(streams.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tTARGET\tREQUESTER\tMINS\tEXPIRES\tTICKET")
	for _, r := range out.Requests {
		ticket := r.TicketRef
		if ticket == "" {
			ticket = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", r.ID, r.Status, r.TargetName, r.RequesterEmail, r.DurationMinutes, when(r.ExpiresAt), ticket)
	}
	_ = tw.Flush()
	return 0
}

func runCLIRequest(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli request", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	targetRef := fs.String("target", "", "Target name or UUID")
	duration := fs.Int("duration", 15, "Requested duration in minutes")
	reason := fs.String("reason", "", "Business or incident justification")
	ticket := fs.String("ticket", "", "Optional ITSM change or incident reference (e.g. CHG001234)")
	startsAt := fs.String("starts-at", "", "Optional scheduled future start timestamp in RFC3339 (e.g. 2026-12-26T12:00:00Z)")
	wait := fs.Bool("wait", false, "Wait until the request is approved or denied")
	waitTimeout := fs.Int("wait-timeout", 300, "Max seconds to wait for approval when --wait is set")
	pollIntervalMS := fs.Int("poll-interval-ms", 1000, "Polling interval in milliseconds while waiting")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*targetRef) == "" || strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(streams.Err, "request error: --target and --reason are required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "request error: %v\n", err)
		return 1
	}

	// Resolve target by ID or exact name (case-insensitive).
	targetID := strings.TrimSpace(*targetRef)
	var listOut struct {
		Targets []pam.Target `json:"targets"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/targets", nil, &listOut); err == nil {
		for _, t := range listOut.Targets {
			if t.ID == targetID || strings.EqualFold(t.Name, targetID) {
				targetID = t.ID
				break
			}
		}
	}

	var createOut struct {
		Request pam.AccessRequest `json:"request"`
	}
	_, _, err = cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, "/api/v1/requests", pam.CreateRequestInput{
		TargetID:        targetID,
		DurationMinutes: *duration,
		Reason:          strings.TrimSpace(*reason),
		TicketRef:       strings.TrimSpace(*ticket),
		StartsAt:        strings.TrimSpace(*startsAt),
	}, &createOut)
	if err != nil {
		fmt.Fprintf(streams.Err, "create request failed: %v\n", err)
		return 1
	}
	req := createOut.Request

	if *wait && req.Status == pam.RequestPending {
		if !*jsonOut {
			fmt.Fprintf(streams.Err, "Asked for access to %[2]s (request %[1]s). Waiting for approval...\n", req.ID, req.TargetName)
		}
		interval := time.Duration(*pollIntervalMS) * time.Millisecond
		if interval < 20*time.Millisecond {
			interval = 20 * time.Millisecond
		}
		deadline := time.Now().Add(time.Duration(*waitTimeout) * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(interval)
			var pollOut struct {
				Request pam.AccessRequest `json:"request"`
			}
			if _, _, pErr := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/requests/"+url.PathEscape(req.ID), nil, &pollOut); pErr != nil {
				fmt.Fprintf(streams.Err, "the request could not be checked: %v\n", pErr)
				return 1
			}
			req = pollOut.Request
			if req.Status != pam.RequestPending {
				break
			}
		}
	}

	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(map[string]any{"request": req})
	} else {
		fmt.Fprintf(streams.Out, "Request ID: %s\nTarget:     %s\nStatus:     %s\nDuration:   %d min\n", req.ID, req.TargetName, req.Status, req.DurationMinutes)
		if req.ExpiresAt != "" {
			fmt.Fprintf(streams.Out, "Ends at:    %s\n", when(req.ExpiresAt))
		}
		if req.Status == pam.RequestApproved {
			fmt.Fprintf(streams.Out, "Next step:  sliprail cli ssh --grant %s\n", req.ID)
		}
	}
	if *wait && req.Status != pam.RequestApproved {
		return 1
	}
	return 0
}

func runCLIApproveOrDeny(args []string, approve bool, streams cliIO) int {
	verb := "deny"
	if approve {
		verb = "approve"
	}
	fs := flag.NewFlagSet("cli "+verb, flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	id := fs.String("id", "", "Access request UUID")
	note := fs.String("note", "", "Decision note")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*id) == "" {
		fmt.Fprintf(streams.Err, "%s error: --id is required\n", verb)
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "%s error: %v\n", verb, err)
		return 1
	}
	var out struct {
		Request pam.AccessRequest `json:"request"`
	}
	path := fmt.Sprintf("/api/v1/requests/%s/%s", url.PathEscape(strings.TrimSpace(*id)), verb)
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, path, map[string]string{"note": strings.TrimSpace(*note)}, &out); err != nil {
		fmt.Fprintf(streams.Err, "%s failed: %v\n", verb, err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	fmt.Fprintf(streams.Out, "Request %s is now %s (%d/%d approvals)\n", out.Request.ID, out.Request.Status, out.Request.ApprovalsCount, out.Request.ApprovalsRequired)
	return 0
}

func runCLISSH(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli ssh", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	grantID := fs.String("grant", "", "Approved SSH access grant UUID")
	printOnly := fs.Bool("print-only", false, "Print the native SSH bastion command and host fingerprint without launching ssh")
	sshBin := fs.String("ssh-bin", "ssh", "Path to OpenSSH client binary")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON (implies --print-only)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*grantID) == "" {
		fmt.Fprintln(streams.Err, "ssh error: --grant is required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "ssh error: %v\n", err)
		return 1
	}
	var out struct {
		Ticket sshproxy.BastionTicket `json:"ticket"`
	}
	path := fmt.Sprintf("/api/v1/requests/%s/ssh-bastion-ticket", url.PathEscape(strings.TrimSpace(*grantID)))
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, path, nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "you cannot connect: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	if *printOnly {
		fmt.Fprintf(streams.Out, "Target:      %s\nWorks until: %s\nHost key:    %s\nCommand:     %s\n", out.Ticket.TargetName, when(out.Ticket.ExpiresAt), out.Ticket.HostFingerprint, out.Ticket.SSHCommand)
		return 0
	}

	fmt.Fprintf(streams.Err, "Connecting to %s through Sliprail (host key %s)\n", out.Ticket.TargetName, out.Ticket.HostFingerprint)
	hostKey, forget, err := pinHostKey(out.Ticket)
	if err != nil {
		fmt.Fprintf(streams.Err, "ssh error: %v\n", err)
		return 1
	}
	defer forget()
	cmd := exec.Command(*sshBin, append(hostKey,
		"-p", strconv.Itoa(out.Ticket.BastionPort),
		fmt.Sprintf("%s@%s", out.Ticket.Token, out.Ticket.BastionHost),
	)...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = streams.Out
	cmd.Stderr = streams.Err
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(streams.Err, "ssh exec failed: %v\n", err)
		return 1
	}
	return 0
}

func runCLISessions(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli sessions", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	activeOnly := fs.Bool("active", false, "List only active sessions")
	list := addListFlags(fs, "target, person, or reason it ended")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "sessions error: %v\n", err)
		return 1
	}
	var out struct {
		Sessions []pam.PAMSession `json:"sessions"`
		More     bool             `json:"more"`
	}
	status := ""
	if *activeOnly {
		status = string(pam.SessionActive)
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/sessions?"+list.query(status), nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "list sessions failed: %v\n", err)
		return 1
	}
	if out.More {
		list.warnAboutMore(streams.Err)
	}
	rows := out.Sessions
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(map[string]any{"sessions": rows})
		return 0
	}
	tw := tabwriter.NewWriter(streams.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tSTATUS\tTARGET\tUSER\tPROTOCOL\tSTARTED")
	for _, s := range rows {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", s.ID, s.Status, s.TargetName, s.UserEmail, s.Protocol, when(s.StartedAt))
	}
	_ = tw.Flush()
	return 0
}

func runCLIKill(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli kill", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionID := fs.String("session", "", "Active session UUID to terminate")
	reason := fs.String("reason", "Terminated via Sliprail CLI kill switch", "Audit reason for session termination")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*sessionID) == "" {
		fmt.Fprintln(streams.Err, "kill error: --session is required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "kill error: %v\n", err)
		return 1
	}
	var out struct {
		Session pam.PAMSession `json:"session"`
	}
	path := fmt.Sprintf("/api/v1/sessions/%s/kill", url.PathEscape(strings.TrimSpace(*sessionID)))
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, path, map[string]string{"reason": strings.TrimSpace(*reason)}, &out); err != nil {
		fmt.Fprintf(streams.Err, "kill session failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	fmt.Fprintf(streams.Out, "Ended session %s (%s on %s)\n", out.Session.ID, out.Session.UserEmail, out.Session.TargetName)
	return 0
}

func resolveCLITargetID(sess cliSession, targetRef string) string {
	targetID := strings.TrimSpace(targetRef)
	var listOut struct {
		Targets []pam.Target `json:"targets"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/targets", nil, &listOut); err == nil {
		for _, t := range listOut.Targets {
			if t.ID == targetID || strings.EqualFold(t.Name, targetID) {
				return t.ID
			}
		}
	}
	return targetID
}

func runCLIBreakGlass(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli break-glass", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	targetRef := fs.String("target", "", "Target name or UUID")
	duration := fs.Int("duration", 15, "Emergency duration in minutes (max 15)")
	ticket := fs.String("ticket", "", "Mandatory incident ticket reference (e.g. INC-2026-9911)")
	reason := fs.String("reason", "", "Emergency incident justification (min 12 chars)")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*targetRef) == "" || strings.TrimSpace(*ticket) == "" || strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(streams.Err, "break-glass error: --target, --ticket, and --reason are required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "break-glass error: %v\n", err)
		return 1
	}
	targetID := resolveCLITargetID(sess, *targetRef)
	var out struct {
		Request pam.AccessRequest `json:"request"`
	}
	_, _, err = cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, "/api/v1/requests/break-glass", pam.CreateRequestInput{
		TargetID:        targetID,
		DurationMinutes: *duration,
		Reason:          strings.TrimSpace(*reason),
		TicketRef:       strings.TrimSpace(*ticket),
	}, &out)
	if err != nil {
		fmt.Fprintf(streams.Err, "break-glass failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	fmt.Fprintf(streams.Out, "You have emergency access to %s until %s (request %s). Someone else will review it.\nNext step: sliprail cli ssh --grant %s\n", out.Request.TargetName, when(out.Request.ExpiresAt), out.Request.ID, out.Request.ID)
	return 0
}

func runCLIExtend(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli extend", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	id := fs.String("id", "", "Approved access grant UUID")
	addMins := fs.Int("add-minutes", 15, "Minutes to add to active grant (5-60)")
	note := fs.String("note", "Extended via Sliprail CLI", "Justification note for extension")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*id) == "" {
		fmt.Fprintln(streams.Err, "extend error: --id is required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "extend error: %v\n", err)
		return 1
	}
	var out struct {
		Request          pam.AccessRequest `json:"request"`
		SessionsExtended int               `json:"sessions_extended"`
	}
	path := fmt.Sprintf("/api/v1/requests/%s/extend", url.PathEscape(strings.TrimSpace(*id)))
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, path, map[string]any{
		"add_minutes": *addMins,
		"note":        strings.TrimSpace(*note),
	}, &out); err != nil {
		fmt.Fprintf(streams.Err, "extend failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	fmt.Fprintf(streams.Out, "Access %s now lasts until %s.%s\n", out.Request.ID, when(out.Request.ExpiresAt), openSessions(out.SessionsExtended, "The open session can go on until then.", "The %d open sessions can go on until then."))
	return 0
}

func runCLIRevoke(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli revoke", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	id := fs.String("id", "", "Approved access grant UUID")
	reason := fs.String("reason", "Revoked via Sliprail CLI", "Audit reason for revocation")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*id) == "" {
		fmt.Fprintln(streams.Err, "revoke error: --id is required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "revoke error: %v\n", err)
		return 1
	}
	var out struct {
		Request        pam.AccessRequest `json:"request"`
		SessionsKilled int               `json:"sessions_killed"`
	}
	path := fmt.Sprintf("/api/v1/requests/%s/revoke", url.PathEscape(strings.TrimSpace(*id)))
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, path, map[string]string{
		"reason": strings.TrimSpace(*reason),
	}, &out); err != nil {
		fmt.Fprintf(streams.Err, "revoke failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	fmt.Fprintf(streams.Out, "Access %s has ended.%s\n", out.Request.ID, openSessions(out.SessionsKilled, "Its open session was ended too.", "Its %d open sessions were ended too."))
	return 0
}

func runCLIPosture(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli posture", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	strict := fs.Bool("strict", false, "Return exit code 1 on warnings as well as failures")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "posture error: %v\n", err)
		return 1
	}
	var out struct {
		Posture compliance.PostureReport `json:"posture"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/compliance/posture", nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "posture failed: %v\n", err)
		return 1
	}
	rep := out.Posture
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(rep)
	} else {
		fmt.Fprintf(streams.Out, "Server checks for %s\n", sess.Server)
		fmt.Fprintf(streams.Out, "Organisation: %s | Data location: %s\n\n", rep.Organisation, rep.DataResidency)
		for _, chk := range rep.Checks {
			badge := "[PASS]"
			if chk.Status == "warn" {
				badge = "[WARN]"
			} else if chk.Status == "fail" {
				badge = "[FAIL]"
			}
			fmt.Fprintf(streams.Out, "%s %-28s %s\n", badge, chk.ID, chk.Summary)
			if chk.Recommendation != "" {
				fmt.Fprintf(streams.Out, "       -> %s\n", chk.Recommendation)
			}
		}
		fmt.Fprintf(streams.Out, "\nSummary: %d passed, %d warnings, %d failures (overall: %s)\n",
			rep.Passed, rep.Warnings, rep.Failures, strings.ToUpper(rep.OverallStatus))
	}
	if rep.Failures > 0 || (*strict && rep.Warnings > 0) {
		return 1
	}
	return 0
}

func runCLICheckpoint(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli checkpoint", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	outPath := fs.String("out", "", "File for the checkpoint, which only you can read. Without it, the checkpoint is printed")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "checkpoint error: %v\n", err)
		return 1
	}
	var cp audit.Checkpoint
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/audit/checkpoint", nil, &cp); err != nil {
		fmt.Fprintf(streams.Err, "checkpoint failed: %v\n", err)
		return 1
	}
	encoded, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		fmt.Fprintf(streams.Err, "encode checkpoint failed: %v\n", err)
		return 1
	}
	encoded = append(encoded, '\n')
	if p := strings.TrimSpace(*outPath); p != "" {
		if err := writePrivateOutputFile(p, encoded); err != nil {
			fmt.Fprintf(streams.Err, "checkpoint write error: %v\n", err)
			return 1
		}
		fmt.Fprintf(streams.Out, "Saved a checkpoint of the audit log (events %d to %d, latest hash %s) to %s\n", cp.FirstSeq, cp.LastSeq, cp.HeadHash[:min(12, len(cp.HeadHash))], p)
		return 0
	}
	_, _ = streams.Out.Write(encoded)
	return 0
}

func runCLIArchive(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli archive", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	outPath := fs.String("out", "", "Destination path for portable signed audit ledger ZIP archive")
	since := fs.String("since", "", "Optional start bound (YYYY-MM-DD or RFC3339) to embed a filtered window-events.jsonl slice")
	until := fs.String("until", "", "Optional end bound (YYYY-MM-DD or RFC3339) to embed a filtered window-events.jsonl slice")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dest := strings.TrimSpace(*outPath)
	if dest == "" {
		fmt.Fprintln(streams.Err, "archive error: --out <path.zip> is required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "archive error: %v\n", err)
		return 1
	}
	reqPath := auditArchive
	qs := url.Values{}
	if s := strings.TrimSpace(*since); s != "" {
		qs.Set("since", s)
	}
	if u := strings.TrimSpace(*until); u != "" {
		qs.Set("until", u)
	}
	if encoded := qs.Encode(); encoded != "" {
		reqPath += "?" + encoded
	}
	size, err := cliDownload(sess.Server, sess.Cookie, reqPath, dest)
	if err != nil {
		fmt.Fprintf(streams.Err, "download audit archive failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(streams.Out, "Saved the signed archive of the audit log (%d bytes) to %s\n", size, dest)
	return 0
}

func runCLIHealthCheck(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli health-check", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "health-check error: %v\n", err)
		return 1
	}
	var out struct {
		Report sshproxy.FleetHealthReport `json:"report"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, checkAllTargets, nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "health-check failed: %v\n", err)
		return 1
	}
	rep := out.Report
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(rep)
	} else {
		tw := tabwriter.NewWriter(streams.Out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "TARGET\tENDPOINT\tSTATUS\tLATENCY\tSUMMARY")
		for _, r := range rep.Results {
			st := "OK"
			if !r.OK {
				if r.HostKeyMatched != nil && !*r.HostKeyMatched {
					st = "KEY_DRIFT"
				} else {
					st = "FAIL"
				}
			}
			fmt.Fprintf(tw, "%s\t%s:%d\t%s\t%dms\t%s\n", r.TargetName, r.Hostname, r.Port, st, r.LatencyMS, r.Summary)
		}
		_ = tw.Flush()
		fmt.Fprintf(streams.Out, "\nReady: %d of %d", rep.Passed, rep.Checked)
		for _, x := range []struct {
			n    int
			what string
		}{{rep.Failed, "With a problem"}, {rep.HostKeyDrift, "With another host key"}, {rep.SkippedDisabled, "Paused, so not checked"}} {
			if x.n > 0 {
				fmt.Fprintf(streams.Out, ". %s: %d", x.what, x.n)
			}
		}
		fmt.Fprintln(streams.Out)
		if rep.NotChecked > 0 {
			fmt.Fprintf(streams.Err, "warning: %d more were not checked, because one run has a limit\n", rep.NotChecked)
		}
	}
	if rep.Failed > 0 || rep.HostKeyDrift > 0 {
		return 1
	}
	return 0
}

func runCLIVerifyRecordings(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli verify-recordings", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "verify-recordings error: %v\n", err)
		return 1
	}
	var out struct {
		Report sshproxy.RecordingSweepReport `json:"report"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, "/api/v1/sessions/verify-recordings", nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "verify-recordings failed: %v\n", err)
		return 1
	}
	rep := out.Report
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(rep)
	} else {
		status := "OK"
		if !rep.AllIntact {
			status = "INTEGRITY_ALERT"
		}
		fmt.Fprintf(streams.Out, "%s: %d recordings are unchanged, %d were deleted by retention, %d are missing, %d were changed (%d in all)\n",
			status, rep.Verified, rep.Pruned, rep.Missing, rep.Corrupted, rep.TotalWithDigest)
		for _, f := range rep.Findings {
			fmt.Fprintf(streams.Out, "  [%s] session=%s target=%s user=%s: %s\n",
				strings.ToUpper(f.Status), f.SessionID, f.TargetName, f.UserEmail, f.Detail)
		}
	}
	if !rep.AllIntact {
		return 1
	}
	return 0
}

func runCLIUnlock(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli unlock", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	userRef := fs.String("user", "", "Locked account email address or UUID")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ref := strings.TrimSpace(*userRef)
	if ref == "" {
		fmt.Fprintln(streams.Err, "unlock error: --user <email-or-id> is required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "unlock error: %v\n", err)
		return 1
	}

	userID := ref
	var usersOut struct {
		Users []auth.User `json:"users"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/users", nil, &usersOut); err == nil {
		for _, u := range usersOut.Users {
			if u.ID == ref || strings.EqualFold(u.Email, ref) {
				userID = u.ID
				break
			}
		}
	}

	var out struct {
		User     auth.User `json:"user"`
		Unlocked bool      `json:"unlocked"`
	}
	path := fmt.Sprintf("/api/v1/users/%s/unlock", url.PathEscape(userID))
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, path, nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "unlock failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	fmt.Fprintf(streams.Out, "%s can sign in again (%s)\n", out.User.Email, out.User.ID)
	return 0
}

func runCLIAudit(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli audit", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	action := fs.String("action", "", "Filter by audit action (e.g. access.break_glass_invoked)")
	severity := choiceFlag(fs, "severity", "Filter by severity", audit.Severities...)
	outcome := choiceFlag(fs, "outcome", "Filter by outcome", audit.Outcomes...)
	actor := fs.String("actor", "", "Filter by actor email")
	q := fs.String("q", "", "Free-text search across audit fields")
	limit := fs.Int("limit", 50, "Maximum events to return (1-500)")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "audit error: %v\n", err)
		return 1
	}
	qs := url.Values{}
	if v := strings.TrimSpace(*action); v != "" {
		qs.Set("action", v)
	}
	if v := strings.TrimSpace(*severity); v != "" {
		qs.Set("severity", v)
	}
	if v := strings.TrimSpace(*outcome); v != "" {
		qs.Set("outcome", v)
	}
	if v := strings.TrimSpace(*actor); v != "" {
		qs.Set("actor", v)
	}
	if v := strings.TrimSpace(*q); v != "" {
		qs.Set("q", v)
	}
	if *limit > 0 {
		qs.Set("limit", strconv.Itoa(*limit))
	}
	reqPath := "/api/v1/audit"
	if enc := qs.Encode(); enc != "" {
		reqPath += "?" + enc
	}
	var out struct {
		Events []audit.Event `json:"events"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, reqPath, nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "audit query failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	tw := tabwriter.NewWriter(streams.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEQ\tTIMESTAMP\tSEVERITY\tACTION\tOUTCOME\tACTOR\tTARGET")
	for _, ev := range out.Events {
		target := ev.TargetName
		if target == "" {
			target = "-"
		}
		actorEmail := ev.ActorEmail
		if actorEmail == "" {
			actorEmail = "system"
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n",
			ev.Seq, whenExactly(ev.Timestamp), strings.ToUpper(ev.Severity), ev.Action, ev.Outcome, actorEmail, target)
	}
	_ = tw.Flush()
	return 0
}

func runCLIKRL(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli krl", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	outPath := fs.String("out", "", "Write OpenSSH KRL spec to file (0600); prints to stdout if omitted")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "krl error: %v\n", err)
		return 1
	}
	_, raw, hdrs, err := cliDoRaw(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/ssh-ca/revocations?format=krl-spec", 4<<20)
	if err != nil {
		fmt.Fprintf(streams.Err, "fetch KRL spec failed: %v\n", err)
		return 1
	}
	if p := strings.TrimSpace(*outPath); p != "" {
		if err := writePrivateOutputFile(p, raw); err != nil {
			fmt.Fprintf(streams.Err, "krl write error: %v\n", err)
			return 1
		}
		fmt.Fprintf(streams.Out, "Saved the list of %s revoked certificate(s) to %s\n", hdrs.Get("X-Sliprail-Revoked-Count"), p)
		return 0
	}
	_, _ = streams.Out.Write(raw)
	return 0
}

func runCLIRevokeCert(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli revoke-cert", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	serial := fs.Int64("serial", 0, "Ephemeral OpenSSH User CA certificate serial number to revoke")
	reason := fs.String("reason", "Revoked via Sliprail CLI", "Audit reason for revocation")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *serial <= 0 {
		fmt.Fprintln(streams.Err, "revoke-cert error: --serial must be a positive integer")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "revoke-cert error: %v\n", err)
		return 1
	}
	var out map[string]any
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, "/api/v1/ssh-ca/revocations", map[string]any{
		"serial": *serial,
		"reason": strings.TrimSpace(*reason),
	}, &out); err != nil {
		fmt.Fprintf(streams.Err, "revoke-cert failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	fmt.Fprintf(streams.Out, "Certificate %d is revoked. Update the list on each target as the deployment guide says under Replace SSH keys with short-lived certificates\n", *serial)
	return 0
}

func runCLITranscript(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli transcript", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionID := fs.String("session", "", "Recorded session UUID")
	outPath := fs.String("out", "", "Optional file path to save plain-text transcript (0600)")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sid := strings.TrimSpace(*sessionID)
	if sid == "" {
		fmt.Fprintln(streams.Err, "transcript error: --session <session-id> is required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "transcript error: %v\n", err)
		return 1
	}
	_, raw, _, err := cliDoRaw(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/sessions/"+url.PathEscape(sid)+"/transcript", 32<<20)
	if err != nil {
		fmt.Fprintf(streams.Err, "fetch transcript failed: %v\n", err)
		return 1
	}
	if p := strings.TrimSpace(*outPath); p != "" {
		if err := writePrivateOutputFile(p, raw); err != nil {
			fmt.Fprintf(streams.Err, "transcript write error: %v\n", err)
			return 1
		}
		fmt.Fprintf(streams.Out, "Saved session transcript (%d bytes) to %s\n", len(raw), p)
		return 0
	}
	_, _ = streams.Out.Write(raw)
	return 0
}

func runCLICommands(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli commands", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionID := fs.String("session", "", "Recorded session UUID")
	flaggedOnly := fs.Bool("flagged", false, "Show or export only commands that raised an alert")
	csvOut := fs.Bool("csv", false, "Fetch formula-injection-safe CSV from /commands/export")
	outPath := fs.String("out", "", "Optional output file path (0600) when used with --csv")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	jsonOut := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sid := strings.TrimSpace(*sessionID)
	if sid == "" {
		fmt.Fprintln(streams.Err, "commands error: --session <session-id> is required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "commands error: %v\n", err)
		return 1
	}
	if *csvOut {
		endpoint := "/api/v1/sessions/" + url.PathEscape(sid) + "/commands/export"
		if *flaggedOnly {
			endpoint += "?flagged=1"
		}
		_, raw, _, err := cliDoRaw(sess.Server, sess.Cookie, http.MethodGet, endpoint, 16<<20)
		if err != nil {
			fmt.Fprintf(streams.Err, "export session commands failed: %v\n", err)
			return 1
		}
		if p := strings.TrimSpace(*outPath); p != "" {
			if err := writePrivateOutputFile(p, raw); err != nil {
				fmt.Fprintf(streams.Err, "commands write error: %v\n", err)
				return 1
			}
			fmt.Fprintf(streams.Out, "Saved session commands CSV (%d bytes) to %s\n", len(raw), p)
			return 0
		}
		_, _ = streams.Out.Write(raw)
		return 0
	}

	var out struct {
		Commands []pam.SessionCommand `json:"commands"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/sessions/"+url.PathEscape(sid)+"/commands", nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "fetch session commands failed: %v\n", err)
		return 1
	}
	cmds := out.Commands
	if *flaggedOnly {
		filtered := make([]pam.SessionCommand, 0, len(cmds))
		for _, c := range cmds {
			if c.Flagged {
				filtered = append(filtered, c)
			}
		}
		cmds = filtered
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(map[string]any{"commands": cmds})
		return 0
	}
	if len(cmds) == 0 {
		fmt.Fprintln(streams.Out, "This session has no commands.")
		return 0
	}
	tw := tabwriter.NewWriter(streams.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SEQ\tELAPSED\tFLAGGED\tREDACTED\tCOMMAND\tREASON")
	for _, c := range cmds {
		flagStr := "no"
		if c.Flagged {
			flagStr = "ALERT"
		}
		redStr := "no"
		if c.Redacted {
			redStr = "yes"
		}
		reason := c.FlagReason
		if reason == "" {
			reason = "-"
		}
		fmt.Fprintf(tw, "%d\t+%.1fs\t%s\t%s\t%s\t%s\n", c.Seq, c.ElapsedSeconds, flagStr, redStr, pam.PrintableCommand(c.Command), pam.PrintableCommand(reason))
	}
	_ = tw.Flush()
	return 0
}

// formatFor returns the format that someone asked for, or the one that the name of the file ends in, or the first of the known ones.
func formatFor(format, file string, known ...string) string {
	if format = strings.ToLower(strings.TrimSpace(format)); format != "" {
		return format
	}
	if ending := strings.ToLower(strings.TrimPrefix(filepath.Ext(strings.TrimSpace(file)), ".")); slices.Contains(known, ending) {
		return ending
	}
	return known[0]
}

func runCLICompliance(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli compliance", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Session file path")
	days := fs.Int("days", 30, "Reporting window in days (1..365)")
	format := fs.String("format", "", "Output format: summary, json, html, or csv (default: what the name of --out ends in, or summary)")
	framework := fs.String("framework", "", "essential-eight or asd-essentials (default: the one in the server's settings)")
	outPath := fs.String("out", "", "Optional output file path (mode 0600)")
	jsonOut := fs.Bool("json", false, "Shorthand for --format json")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if _, ok := compliance.FrameworkByID(*framework); !ok {
		fmt.Fprintf(streams.Err, "unsupported --framework %q (expected essential-eight or asd-essentials)\n", *framework)
		return 2
	}
	if *days < 1 || *days > 365 {
		fmt.Fprintln(streams.Err, "--days must be between 1 and 365")
		return 2
	}
	fmtMode := formatFor(*format, *outPath, "summary", "json", "html", "csv")
	if *jsonOut {
		fmtMode = "json"
	}
	switch fmtMode {
	case "summary", "json", "html", "csv":
	default:
		fmt.Fprintf(streams.Err, "unsupported --format %q (expected summary, json, html, or csv)\n", *format)
		return 2
	}

	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintln(streams.Err, err)
		return 1
	}

	if fmtMode == "json" || fmtMode == "html" || fmtMode == "csv" {
		endpoint := fmt.Sprintf("/api/v1/compliance/export?format=%s&days=%d&framework=%s", url.QueryEscape(fmtMode), *days, url.QueryEscape(*framework))
		_, raw, _, err := cliDoRaw(sess.Server, sess.Cookie, http.MethodGet, endpoint, 32<<20)
		if err != nil {
			fmt.Fprintf(streams.Err, "export compliance evidence pack failed: %v\n", err)
			return 1
		}
		if p := strings.TrimSpace(*outPath); p != "" {
			if err := writePrivateOutputFile(p, raw); err != nil {
				fmt.Fprintf(streams.Err, "compliance write error: %v\n", err)
				return 1
			}
			fmt.Fprintf(streams.Out, "Saved the evidence report (%s, %d bytes) to %s\n", strings.ToUpper(fmtMode), len(raw), p)
			return 0
		}
		_, _ = streams.Out.Write(raw)
		return 0
	}

	var pack compliance.EvidencePack
	endpoint := fmt.Sprintf("/api/v1/compliance/export?format=json&days=%d&framework=%s", *days, url.QueryEscape(*framework))
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, endpoint, nil, &pack); err != nil {
		fmt.Fprintf(streams.Err, "fetch compliance summary failed: %v\n", err)
		return 1
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "Sliprail evidence for %s (last %d days)\n", pack.Framework.Name, pack.WindowDays)
	fmt.Fprintf(&buf, "Organisation: %s | Residency: %s\n", pack.Organisation, pack.DataResidency)
	fmt.Fprintf(&buf, "%s: %s\n%s\n", pack.Framework.Subject, pack.Result, pack.ResultSummary)
	fmt.Fprintln(&buf, pack.Source)
	fmt.Fprintf(&buf, "Note: %s %s\n", pack.Framework.NoticeTitle, pack.Framework.Notice)
	intact, signed := "intact", "signed"
	if !pack.AuditIntegrity.Valid {
		intact = "NOT INTACT"
	}
	if !pack.AuditIntegrity.HMACChecked {
		signed = "not signed"
	}
	fmt.Fprintf(&buf, "Audit log: %s, %s, %s\n", intact, count(pack.AuditIntegrity.TotalEvents, "event"), signed)
	fmt.Fprintf(&buf, "Activity: %s, %s, %s of emergency access (%d not reviewed), %s (%d recorded), %s with an alert\n\n",
		count(pack.Summary.TotalTargets, "target"), count(pack.Summary.RequestsInWindow, "request"), count(pack.Summary.BreakGlassRequests, "use"),
		pack.Summary.BreakGlassUnreviewed, count(pack.Summary.SessionsInWindow, "session"), pack.Summary.RecordedSessions, count(pack.Summary.FlaggedCommands, "command"))

	tw := tabwriter.NewWriter(&buf, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CONTROL\tLEVEL\tREFERENCE\tSTATUS\tREQUIREMENT")
	for _, c := range slices.Concat(pack.Requirements, pack.RelatedControls) {
		level := strings.Replace(c.MaturityLevel, "Maturity Level ", "ML", 1)
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", c.ControlID, cmp.Or(level, "-"), cmp.Or(pam.PrintableCommand(c.Reference), "-"),
			strings.ToUpper(string(c.Status)), oneLine(c.Title, 90))
	}
	_ = tw.Flush()

	if len(pack.Gaps) > 0 {
		fmt.Fprintln(&buf, "\nStill open:")
		for _, g := range pack.Gaps {
			fmt.Fprintf(&buf, "  - %s\n", g)
		}
	}

	if p := strings.TrimSpace(*outPath); p != "" {
		if err := writePrivateOutputFile(p, buf.Bytes()); err != nil {
			fmt.Fprintf(streams.Err, "compliance write error: %v\n", err)
			return 1
		}
		fmt.Fprintf(streams.Out, "Saved the summary of the evidence report (%d bytes) to %s\n", buf.Len(), p)
		return 0
	}
	_, _ = streams.Out.Write(buf.Bytes())
	return 0
}

func runCLIFreeze(args []string, streams cliIO) int {
	sub := "status"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}

	switch sub {
	case "status":
		fs := flag.NewFlagSet("cli freeze status", flag.ContinueOnError)
		fs.SetOutput(streams.Err)
		sessionFile := fs.String("session-file", "", "Session file path")
		jsonOut := fs.Bool("json", false, "Emit raw JSON output")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		sess, _, err := loadCLISession(*sessionFile)
		if err != nil {
			fmt.Fprintln(streams.Err, err)
			return 1
		}
		var out struct {
			Freeze pam.FreezeState `json:"freeze"`
		}
		if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/system/freeze", nil, &out); err != nil {
			fmt.Fprintf(streams.Err, "fetch freeze status failed: %v\n", err)
			return 1
		}
		if *jsonOut {
			_ = json.NewEncoder(streams.Out).Encode(out)
			return 0
		}
		if out.Freeze.Frozen {
			fmt.Fprintf(streams.Out, "All access is FROZEN, by %s since %s (emergency access blocked too: %t)\nReason: %s\n",
				out.Freeze.ActivatedBy, when(out.Freeze.ActivatedAt), out.Freeze.BlockBreakGlass, out.Freeze.Reason)
		} else {
			fmt.Fprintln(streams.Out, "Access is not frozen.")
		}
		return 0

	case "enable":
		fs := flag.NewFlagSet("cli freeze enable", flag.ContinueOnError)
		fs.SetOutput(streams.Err)
		sessionFile := fs.String("session-file", "", "Session file path")
		reason := fs.String("reason", "", "Mandatory incident reason for activating emergency freeze")
		killSessions := fs.Bool("kill-sessions", false, "Immediately terminate all active SSH and RDP sessions")
		blockBG := fs.Bool("block-break-glass", false, "Also block emergency break-glass invocations while frozen")
		jsonOut := fs.Bool("json", false, "Emit raw JSON output")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		if strings.TrimSpace(*reason) == "" {
			fmt.Fprintln(streams.Err, "--reason is required to freeze access")
			return 2
		}
		sess, _, err := loadCLISession(*sessionFile)
		if err != nil {
			fmt.Fprintln(streams.Err, err)
			return 1
		}
		var out struct {
			Freeze         pam.FreezeState `json:"freeze"`
			SessionsKilled int             `json:"sessions_killed"`
		}
		payload := map[string]any{
			"reason":               strings.TrimSpace(*reason),
			"kill_active_sessions": *killSessions,
			"block_break_glass":    *blockBG,
		}
		if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, "/api/v1/system/freeze", payload, &out); err != nil {
			fmt.Fprintf(streams.Err, "enable emergency freeze failed: %v\n", err)
			return 1
		}
		if *jsonOut {
			_ = json.NewEncoder(streams.Out).Encode(out)
			return 0
		}
		emergency := "Emergency access still works."
		if out.Freeze.BlockBreakGlass {
			emergency = "Emergency access is blocked too."
		}
		fmt.Fprintf(streams.Out, "All access is frozen. %s%s\nReason: %s\n",
			emergency, openSessions(out.SessionsKilled, "One open session was ended.", "%d open sessions were ended."), out.Freeze.Reason)
		return 0

	case "lift":
		fs := flag.NewFlagSet("cli freeze lift", flag.ContinueOnError)
		fs.SetOutput(streams.Err)
		sessionFile := fs.String("session-file", "", "Session file path")
		reason := fs.String("reason", "Incident contained", "Optional note for lifting emergency freeze")
		jsonOut := fs.Bool("json", false, "Emit raw JSON output")
		if err := fs.Parse(rest); err != nil {
			return 2
		}
		sess, _, err := loadCLISession(*sessionFile)
		if err != nil {
			fmt.Fprintln(streams.Err, err)
			return 1
		}
		var out struct {
			Freeze pam.FreezeState `json:"freeze"`
		}
		if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, "/api/v1/system/unfreeze", map[string]any{"reason": strings.TrimSpace(*reason)}, &out); err != nil {
			fmt.Fprintf(streams.Err, "lift emergency freeze failed: %v\n", err)
			return 1
		}
		if *jsonOut {
			_ = json.NewEncoder(streams.Out).Encode(out)
			return 0
		}
		fmt.Fprintln(streams.Out, "The freeze is lifted. People can ask for access and connect again.")
		return 0

	default:
		fmt.Fprintf(streams.Err, "unknown freeze subcommand %q (expected status, enable, or lift)\n", sub)
		return 2
	}
}

func runCLITargetsExport(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli targets-export", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Session file path")
	outPath := fs.String("out", "", "Optional output JSON file path (mode 0600)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintln(streams.Err, err)
		return 1
	}
	_, raw, _, err := cliDoRaw(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/targets/export", 16<<20)
	if err != nil {
		fmt.Fprintf(streams.Err, "export targets failed: %v\n", err)
		return 1
	}
	if p := strings.TrimSpace(*outPath); p != "" {
		if err := writePrivateOutputFile(p, raw); err != nil {
			fmt.Fprintf(streams.Err, "write targets bundle: %v\n", err)
			return 1
		}
		fmt.Fprintf(streams.Out, "Saved the targets (%d bytes) to %s\n", len(raw), p)
		return 0
	}
	_, _ = streams.Out.Write(raw)
	return 0
}

func runCLITargetsImport(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli targets-import", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Session file path")
	filePath := fs.String("file", "", "Path to GitOps targets JSON bundle")
	dryRun := fs.Bool("dry-run", false, "Validate and preview changes without mutating targets")
	jsonOut := fs.Bool("json", false, "Emit raw JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*filePath) == "" {
		fmt.Fprintln(streams.Err, "--file is required")
		return 2
	}
	raw, err := readBoundedRegularInputFile(strings.TrimSpace(*filePath), 16<<20)
	if err != nil {
		fmt.Fprintf(streams.Err, "read targets bundle: %v\n", err)
		return 1
	}
	trimmed := bytes.TrimSpace(raw)
	var payload struct {
		Targets []pam.TargetInput `json:"targets"`
	}
	if bytes.HasPrefix(trimmed, []byte("[")) {
		if err := json.Unmarshal(trimmed, &payload.Targets); err != nil {
			fmt.Fprintf(streams.Err, "parse targets JSON array: %v\n", err)
			return 1
		}
	} else {
		if err := json.Unmarshal(trimmed, &payload); err != nil {
			fmt.Fprintf(streams.Err, "parse targets JSON bundle: %v\n", err)
			return 1
		}
	}

	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintln(streams.Err, err)
		return 1
	}
	endpoint := "/api/v1/targets/import"
	if *dryRun {
		endpoint += "?dry_run=1"
	}
	var out struct {
		Result pam.TargetImportResult `json:"result"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, endpoint, payload, &out); err != nil {
		fmt.Fprintf(streams.Err, "the targets were not imported: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	mode := "Imported"
	if out.Result.DryRun {
		mode = "Preview, nothing has changed yet"
	}
	unchanged := len(out.Result.Updated) - len(out.Result.Changes)
	fmt.Fprintf(streams.Out, "%s: %d new, %d changed, %d the same\n",
		mode, len(out.Result.Created), len(out.Result.Changes), unchanged)
	for _, name := range out.Result.Created {
		fmt.Fprintf(streams.Out, "\n%s (new)\n", pam.PrintableCommand(name))
	}
	for _, c := range out.Result.Changes {
		fmt.Fprintf(streams.Out, "\n%s\n", pam.PrintableCommand(c.Name))
		for _, setting := range slices.Sorted(maps.Keys(c.Settings)) {
			fmt.Fprintf(streams.Out, "  %s: %s -> %s\n", setting, shownValue(c.Settings[setting][0]), shownValue(c.Settings[setting][1]))
		}
		if c.ApprovalsEnded > 0 {
			ends := "Ends access that was already approved"
			if !out.Result.DryRun {
				ends = "Ended access that was already approved"
			}
			fmt.Fprintf(streams.Out, "  %s: %d\n", ends, c.ApprovalsEnded)
		}
	}
	return 0
}

// shownValue makes an empty setting visible.
func shownValue(v string) string { return cmp.Or(pam.PrintableCommand(v), "(empty)") }

func readBoundedRegularInputFile(path string, maxBytes int64) ([]byte, error) {
	f, fi, err := openExistingRegularFile(path, "input file")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("input file exceeds %d byte limit", maxBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("input file exceeds %d byte limit", maxBytes)
	}
	return raw, nil
}

func runCLIPoliciesExport(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli policies-export", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Session file path")
	outPath := fs.String("out", "", "Optional output JSON file path (mode 0600)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintln(streams.Err, err)
		return 1
	}
	_, raw, _, err := cliDoRaw(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/policies/commands/export", 16<<20)
	if err != nil {
		fmt.Fprintf(streams.Err, "export command policies failed: %v\n", err)
		return 1
	}
	if p := strings.TrimSpace(*outPath); p != "" {
		if err := writePrivateOutputFile(p, raw); err != nil {
			fmt.Fprintf(streams.Err, "write policies bundle: %v\n", err)
			return 1
		}
		fmt.Fprintf(streams.Out, "Saved the command rules (%d bytes) to %s\n", len(raw), p)
		return 0
	}
	_, _ = streams.Out.Write(raw)
	return 0
}

func runCLIPoliciesImport(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli policies-import", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Session file path")
	filePath := fs.String("file", "", "Path to GitOps command policies JSON bundle")
	dryRun := fs.Bool("dry-run", false, "Show what would change, without changing it")
	jsonOut := fs.Bool("json", false, "Emit raw JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*filePath) == "" {
		fmt.Fprintln(streams.Err, "--file is required")
		return 2
	}
	raw, err := readBoundedRegularInputFile(strings.TrimSpace(*filePath), 16<<20)
	if err != nil {
		fmt.Fprintf(streams.Err, "read policies bundle: %v\n", err)
		return 1
	}
	trimmed := bytes.TrimSpace(raw)
	var payload struct {
		Policies []pam.CommandPolicyImportItem `json:"policies"`
	}
	if bytes.HasPrefix(trimmed, []byte("[")) {
		if err := json.Unmarshal(trimmed, &payload.Policies); err != nil {
			fmt.Fprintf(streams.Err, "parse policies JSON array: %v\n", err)
			return 1
		}
	} else {
		if err := json.Unmarshal(trimmed, &payload); err != nil {
			fmt.Fprintf(streams.Err, "parse policies JSON bundle: %v\n", err)
			return 1
		}
	}

	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintln(streams.Err, err)
		return 1
	}
	endpoint := "/api/v1/policies/commands/import"
	if *dryRun {
		endpoint += "?dry_run=1"
	}
	var out struct {
		Result pam.CommandPolicyImportResult `json:"result"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, endpoint, payload, &out); err != nil {
		fmt.Fprintf(streams.Err, "the command rules were not imported: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	mode := "Imported"
	if out.Result.DryRun {
		mode = "Preview, nothing has changed yet"
	}
	fmt.Fprintf(streams.Out, "%s: %d new, %d that were there already\n",
		mode, len(out.Result.Created), len(out.Result.Updated))
	return 0
}

func runCLIPolicyTest(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli policy-test", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Session file path")
	cmd := fs.String("cmd", "", "Command to try against your rules and the built-in ones")
	tier := fs.Int("tier", 0, "Simulated target EAM tier (0, 1, or 2)")
	draftName := fs.String("draft-name", "", "Optional unsaved draft rule name")
	draftPattern := fs.String("draft-pattern", "", "Optional unsaved draft RE2 regex pattern to test alongside saved rules")
	draftAction := fs.String("draft-action", "kill", "Optional draft rule action (alert or kill)")
	draftReason := fs.String("draft-reason", "", "Optional draft rule audit reason")
	draftTier := fs.Int("draft-tier", -1, "Optional draft rule max_eam_tier (0, 1, or 2; defaults to --tier)")
	failOnMatch := fs.Bool("fail-on-match", false, "Exit with code 3 if a rule matches")
	jsonOut := fs.Bool("json", false, "Emit raw JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*cmd) == "" {
		fmt.Fprintln(streams.Err, "--cmd is required")
		return 2
	}
	if *tier < 0 || *tier > 2 {
		fmt.Fprintln(streams.Err, "--tier must be 0, 1, or 2")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintln(streams.Err, err)
		return 1
	}

	payload := map[string]any{
		"command":  *cmd,
		"eam_tier": *tier,
	}
	if pat := strings.TrimSpace(*draftPattern); pat != "" {
		payload["draft_pattern"] = pat
		if n := strings.TrimSpace(*draftName); n != "" {
			payload["draft_name"] = n
		}
		if a := strings.ToLower(strings.TrimSpace(*draftAction)); a != "" {
			payload["draft_action"] = a
		}
		if r := strings.TrimSpace(*draftReason); r != "" {
			payload["draft_reason"] = r
		}
		dTier := *tier
		if *draftTier >= 0 {
			dTier = *draftTier
		}
		payload["draft_max_eam_tier"] = dTier
	}

	var out struct {
		Simulation sshproxy.PolicySimulationResult `json:"simulation"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, "/api/v1/policies/commands/test", payload, &out); err != nil {
		fmt.Fprintf(streams.Err, "policy-test failed: %v\n", err)
		return 1
	}
	sim := out.Simulation
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
	} else {
		verdict := "allowed, no rule matches"
		switch sim.EffectiveAction {
		case "kill":
			verdict = "blocked before it runs, and the session ends"
		case "alert":
			verdict = "ALERT (logged and flagged)"
		}
		fmt.Fprintf(streams.Out, "Verdict: %s\n", verdict)
		fmt.Fprintf(streams.Out, "For a Tier %d target, with %d rule(s) of your own and %d built-in\n",
			sim.TargetEAMTier, sim.CustomCount, sim.BuiltinCount)
		if len(sim.Matches) > 0 {
			tw := tabwriter.NewWriter(streams.Out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "SOURCE\tRULE\tACTION\tREASON")
			for _, m := range sim.Matches {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", m.Source, m.RuleName, strings.ToUpper(m.Action), m.Reason)
			}
			_ = tw.Flush()
		}
	}
	if *failOnMatch && sim.Flagged {
		return 3
	}
	return 0
}

// oneLine collapses whitespace and shortens text to fit a table column.
func oneLine(s string, maxRunes int) string {
	runes := []rune(strings.Join(strings.Fields(s), " "))
	if len(runes) <= maxRunes {
		return string(runes)
	}
	return strings.TrimSpace(string(runes[:maxRunes-3])) + "..."
}

func runCLIUsers(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli users", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Session file path")
	roleFilter := fs.String("role", "", "Filter by role (admin, approver, auditor, operator)")
	lockedOnly := fs.Bool("locked", false, "Only show persistently locked accounts")
	disabledOnly := fs.Bool("disabled", false, "Only show disabled accounts")
	noMFAOnly := fs.Bool("no-mfa", false, "Only show accounts without TOTP MFA enabled")
	jsonOut := fs.Bool("json", false, "Emit raw JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	wantRole := strings.ToLower(strings.TrimSpace(*roleFilter))
	if wantRole != "" {
		switch wantRole {
		case "admin", "approver", "auditor", "operator":
		default:
			fmt.Fprintf(streams.Err, "invalid --role %q (expected admin, approver, auditor, or operator)\n", wantRole)
			return 2
		}
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintln(streams.Err, err)
		return 1
	}
	var out struct {
		Users []auth.User `json:"users"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/users", nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "list users failed: %v\n", err)
		return 1
	}
	filtered := make([]auth.User, 0, len(out.Users))
	for _, u := range out.Users {
		if wantRole != "" && !strings.EqualFold(string(u.Role), wantRole) {
			continue
		}
		if *lockedOnly && !u.Locked {
			continue
		}
		if *disabledOnly && u.Enabled {
			continue
		}
		if *noMFAOnly && u.TOTPEnabled {
			continue
		}
		filtered = append(filtered, u)
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(map[string]any{"users": filtered})
		return 0
	}
	tw := tabwriter.NewWriter(streams.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "EMAIL\tROLE\tPROVIDER\tMFA\tSTATUS\tSESSIONS\tLAST_LOGIN\tID")
	for _, u := range filtered {
		mfa := "none"
		if u.TOTPEnabled {
			mfa = "totp"
		}
		st := "active"
		if !u.Enabled {
			st = "disabled"
		} else if u.Locked {
			st = "locked"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			u.Email, u.Role, u.AuthProvider, mfa, st, u.ActiveAuthSessions, when(u.LastLoginAt), u.ID)
	}
	_ = tw.Flush()
	return 0
}

func runCLITargetMaintenance(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli target-maintenance", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionFile := fs.String("session-file", "", "Session file path")
	targetRef := fs.String("target", "", "Target ID or exact name")
	pause := fs.Bool("pause", false, "Place the target into maintenance mode (blocks new grants and sessions)")
	resume := fs.Bool("resume", false, "Return the target to active service")
	killSessions := fs.Bool("kill-sessions", false, "Immediately terminate active sessions on this target when pausing")
	reason := fs.String("reason", "", "Audit reason for the maintenance state change")
	jsonOut := fs.Bool("json", false, "Emit raw JSON output")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*targetRef) == "" {
		fmt.Fprintln(streams.Err, "--target is required")
		return 2
	}
	if *pause == *resume {
		fmt.Fprintln(streams.Err, "specify exactly one of --pause or --resume")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintln(streams.Err, err)
		return 1
	}

	targetID := strings.TrimSpace(*targetRef)
	var listOut struct {
		Targets []pam.Target `json:"targets"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/targets", nil, &listOut); err == nil {
		for _, t := range listOut.Targets {
			if t.ID == targetID || strings.EqualFold(t.Name, targetID) {
				targetID = t.ID
				break
			}
		}
	}

	payload := map[string]any{
		"enabled":              *resume,
		"kill_active_sessions": *pause && *killSessions,
		"reason":               strings.TrimSpace(*reason),
	}
	var out struct {
		Target         pam.Target `json:"target"`
		SessionsKilled int        `json:"sessions_killed"`
	}
	endpoint := "/api/v1/targets/" + url.PathEscape(targetID) + "/maintenance"
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, endpoint, payload, &out); err != nil {
		fmt.Fprintf(streams.Err, "target maintenance update failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	if *pause {
		fmt.Fprintf(streams.Out, "%s is paused.%s\n", out.Target.Name, openSessions(out.SessionsKilled, "One open session was ended.", "%d open sessions were ended."))
	} else {
		fmt.Fprintf(streams.Out, "%s is open again\n", out.Target.Name)
	}
	return 0
}

func runCLIAuditExport(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli audit-export", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	format := fs.String("format", "", "Export format: jsonl, cef (Sentinel/Wedgetail), or csv (default: what the name of --out ends in, or jsonl)")
	action := fs.String("action", "", "Filter by audit action")
	severity := choiceFlag(fs, "severity", "Filter by severity", audit.Severities...)
	outcome := choiceFlag(fs, "outcome", "Filter by outcome", audit.Outcomes...)
	actor := fs.String("actor", "", "Filter by actor email")
	query := fs.String("q", "", "Full-text search filter")
	since := fs.String("since", "", "Optional start bound (YYYY-MM-DD or RFC3339)")
	until := fs.String("until", "", "Optional end bound (YYYY-MM-DD or RFC3339)")
	limit := fs.Int("limit", 5000, "Maximum audit events to export (1..10000)")
	offset := fs.Int("offset", 0, "Optional pagination offset into matching audit events")
	outPath := fs.String("out", "", "Destination file path (0600); writes to stdout if omitted")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *limit < 1 || *limit > 10000 {
		fmt.Fprintf(streams.Err, "audit-export error: --limit must be between 1 and 10000\n")
		return 2
	}
	if *offset < 0 {
		fmt.Fprintf(streams.Err, "audit-export error: --offset must be >= 0\n")
		return 2
	}
	fmtVal := formatFor(*format, *outPath, "jsonl", "cef", "csv")
	if fmtVal != "jsonl" && fmtVal != "cef" && fmtVal != "csv" {
		fmt.Fprintf(streams.Err, "audit-export error: unsupported --format %q (expected jsonl, cef, or csv)\n", *format)
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "audit-export error: %v\n", err)
		return 1
	}
	qs := url.Values{}
	qs.Set("format", fmtVal)
	if v := strings.TrimSpace(*action); v != "" {
		qs.Set("action", v)
	}
	if v := strings.TrimSpace(*severity); v != "" {
		qs.Set("severity", v)
	}
	if v := strings.TrimSpace(*outcome); v != "" {
		qs.Set("outcome", v)
	}
	if v := strings.TrimSpace(*actor); v != "" {
		qs.Set("actor", v)
	}
	if v := strings.TrimSpace(*query); v != "" {
		qs.Set("q", v)
	}
	if v := strings.TrimSpace(*since); v != "" {
		qs.Set("since", v)
	}
	if v := strings.TrimSpace(*until); v != "" {
		qs.Set("until", v)
	}
	qs.Set("limit", strconv.Itoa(*limit))
	if *offset > 0 {
		qs.Set("offset", strconv.Itoa(*offset))
	}
	_, raw, hdrs, err := cliDoRaw(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/audit/export?"+qs.Encode(), 64<<20)
	if err != nil {
		fmt.Fprintf(streams.Err, "audit-export failed: %v\n", err)
		return 1
	}
	if strings.EqualFold(hdrs.Get("X-Sliprail-Truncated"), "true") {
		count := hdrs.Get("X-Sliprail-Export-Count")
		if count == "" {
			count = strconv.Itoa(*limit)
		}
		fmt.Fprintf(streams.Err, "warning: only the first %s events are in the file. Use --since and --until, or go on with --offset\n", count)
	}
	if dest := strings.TrimSpace(*outPath); dest != "" {
		if err := writePrivateOutputFile(dest, raw); err != nil {
			fmt.Fprintf(streams.Err, "audit-export write error: %v\n", err)
			return 1
		}
		fmt.Fprintf(streams.Out, "Saved the audit log as %s (%d bytes) to %s\n", strings.ToUpper(fmtVal), len(raw), dest)
		return 0
	}
	_, _ = streams.Out.Write(raw)
	return 0
}

func runCLIEvidence(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli evidence", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	sessionID := fs.String("session", "", "Recorded session ID")
	outPath := fs.String("out", "", "Destination path for forensic session evidence ZIP bundle (0600)")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sid := strings.TrimSpace(*sessionID)
	dest := strings.TrimSpace(*outPath)
	if sid == "" || dest == "" {
		fmt.Fprintln(streams.Err, "evidence error: --session <session-id> and --out <bundle.zip> are required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "evidence error: %v\n", err)
		return 1
	}
	reqPath := "/api/v1/sessions/" + url.PathEscape(sid) + "/evidence-bundle"
	_, raw, _, err := cliDoRaw(sess.Server, sess.Cookie, http.MethodGet, reqPath, 128<<20)
	if err != nil {
		fmt.Fprintf(streams.Err, "download evidence bundle failed: %v\n", err)
		return 1
	}
	if err := writePrivateOutputFile(dest, raw); err != nil {
		fmt.Fprintf(streams.Err, "evidence write error: %v\n", err)
		return 1
	}
	fmt.Fprintf(streams.Out, "Saved the evidence bundle (%d bytes) to %s\n", len(raw), dest)
	return 0
}

func runCLITokens(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli tokens", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	activeOnly := fs.Bool("active", false, "Only list non-revoked, non-expired automation tokens")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "tokens error: %v\n", err)
		return 1
	}
	var out struct {
		Tokens []auth.APIToken `json:"tokens"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/tokens", nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "list tokens failed: %v\n", err)
		return 1
	}
	now := time.Now().UTC()
	filtered := make([]auth.APIToken, 0, len(out.Tokens))
	for _, tok := range out.Tokens {
		if *activeOnly {
			if tok.RevokedAt != "" {
				continue
			}
			if exp, pErr := time.Parse(time.RFC3339Nano, tok.ExpiresAt); pErr == nil && now.After(exp) {
				continue
			}
		}
		filtered = append(filtered, tok)
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(map[string]any{"tokens": filtered})
		return 0
	}
	if len(filtered) == 0 {
		fmt.Fprintln(streams.Out, "There are no API tokens.")
		return 0
	}
	tw := tabwriter.NewWriter(streams.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tPREFIX\tSCOPES\tSTATUS\tEXPIRES AT\tCREATED BY")
	for _, tok := range filtered {
		status := "active"
		if tok.RevokedAt != "" {
			status = "revoked"
		} else if exp, pErr := time.Parse(time.RFC3339Nano, tok.ExpiresAt); pErr == nil && now.After(exp) {
			status = "expired"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s...\t%s\t%s\t%s\t%s\n",
			tok.ID, tok.Name, tok.Prefix, strings.Join(tok.Scopes, ","), status, when(tok.ExpiresAt), tok.CreatedByEmail)
	}
	_ = tw.Flush()
	return 0
}

func runCLITokenCreate(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli token-create", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	name := fs.String("name", "", "Descriptive label for the automation token (3-128 chars)")
	scopesRaw := fs.String("scopes", "", "Comma-separated read-only scopes (audit:read,compliance:read,inventory:read,sessions:read)")
	days := fs.Int("days", 90, "Token lifetime in days (1-365)")
	outPath := fs.String("out", "", "Write one-time bearer token to a 0600 file and omit secret from stdout")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	trimmedName := strings.TrimSpace(*name)
	if trimmedName == "" {
		fmt.Fprintln(streams.Err, "token-create error: --name <label> is required")
		return 2
	}
	if *days < 1 || *days > 365 {
		fmt.Fprintln(streams.Err, "token-create error: --days must be between 1 and 365")
		return 2
	}
	scopes := make([]string, 0, 4)
	for _, part := range strings.Split(*scopesRaw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			scopes = append(scopes, s)
		}
	}
	if len(scopes) == 0 {
		fmt.Fprintln(streams.Err, "token-create error: --scopes must list at least one read-only scope (audit:read, compliance:read, inventory:read, sessions:read)")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "token-create error: %v\n", err)
		return 1
	}
	var out struct {
		Token       auth.APIToken `json:"token"`
		BearerToken string        `json:"bearer_token"`
	}
	payload := map[string]any{
		"name":            trimmedName,
		"scopes":          scopes,
		"expires_in_days": *days,
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodPost, "/api/v1/tokens", payload, &out); err != nil {
		fmt.Fprintf(streams.Err, "create token failed: %v\n", err)
		return 1
	}
	dest := strings.TrimSpace(*outPath)
	if dest != "" {
		if err := writePrivateOutputFile(dest, []byte(out.BearerToken+"\n")); err != nil {
			fmt.Fprintf(streams.Err, "token-create write error: %v\n", err)
			return 1
		}
		if *jsonOut {
			_ = json.NewEncoder(streams.Out).Encode(map[string]any{
				"token":             out.Token,
				"saved_secret_path": dest,
			})
			return 0
		}
		fmt.Fprintf(streams.Out, "Created the API token %q (ID %s, starts with %s, works until %s)\n",
			out.Token.Name, out.Token.ID, out.Token.Prefix, when(out.Token.ExpiresAt))
		fmt.Fprintf(streams.Out, "Saved the token to %s, which only you can read. Sliprail cannot show it again.\n", dest)
		return 0
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	fmt.Fprintf(streams.Out, "Created the API token %q (ID %s, works until %s)\n", out.Token.Name, out.Token.ID, when(out.Token.ExpiresAt))
	fmt.Fprintf(streams.Out, "Can read:     %s\n", strings.Join(out.Token.Scopes, ", "))
	fmt.Fprintf(streams.Out, "Token:        %s\n", out.BearerToken)
	fmt.Fprintln(streams.Out, "Save it now. Sliprail keeps only a hash of it, and cannot show it again.")
	return 0
}

func runCLITokenRevoke(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli token-revoke", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	target := fs.String("id", "", "Automation token ID or exact active token name")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ref := strings.TrimSpace(*target)
	if ref == "" {
		fmt.Fprintln(streams.Err, "token-revoke error: --id <token-id-or-name> is required")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "token-revoke error: %v\n", err)
		return 1
	}

	tokenID := ref
	tokenLabel := ref
	var listOut struct {
		Tokens []auth.APIToken `json:"tokens"`
	}
	if _, _, listErr := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/tokens", nil, &listOut); listErr == nil {
		var nameMatches []auth.APIToken
		for _, tok := range listOut.Tokens {
			if tok.ID == ref {
				tokenID = tok.ID
				tokenLabel = tok.Name
				nameMatches = nil
				break
			}
			if strings.EqualFold(tok.Name, ref) && tok.RevokedAt == "" {
				nameMatches = append(nameMatches, tok)
			}
		}
		if len(nameMatches) == 1 {
			tokenID = nameMatches[0].ID
			tokenLabel = nameMatches[0].Name
		} else if len(nameMatches) > 1 {
			fmt.Fprintf(streams.Err, "token-revoke error: multiple active tokens named %q; specify the exact token ID instead\n", ref)
			return 2
		}
	}

	var out struct {
		Revoked bool `json:"revoked"`
	}
	endpoint := "/api/v1/tokens/" + url.PathEscape(tokenID)
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodDelete, endpoint, nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "revoke token failed: %v\n", err)
		return 1
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(map[string]any{
			"id":      tokenID,
			"name":    tokenLabel,
			"revoked": out.Revoked,
		})
		return 0
	}
	fmt.Fprintf(streams.Out, "The API token %q (ID %s) no longer works\n", tokenLabel, tokenID)
	return 0
}

func runCLICredentials(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli credentials", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	provider := choiceFlag(fs, "provider", "Filter by vault provider", "local", "keyring", "azure_key_vault")
	staleOnly := fs.Bool("stale", false, "Only list credentials older than --max-age-days")
	maxAgeDays := fs.Int("max-age-days", 90, "Rotation age threshold in days used with --stale")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *maxAgeDays < 1 || *maxAgeDays > 3650 {
		fmt.Fprintln(streams.Err, "credentials error: --max-age-days must be between 1 and 3650")
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "credentials error: %v\n", err)
		return 1
	}
	var out struct {
		Credentials []broker.CredentialMetadata `json:"credentials"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/credentials", nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "list credentials failed: %v\n", err)
		return 1
	}
	wantProvider := strings.ToLower(strings.TrimSpace(*provider))
	cutoff := time.Now().UTC().Add(-time.Duration(*maxAgeDays) * 24 * time.Hour)
	filtered := make([]broker.CredentialMetadata, 0, len(out.Credentials))
	for _, c := range out.Credentials {
		if wantProvider != "" && !strings.EqualFold(string(c.Provider), wantProvider) {
			continue
		}
		if *staleOnly {
			ts, pErr := time.Parse(time.RFC3339Nano, c.RotatedAt)
			if pErr != nil || !ts.Before(cutoff) {
				continue
			}
		}
		filtered = append(filtered, c)
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(map[string]any{"credentials": filtered})
		return 0
	}
	if len(filtered) == 0 {
		fmt.Fprintln(streams.Out, "No stored credentials match.")
		return 0
	}
	tw := tabwriter.NewWriter(streams.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tPROVIDER\tKIND\tUSERNAME\tTARGETS\tROTATED AT\tREFERENCE / FINGERPRINT")
	for _, c := range filtered {
		userLabel := c.Username
		if userLabel == "" {
			userLabel = "(vault secret)"
		}
		ref := c.Fingerprint
		if ref == "" {
			ref = c.ExternalRef
		}
		if ref == "" {
			ref = "-"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n",
			c.Name, c.Provider, c.Kind, userLabel, c.TargetsUsingCount, when(c.RotatedAt), ref)
	}
	_ = tw.Flush()
	return 0
}

func runCLISSHCA(args []string, streams cliIO) int {
	fs := flag.NewFlagSet("cli ssh-ca", flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	outPath := fs.String("out", "", "Write OpenSSH TrustedUserCAKeys public key to a 0600 file")
	jsonOut := fs.Bool("json", false, "Output raw JSON")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "ssh-ca error: %v\n", err)
		return 1
	}
	var out struct {
		SSHCA broker.SSHCAPublicInfo `json:"ssh_ca"`
	}
	if _, _, err := cliDoJSON(sess.Server, sess.Cookie, http.MethodGet, "/api/v1/ssh-ca/public-key", nil, &out); err != nil {
		fmt.Fprintf(streams.Err, "fetch ssh-ca failed: %v\n", err)
		return 1
	}
	ca := out.SSHCA
	if dest := strings.TrimSpace(*outPath); dest != "" {
		if !ca.Initialised || strings.TrimSpace(ca.PublicKey) == "" {
			fmt.Fprintln(streams.Err, "SSH certificates are off. Turn them on in the console, under Credentials > SSH certificates")
			return 1
		}
		if err := writePrivateOutputFile(dest, []byte(strings.TrimSpace(ca.PublicKey)+"\n")); err != nil {
			fmt.Fprintf(streams.Err, "ssh-ca write error: %v\n", err)
			return 1
		}
		if *jsonOut {
			_ = json.NewEncoder(streams.Out).Encode(map[string]any{"ssh_ca": ca, "saved_path": dest})
			return 0
		}
		fmt.Fprintf(streams.Out, "Saved the public key for SSH certificates (%s) to %s\n", ca.Fingerprint, dest)
		return 0
	}
	if *jsonOut {
		_ = json.NewEncoder(streams.Out).Encode(out)
		return 0
	}
	if !ca.Initialised {
		fmt.Fprintln(streams.Out, "SSH certificates are off")
		return 0
	}
	fmt.Fprintf(streams.Out, "SSH certificates are on (%s)\n", ca.Algorithm)
	fmt.Fprintf(streams.Out, "Fingerprint:   %s\n", ca.Fingerprint)
	fmt.Fprintf(streams.Out, "Issued so far: %d\n", ca.CertsIssued)
	if ca.SSHDConfigSnippet != "" {
		fmt.Fprintf(streams.Out, "sshd_config:   %s\n", ca.SSHDConfigSnippet)
	}
	fmt.Fprintf(streams.Out, "Public Key:    %s\n", ca.PublicKey)
	return 0
}

func runCLISessionsExport(args []string, streams cliIO) int {
	return runCLICSVLedgerExport("cli sessions-export", "/api/v1/sessions/export", "sessions", sessionStatuses, args, streams)
}

func runCLIRequestsExport(args []string, streams cliIO) int {
	return runCLICSVLedgerExport("cli requests-export", "/api/v1/requests/export", "requests", requestStatuses, args, streams)
}

func runCLICSVLedgerExport(cmdName, endpoint, label string, statuses, args []string, streams cliIO) int {
	fs := flag.NewFlagSet(cmdName, flag.ContinueOnError)
	fs.SetOutput(streams.Err)
	status := choiceFlag(fs, "status", "Filter by status", statuses...)
	outPath := fs.String("out", "", "Destination CSV path (0600); writes to stdout if omitted")
	sessionFile := fs.String("session-file", "", "Override local session file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	sess, _, err := loadCLISession(*sessionFile)
	if err != nil {
		fmt.Fprintf(streams.Err, "%s-export error: %v\n", label, err)
		return 1
	}
	reqPath := endpoint
	if st := strings.TrimSpace(*status); st != "" {
		reqPath += "?status=" + url.QueryEscape(st)
	}
	_, raw, hdrs, err := cliDoRaw(sess.Server, sess.Cookie, http.MethodGet, reqPath, 32<<20)
	if err != nil {
		fmt.Fprintf(streams.Err, "export %s CSV failed: %v\n", label, err)
		return 1
	}
	if strings.EqualFold(hdrs.Get("X-Sliprail-Truncated"), "true") {
		count := hdrs.Get("X-Sliprail-Export-Count")
		if count == "" {
			count = "limit"
		}
		fmt.Fprintf(streams.Err, "warning: the %s file has only the first %s rows. Filter with --status to get the rest\n", label, count)
	}
	if dest := strings.TrimSpace(*outPath); dest != "" {
		if err := writePrivateOutputFile(dest, raw); err != nil {
			fmt.Fprintf(streams.Err, "%s-export write error: %v\n", label, err)
			return 1
		}
		fmt.Fprintf(streams.Out, "Saved the %s as CSV (%d bytes) to %s\n", label, len(raw), dest)
		return 0
	}
	_, _ = streams.Out.Write(raw)
	return 0
}

func runCLICompletion(args []string, streams cliIO) int {
	if len(args) != 1 {
		fmt.Fprintln(streams.Err, "usage: sliprail cli completion <bash|zsh>")
		return 2
	}
	switch strings.ToLower(strings.TrimSpace(args[0])) {
	case "bash":
		fmt.Fprint(streams.Out, `# sliprail bash completion (source <(sliprail cli completion bash))
_sliprail_completions() {
  local cur prev top_cmds cli_cmds
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  top_cmds="serve cli demo-sshd verify-audit verify-checkpoint verify-bundle verify-archive transcript rotate-vault-key encrypt-recordings backup restore-check prune-recordings recover-admin doctor db-stats version help"
  cli_cmds="login whoami logout targets target-maintenance requests requests-export request break-glass approve deny extend revoke ssh sftp scp kubeconfig sessions sessions-export credentials ssh-ca kill posture checkpoint archive health-check verify-recordings users unlock access-review revalidate tokens token-create token-revoke audit audit-export evidence krl revoke-cert transcript commands compliance freeze targets-export targets-import policies-export policies-import policy-test completion help"
  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${top_cmds}" -- "${cur}") )
    return 0
  fi
  if [[ "${COMP_WORDS[1]}" == "cli" && ${COMP_CWORD} -eq 2 ]]; then
    COMPREPLY=( $(compgen -W "${cli_cmds}" -- "${cur}") )
    return 0
  fi
}
complete -F _sliprail_completions sliprail
`)
		return 0
	case "zsh":
		fmt.Fprint(streams.Out, `#compdef sliprail
# sliprail zsh completion (source <(sliprail cli completion zsh))
_sliprail() {
  local -a top_cmds cli_cmds
  top_cmds=(
    'serve:Start the Sliprail PAM server and web console'
    'cli:Operator CLI (login, targets, request, approve, ssh, kill)'
    'demo-sshd:Run built-in demo SSH-2 target'
    'verify-audit:Verify tamper-evident audit hash chain'
    'verify-checkpoint:Verify WORM audit checkpoint receipt'
    'verify-bundle:Verify offline forensic session evidence bundle'
    'verify-archive:Verify offline signed audit ledger archive (.zip)'
    'transcript:Render ANSI-stripped plain-text session transcript'
    'rotate-vault-key:Re-encrypt local vault with a new master key'
    'encrypt-recordings:Encrypt the recordings from earlier versions'
    'backup:Back up the database and the recordings'
    'restore-check:Verify disaster-recovery backup recoverability'
    'prune-recordings:Prune expired recordings under retention policy'
    'recover-admin:Restore administrator access when nobody can sign in'
    'doctor:Check the settings of this server'
    'db-stats:Inspect SQLite storage, WAL size, and table counts'
    'version:Print version information'
  )
  cli_cmds=(
    'login:Sign in and store 0600 session cookie'
    'whoami:Show authenticated operator identity'
    'logout:Sign out and remove local session file'
    'targets:List managed targets'
    'requests:List JIT access requests'
    'request:Submit a time-limited JIT request'
    'break-glass:Invoke 15-minute emergency break-glass access'
    'approve:Approve a pending JIT request'
    'deny:Deny a pending JIT request'
    'extend:Extend an active JIT grant'
    'revoke:Revoke an active grant and kill live sessions'
    'ssh:Open audited native SSH bastion terminal'
    'kubeconfig:Save a kubeconfig for an approved Kubernetes grant'
    'sessions:List privileged sessions'
    'sessions-export:Export formula-safe privileged sessions ledger as CSV'
    'requests-export:Export formula-safe JIT access requests ledger as CSV'
    'credentials:List zero-exposure vaulted credential metadata and rotation status'
    'ssh-ca:Inspect or save Sliprail Ephemeral OpenSSH User CA public key'
    'kill:Terminate an active privileged session'
    'posture:Check the settings of the server'
    'checkpoint:Download signed WORM audit checkpoint receipt'
    'archive:Download portable signed audit ledger ZIP archive'
    'health-check:Probe fleet SSH connectivity, host-key pinning, and credentials'
    'verify-recordings:Run cryptographic SHA-256 sweep across recorded sessions'
    'users:List directory accounts with role, MFA, and lockout filters'
    'unlock:Unlock a persistently locked local user account'
    'tokens:List scoped read-only automation API tokens'
    'token-create:Issue a scoped read-only automation API token for SIEM/GRC collectors'
    'access-review:List accounts by inactivity and 12-month revalidation status'
    'revalidate:Confirm accounts still need privileged access'
    'token-revoke:Revoke an automation API token by ID or active name'
    'target-maintenance:Pause a target into maintenance mode or resume it to active service'
    'audit:Query remote tamper-evident audit ledger events'
    'audit-export:Export tamper-evident audit ledger as JSONL, CEF, or CSV'
    'evidence:Download portable forensic session evidence ZIP bundle'
    'krl:Fetch OpenSSH User CA Key Revocation List (KRL) specification'
    'revoke-cert:Revoke an ephemeral SSH User CA certificate serial'
    'transcript:Fetch ANSI-stripped plain-text transcript of a recorded session'
    'commands:Inspect or export formula-safe CSV of audited session commands'
    'compliance:Show or export the evidence report for the Essential Eight or ASD Essentials'
    'freeze:Inspect, enable, or lift global emergency privileged access freeze'
    'targets-export:Export declarative GitOps target inventory bundle as JSON'
    'targets-import:Validate or apply declarative GitOps target inventory bundle'
    'policies-export:Export declarative GitOps SSH command guardrails as JSON'
    'policies-import:Validate or apply declarative GitOps SSH command guardrails'
    'policy-test:Simulate a shell command against saved, draft, and built-in SSH guardrails'
    'completion:Generate bash or zsh completion script'
  )
  if (( CURRENT == 2 )); then
    _describe 'sliprail command' top_cmds
  elif (( CURRENT == 3 )) && [[ "${words[2]}" == "cli" ]]; then
    _describe 'cli subcommand' cli_cmds
  fi
}
compdef _sliprail sliprail
`)
		return 0
	default:
		fmt.Fprintf(streams.Err, "unsupported shell %q (expected bash or zsh)\n", args[0])
		return 2
	}
}

// when shows a time in the time zone of this computer. JSON output keeps UTC.
func when(timestamp string) string { return localTime(timestamp, "2 Jan 2006 15:04 MST") }

// whenExactly does the same with seconds.
func whenExactly(timestamp string) string { return localTime(timestamp, "2 Jan 2006 15:04:05 MST") }

func localTime(timestamp, layout string) string {
	t, err := store.ParseTime(timestamp)
	if err != nil || t.IsZero() {
		return cmp.Or(timestamp, "-")
	}
	return t.Local().Format(layout)
}

// openSessions adds what happened to open sessions, if there were any.
func openSessions(count int, one, more string) string {
	switch count {
	case 0:
		return ""
	case 1:
		return " " + one
	}
	return " " + fmt.Sprintf(more, count)
}
