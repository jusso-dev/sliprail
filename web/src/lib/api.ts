import type {
  APIToken,
  APITokenScope,
  AccessAnalytics,
  AccessRequest,
  AccessReviewReport,
  AuditEvent,
  AuditHealthStatus,
  AuditVerification,
  AuthConfig,
  AuthSessionInfo,
  CLITicket,
  CommandPolicy,
  PolicySimulationResult,
  CommandSearchResult,
  TranscriptSearchResult,
  CompliancePack,
  PostureReport,
  CredentialMetadata,
  DashboardSummary,
  FreezeState,
  PAMSession,
  RDPLaunchTicket,
  SSHBastionTicket,
  SSHCAKeyType,
  SSHCAPublicInfo,
  IssuedKubeconfig,
  IssuedSSHCertRecord,
  SessionCommand,
  SessionAccess,
  SessionNote,
  TOTPEnrolment,
  Target,
  TargetImportChange,
  User,
  EmailStatus,
  WebhookStatus,
} from '../types';

/** The part of an address after the question mark. Leaves out what is empty or false. */
export function toQuery(params: Record<string, string | number | boolean | undefined>): string {
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries(params)) {
    if (value) query.set(name, value === true ? '1' : String(value));
  }
  return query.size > 0 ? `?${query}` : '';
}

/** The server writes errors as programs do: no capital letter, and no full stop. */
export function asSentence(text: string): string {
  const trimmed = text.trim();
  const first = /^[a-z]+(-[a-z]+)*[\s,]/.test(trimmed) ? trimmed.charAt(0).toUpperCase() + trimmed.slice(1) : trimmed;
  return first === '' || /[.!?]$/.test(first) ? first : `${first}.`;
}

export class APIError extends Error {
  status: number;
  mfaRequired?: boolean;
  retryAfterSeconds?: number;
  constructor(status: number, message: string, mfaRequired?: boolean, retryAfterSeconds?: number) {
    super(message);
    this.status = status;
    this.mfaRequired = mfaRequired;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

function parseRetryAfterSeconds(raw: string | null): number | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return undefined;
  const parsed = Number.parseInt(trimmed, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : undefined;
}

/** What people read when nothing answers. Browsers say "Failed to fetch" or "Load failed", and a proxy only 502. */
export const UNREACHABLE = 'Sliprail does not answer. Check your network, or try again in a minute.';

const listeners = new Set<() => void>();

/** Calls back whenever Sliprail does not answer, so that the console says it once, at the top. */
export function onUnreachable(listener: () => void): () => void {
  listeners.add(listener);
  return () => void listeners.delete(listener);
}

async function reach(path: string, init?: RequestInit): Promise<Response> {
  const res = await fetch(path, init).catch(() => null);
  const isProxy = res !== null && [502, 503, 504].includes(res.status) && !res.headers.get('Content-Type')?.includes('json');
  if (res && !isProxy) return res;
  listeners.forEach((listener) => listener());
  throw new APIError(res?.status ?? 0, UNREACHABLE);
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await reach(path, {
    credentials: 'same-origin',
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  });

  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    let mfaRequired = false;
    try {
      const body = (await res.json()) as { error?: string; mfa_required?: boolean };
      if (body?.error) msg = asSentence(body.error);
      if (body?.mfa_required) mfaRequired = true;
    } catch {
      // ignore non-JSON errors
    }
    throw new APIError(res.status, msg, mfaRequired, parseRetryAfterSeconds(res.headers.get('Retry-After')));
  }
  return (await res.json()) as T;
}

/** Marks a request the console makes on its own, so the server does not count it as user activity. */
export interface RefreshOptions {
  background?: boolean;
}

function refreshInit(opts?: RefreshOptions): RequestInit | undefined {
  return opts?.background ? { headers: { 'X-Sliprail-Background': 'true' } } : undefined;
}

/** A browser cannot hold a longer text than this. */
const MAX_PLAYABLE_BYTES = 400 * 1024 * 1024;

export const api = {
  getAuthConfig: () => request<AuthConfig>('/api/v1/auth/config'),
  getMe: () => request<{ user: User }>('/api/v1/auth/me'),
  loginLocal: (email: string, password: string, totpCode?: string) =>
    request<{ user: User }>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password, ...(totpCode ? { totp_code: totpCode } : {}) }),
    }),
  enrollMFA: () => request<{ enrolment: TOTPEnrolment }>('/api/v1/auth/mfa/enroll', { method: 'POST' }),
  confirmMFA: (code: string) =>
    request<{ totp_enabled: boolean; user: User }>('/api/v1/auth/mfa/confirm', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),
  disableMFA: (payload: { code?: string; user_id?: string }) =>
    request<{ totp_enabled: boolean; user: User }>('/api/v1/auth/mfa/disable', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  changeOwnPassword: (currentPassword: string, newPassword: string, revokeTokens: boolean) =>
    request<{ changed: boolean; other_sessions_revoked: number; api_tokens_revoked: number; active_api_tokens: number }>('/api/v1/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ current_password: currentPassword, new_password: newPassword, revoke_api_tokens: revokeTokens }),
    }),
  listOwnSessions: () => request<{ sessions: AuthSessionInfo[] }>('/api/v1/auth/sessions'),
  revokeOwnSession: (id: string) =>
    request<{ revoked: boolean }>(`/api/v1/auth/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  loginDemo: (email: string) =>
    request<{ user: User }>('/api/v1/auth/demo', {
      method: 'POST',
      body: JSON.stringify({ email }),
    }),
  logout: (reason?: 'idle') =>
    request<{ ok: boolean }>(`/api/v1/auth/logout${reason ? `?reason=${reason}` : ''}`, { method: 'POST' }),

  getDashboard: (opts?: RefreshOptions) => request<DashboardSummary>('/api/v1/dashboard/summary', refreshInit(opts)),
  getDashboardAnalytics: (days = 7, opts?: RefreshOptions) =>
    request<{ analytics: AccessAnalytics }>(
      `/api/v1/dashboard/analytics?days=${encodeURIComponent(String(days))}`,
      refreshInit(opts),
    ),
  enableFreeze: (payload: { reason: string; kill_active_sessions: boolean; block_break_glass: boolean }) =>
    request<{ freeze: FreezeState; sessions_killed: number }>('/api/v1/system/freeze', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  liftFreeze: (reason: string) =>
    request<{ freeze: FreezeState }>('/api/v1/system/unfreeze', {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),

  listTargets: (opts?: RefreshOptions) => request<{ targets: Target[] }>('/api/v1/targets', refreshInit(opts)),
  createTarget: (payload: Record<string, unknown>) =>
    request<{ target: Target }>('/api/v1/targets', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateTarget: (id: string, payload: Record<string, unknown>) =>
    request<{ target: Target }>(`/api/v1/targets/${encodeURIComponent(id)}`, {
      method: 'PUT',
      body: JSON.stringify(payload),
    }),
  deleteTarget: (id: string) =>
    request<{ deleted: boolean }>(`/api/v1/targets/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  setTargetMaintenance: (
    id: string,
    payload: { enabled: boolean; kill_active_sessions?: boolean; reason?: string }
  ) =>
    request<{ target: Target; sessions_killed: number }>(`/api/v1/targets/${encodeURIComponent(id)}/maintenance`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  importTargets: (targets: Record<string, unknown>[], dryRun: boolean) =>
    request<{ result: { dry_run: boolean; created: string[]; updated: string[]; errors?: string[]; changes?: TargetImportChange[] } }>(
      `/api/v1/targets/import?dry_run=${dryRun ? 'true' : 'false'}`,
      {
        method: 'POST',
        body: JSON.stringify({ targets }),
      }
    ),
  probeTargetHostKey: (id: string) =>
    request<{
      probe: {
        hostname: string;
        port: number;
        fingerprint: string;
        key_type: string;
        public_key: string;
      };
    }>(`/api/v1/targets/${encodeURIComponent(id)}/probe-host-key`, {
      method: 'POST',
    }),
  testTargetConnection: (id: string) =>
    request<{
      result: {
        target_id: string;
        target_name: string;
        ok: boolean;
        tcp_reachable: boolean;
        latency_ms: number;
        host_key_fingerprint?: string;
        host_key_matched?: boolean;
        auth_verified?: boolean;
        auth_method?: string;
        summary: string;
        error?: string;
      };
    }>(`/api/v1/targets/${encodeURIComponent(id)}/test-connection`, {
      method: 'POST',
    }),
  runTargetFleetHealthCheck: () =>
    request<{
      report: {
        checked_at: string;
        checked: number;
        passed: number;
        failed: number;
        host_key_drift: number;
        skipped_disabled: number;
        not_checked: number;
        results: {
          target_id: string;
          target_name: string;
          hostname: string;
          port: number;
          ok: boolean;
          tcp_reachable: boolean;
          latency_ms: number;
          host_key_fingerprint?: string;
          host_key_matched?: boolean;
          auth_verified?: boolean;
          auth_method?: string;
          summary: string;
          error?: string;
        }[];
      };
    }>('/api/v1/targets/health-check', {
      method: 'POST',
    }),

  listCredentials: (opts?: RefreshOptions) =>
    request<{ credentials: CredentialMetadata[] }>('/api/v1/credentials', refreshInit(opts)),
  createCredential: (payload: Record<string, unknown>) =>
    request<{ credential: CredentialMetadata }>('/api/v1/credentials', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  generateSSHKey: (payload: { name: string; username: string; description?: string; comment?: string; allowed_hosts?: string }) =>
    request<{
      credential: CredentialMetadata;
      public_key: string;
      authorized_line: string;
      algorithm: string;
    }>('/api/v1/credentials/generate-ssh-key', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  rotateCredential: (id: string, payload: Record<string, unknown>) =>
    request<{ credential: CredentialMetadata }>(`/api/v1/credentials/${encodeURIComponent(id)}/rotate`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  testCredential: (id: string) =>
    request<{
      result: {
        credential_id: string;
        credential_name: string;
        provider: string;
        kind: string;
        username?: string;
        fingerprint?: string;
        ok: boolean;
        latency_ms: number;
        summary: string;
        error?: string;
      };
    }>(`/api/v1/credentials/${encodeURIComponent(id)}/test`, {
      method: 'POST',
    }),
  deleteCredential: (id: string, force = false) =>
    request<{ deleted: boolean }>(`/api/v1/credentials/${encodeURIComponent(id)}${force ? '?force=true' : ''}`, {
      method: 'DELETE',
    }),
  getSSHCAPublicKey: () => request<{ ssh_ca: SSHCAPublicInfo }>('/api/v1/ssh-ca/public-key'),
  listSSHCACertificates: (limit = 25) =>
    request<{ certificates: IssuedSSHCertRecord[] }>(`/api/v1/ssh-ca/certificates?limit=${encodeURIComponent(String(limit))}`),
  revokeSSHCACertSerial: (payload: { serial: number; key_id?: string; reason?: string }) =>
    request<{ revocation: { serial: number; revoked_at: string } }>('/api/v1/ssh-ca/revocations', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  initSSHCA: (keyType: SSHCAKeyType) => request<{ ssh_ca: SSHCAPublicInfo }>('/api/v1/ssh-ca/init', { method: 'POST', body: JSON.stringify({ key_type: keyType }) }),
  rotateSSHCA: (keyType: SSHCAKeyType) => request<{ ssh_ca: SSHCAPublicInfo }>('/api/v1/ssh-ca/rotate', { method: 'POST', body: JSON.stringify({ key_type: keyType }) }),

  /** The newest requests. Those that wait for somebody come first. */
  listRequests: (filter: { status?: string; emergency?: boolean; q?: string; limit?: number } = {}, opts?: RefreshOptions) =>
    request<{ requests: AccessRequest[]; more: boolean }>(`/api/v1/requests${toQuery(filter)}`, refreshInit(opts)),
  createRequest: (payload: {
    target_id: string;
    duration_minutes: number;
    reason: string;
    ticket_ref?: string;
    starts_at?: string;
  }) =>
    request<{ request: AccessRequest }>('/api/v1/requests', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  invokeBreakGlass: (payload: { target_id: string; duration_minutes: number; reason: string; ticket_ref: string }) =>
    request<{ request: AccessRequest }>('/api/v1/requests/break-glass', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  reviewBreakGlass: (id: string, note: string) =>
    request<{ request: AccessRequest }>(`/api/v1/requests/${encodeURIComponent(id)}/review-break-glass`, {
      method: 'POST',
      body: JSON.stringify({ note }),
    }),
  approveRequest: (id: string, note: string) =>
    request<{ request: AccessRequest }>(`/api/v1/requests/${encodeURIComponent(id)}/approve`, {
      method: 'POST',
      body: JSON.stringify({ note }),
    }),
  denyRequest: (id: string, note: string) =>
    request<{ request: AccessRequest }>(`/api/v1/requests/${encodeURIComponent(id)}/deny`, {
      method: 'POST',
      body: JSON.stringify({ note }),
    }),
  bulkDecideRequests: (ids: string[], decision: 'approve' | 'deny', note: string) =>
    request<{
      decision: string;
      succeeded: AccessRequest[];
      failed: { id: string; error: string }[];
    }>('/api/v1/requests/bulk-decision', {
      method: 'POST',
      body: JSON.stringify({ ids, decision, note }),
    }),
  cancelRequest: (id: string) =>
    request<{ request: AccessRequest }>(`/api/v1/requests/${encodeURIComponent(id)}/cancel`, {
      method: 'POST',
    }),
  revokeRequest: (id: string, reason: string) =>
    request<{ request: AccessRequest; sessions_killed: number }>(
      `/api/v1/requests/${encodeURIComponent(id)}/revoke`,
      {
        method: 'POST',
        body: JSON.stringify({ reason }),
      }
    ),
  extendRequest: (id: string, addMinutes: number, note: string) =>
    request<{ request: AccessRequest; sessions_extended: number }>(
      `/api/v1/requests/${encodeURIComponent(id)}/extend`,
      {
        method: 'POST',
        body: JSON.stringify({ add_minutes: addMinutes, note }),
      }
    ),
  issueRDPTicket: (grantId: string) =>
    request<{ ticket: RDPLaunchTicket }>(`/api/v1/requests/${encodeURIComponent(grantId)}/rdp-ticket`, {
      method: 'POST',
    }),
  issueSSHBastionTicket: (grantId: string) =>
    request<{ ticket: SSHBastionTicket }>(`/api/v1/requests/${encodeURIComponent(grantId)}/ssh-bastion-ticket`, {
      method: 'POST',
    }),
  issueKubeconfig: (grantId: string) =>
    request<{ kubeconfig: IssuedKubeconfig }>(`/api/v1/requests/${encodeURIComponent(grantId)}/kubeconfig`, {
      method: 'POST',
    }),
  issueCLITicket: (grantId: string) =>
    request<{ ticket: CLITicket }>(`/api/v1/requests/${encodeURIComponent(grantId)}/cli-ticket`, {
      method: 'POST',
    }),

  /** The newest sessions. Those that are open come first. */
  listSessions: (filter: { status?: string; protocol?: string; alerts?: boolean; q?: string; limit?: number } = {}, opts?: RefreshOptions) =>
    request<{ sessions: PAMSession[]; more: boolean }>(`/api/v1/sessions${toQuery(filter)}`, refreshInit(opts)),
  getSession: (id: string) => request<{ session: PAMSession; access?: SessionAccess }>(`/api/v1/sessions/${encodeURIComponent(id)}`),
  listSessionCommands: (id: string) =>
    request<{ commands: SessionCommand[] }>(`/api/v1/sessions/${encodeURIComponent(id)}/commands`),
  listSessionNotes: (id: string) =>
    request<{ notes: SessionNote[] }>(`/api/v1/sessions/${encodeURIComponent(id)}/notes`),
  addSessionNote: (id: string, note: string) =>
    request<{ note: SessionNote }>(`/api/v1/sessions/${encodeURIComponent(id)}/notes`, {
      method: 'POST',
      body: JSON.stringify({ note }),
    }),
  searchCommands: (params: { q?: string; user?: string; flagged?: boolean; limit?: number } = {}) =>
    request<{ results: CommandSearchResult[]; more: boolean }>(`/api/v1/commands/search${toQuery(params)}`),
  /** Searches the text on the screen, from the newest recording to older ones. Go on from `next` with `before`. */
  searchTranscripts: (params: { q: string; user?: string; limit?: number; before?: string }) =>
    request<{
      sessions_scanned: number;
      sessions_matched: number;
      results: TranscriptSearchResult[];
      searched_to: string;
      next: string;
      unreadable: string[];
    }>(`/api/v1/sessions/search-transcripts${toQuery(params)}`),
  killSession: (id: string, reason: string) =>
    request<{ session: PAMSession }>(`/api/v1/sessions/${encodeURIComponent(id)}/kill`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    }),
  verifyAllRecordings: () =>
    request<{
      report: {
        checked_at: string;
        total_with_digest: number;
        verified: number;
        pruned: number;
        missing: number;
        corrupted: number;
        all_intact: boolean;
        findings: {
          session_id: string;
          target_name: string;
          user_email: string;
          started_at: string;
          status: string;
          expected_sha256?: string;
          actual_sha256?: string;
          detail: string;
        }[];
      };
    }>('/api/v1/sessions/verify-recordings', { method: 'POST' }),
  listCommandPolicies: () => request<{ policies: CommandPolicy[] }>('/api/v1/policies/commands'),
  createCommandPolicy: (payload: {
    name: string;
    pattern: string;
    action: 'alert' | 'kill';
    reason: string;
    max_eam_tier: number;
  }) =>
    request<{ policy: CommandPolicy }>('/api/v1/policies/commands', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteCommandPolicy: (id: string) =>
    request<{ deleted: boolean }>(`/api/v1/policies/commands/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),
  exportCommandPolicies: () =>
    request<{
      schema_version: number;
      exported_at: string;
      organisation: string;
      policies: {
        name: string;
        pattern: string;
        action: 'alert' | 'kill';
        reason: string;
        max_eam_tier?: number;
        enabled?: boolean;
      }[];
    }>('/api/v1/policies/commands/export'),
  importCommandPolicies: (policies: unknown[], dryRun: boolean) =>
    request<{
      result: {
        dry_run: boolean;
        created: string[];
        updated: string[];
        errors?: string[];
      };
    }>(`/api/v1/policies/commands/import${dryRun ? '?dry_run=true' : ''}`, {
      method: 'POST',
      body: JSON.stringify({ policies }),
    }),
  testCommandPolicy: (payload: {
    command: string;
    eam_tier: number;
    draft_name?: string;
    draft_pattern?: string;
    draft_action?: 'alert' | 'kill';
    draft_reason?: string;
    draft_max_eam_tier?: number;
  }) =>
    request<{ simulation: PolicySimulationResult }>('/api/v1/policies/commands/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getRecordingText: async (id: string) => {
    const res = await reach(`/api/v1/sessions/${encodeURIComponent(id)}/recording`, {
      credentials: 'same-origin',
    });
    if (!res.ok) {
      let msg = 'The recording could not be loaded.';
      try {
        const body = (await res.json()) as { error?: string };
        if (body?.error) msg = asSentence(body.error);
      } catch {
        // keep fallback message on non-JSON responses
      }
      throw new APIError(res.status, msg);
    }
    if (Number(res.headers.get('Content-Length')) > MAX_PLAYABLE_BYTES) {
      await res.body?.cancel();
      throw new Error('This recording is too large to play in the browser.');
    }
    return {
      castText: await res.text(),
      verified: res.headers.get('X-Sliprail-Recording-Verified') === 'true',
      sha256: res.headers.get('X-Sliprail-Recording-SHA256') ?? '',
    };
  },

  listAudit: (params: { action?: string; actor?: string; outcome?: string; severity?: string; q?: string; since?: string; limit?: number } = {}) =>
    request<{ events: AuditEvent[]; more: boolean }>(`/api/v1/audit${toQuery(params)}`),
  verifyAudit: () => request<{ verification: AuditVerification }>('/api/v1/audit/verify'),
  getAuditHealth: async (): Promise<AuditHealthStatus> => {
    const res = await reach('/healthz/audit', { credentials: 'same-origin' });
    try {
      return (await res.json()) as AuditHealthStatus;
    } catch {
      throw new APIError(res.status, `Audit health endpoint returned HTTP ${res.status}`);
    }
  },
  getNotificationStatus: () => request<{ webhook: WebhookStatus; email?: EmailStatus }>('/api/v1/notifications/status'),
  sendTestEmail: () => request<{ sent: boolean; to: string }>('/api/v1/notifications/test-email', { method: 'POST' }),
  sendTestWebhook: () =>
    request<{ sent: boolean; webhook: WebhookStatus }>('/api/v1/notifications/test', {
      method: 'POST',
    }),

  listUsers: () => request<{ users: User[] }>('/api/v1/users'),
  createUser: (payload: { email: string; display_name: string; role: string; password: string }) =>
    request<{ user: User }>('/api/v1/users', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateUser: (id: string, payload: { role?: string; enabled?: boolean }) =>
    request<{ user: User }>(`/api/v1/users/${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  revokeUserSessions: (id: string) =>
    request<{ sessions_revoked: number }>(`/api/v1/users/${encodeURIComponent(id)}/revoke-sessions`, {
      method: 'POST',
    }),
  unlockUser: (id: string) =>
    request<{ user: User; unlocked: boolean }>(`/api/v1/users/${encodeURIComponent(id)}/unlock`, {
      method: 'POST',
    }),
  resetUserPassword: (id: string, password: string) =>
    request<{ password_reset: boolean; sessions_revoked: number }>(`/api/v1/users/${encodeURIComponent(id)}/reset-password`, {
      method: 'POST',
      body: JSON.stringify({ password }),
    }),

  getAccessReviews: () => request<AccessReviewReport>('/api/v1/access-reviews'),
  revalidateAccess: (userIds: string[], note: string) =>
    request<{ users: User[] }>('/api/v1/access-reviews/revalidate', {
      method: 'POST',
      body: JSON.stringify({ user_ids: userIds, note }),
    }),

  listAPITokens: () => request<{ tokens: APIToken[] }>('/api/v1/tokens'),
  createAPIToken: (payload: { name: string; scopes: APITokenScope[]; expires_in_days: number }) =>
    request<{ token: APIToken; bearer_token: string }>('/api/v1/tokens', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  revokeAPIToken: (id: string) =>
    request<{ revoked: boolean }>(`/api/v1/tokens/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    }),

  getCompliance: (query: string) => request<CompliancePack>(`/api/v1/compliance/summary?${query}`),
  getCompliancePosture: () => request<{ posture: PostureReport }>('/api/v1/compliance/posture'),
};
