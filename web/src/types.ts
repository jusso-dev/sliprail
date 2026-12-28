export type Role = 'operator' | 'approver' | 'auditor' | 'admin';

export interface User {
  id: string;
  email: string;
  display_name: string;
  role: Role;
  auth_provider: string;
  external_subject?: string;
  tenant_id?: string;
  /** What the identity provider sent at the last sign-in. */
  groups?: string[];
  enabled: boolean;
  totp_enabled?: boolean;
  failed_login_count?: number;
  locked_until?: string;
  locked?: boolean;
  active_auth_sessions?: number;
  created_at: string;
  updated_at: string;
  last_login_at?: string;
  disabled_reason?: DisabledReason;
}

export type DisabledReason = 'administrator' | 'inactivity' | 'revalidation_overdue';
export type AccessReviewState = 'current' | 'due_soon' | 'overdue' | 'suspended' | 'disabled';

export interface AccessReview {
  user_id: string;
  email: string;
  display_name: string;
  role: Role;
  auth_provider: string;
  enabled: boolean;
  disabled_reason?: DisabledReason;
  state: AccessReviewState;
  /** Missing for an account that has never signed in. */
  last_sign_in_at?: string;
  inactive_days: number;
  inactivity_due_at?: string;
  validated_at: string;
  validated_by?: string;
  validation_note?: string;
  revalidation_due_at?: string;
  active_api_tokens?: number;
  overdue_for?: DisabledReason;
  sole_admin?: boolean;
}

export interface AccessReviewReport {
  policy: { inactivity_days: number; revalidation_days: number };
  summary: {
    total: number;
    current: number;
    due_soon: number;
    overdue: number;
    suspended: number;
    disabled: number;
  };
  reviews: AccessReview[];
}

export interface TOTPEnrolment {
  secret: string;
  otpauth_uri: string;
  issuer: string;
  account: string;
  period: number;
  digits: number;
}

export interface AuthSessionInfo {
  id: string;
  auth_method: string;
  client_ip: string;
  user_agent: string;
  created_at: string;
  expires_at: string;
  last_active_at: string;
  current: boolean;
}

export type APITokenScope = 'audit:read' | 'compliance:read' | 'inventory:read' | 'sessions:read';

export interface APIToken {
  id: string;
  name: string;
  prefix: string;
  scopes: APITokenScope[];
  created_by_id: string;
  created_by_email: string;
  created_at: string;
  expires_at: string;
  last_used_at?: string;
  revoked_at?: string;
}

export interface DemoPersona {
  email: string;
  display_name: string;
  role: Role;
  description: string;
}

export interface AuthConfig {
  org_name: string;
  data_residency: string;
  version: string;
  auth_mode: 'local' | 'oidc' | 'hybrid';
  oidc_enabled: boolean;
  /** Named on the sign-in button. Empty if Sliprail does not know its name. */
  oidc_provider?: string;
  local_enabled: boolean;
  demo_mode: boolean;
  allow_self_approval: boolean;
  rdp_guacd_enabled?: boolean;
  /** True if a separate gateway can redeem remote desktop tickets. */
  rdp_ticket_enabled?: boolean;
  ssh_bastion_enabled?: boolean;
  ticket_pattern?: string;
  credential_max_age_days?: number;
  /** Seconds without activity before the console signs out. Zero means the limit is off. */
  idle_timeout_seconds?: number;
  /** The zone that every date in the console is shown in, such as Australia/Sydney. */
  time_zone?: string;
  demo_personas?: DemoPersona[];
}

export type Protocol = 'ssh' | 'rdp' | 'kubernetes' | 'cloud_cli';
export type Environment = 'production' | 'staging' | 'development';
export type NetworkPath = 'direct' | 'blaktail';

export interface Target {
  id: string;
  /** False if the target is only for other people. */
  can_request?: boolean;
  name: string;
  protocol: Protocol;
  hostname: string;
  port: number;
  description?: string;
  environment: Environment;
  eam_tier: 0 | 1 | 2;
  network_path: NetworkPath;
  blaktail_node?: string;
  blaktail_tags?: string[];
  host_key_fingerprint?: string;
  credential_id?: string;
  use_ssh_ca?: boolean;
  ssh_cert_principal?: string;
  allowed_days?: string;
  window_start?: string;
  window_end?: string;
  window_timezone?: string;
  allowed_cidrs?: string;
  allowed_principals?: string;
  /** How many approvals this change has just ended. */
  approvals_ended?: number;
  /** Who decides on requests. Missing means everyone with the role. */
  approvers?: string;
  max_duration_minutes: number;
  idle_timeout_minutes?: number;
  require_approval: boolean;
  approvals_required: number;
  allow_break_glass: boolean;
  require_ticket: boolean;
  exclusive_session?: boolean;
  tags?: string[];
  metadata?: Record<string, string>;
  enabled: boolean;
  created_at: string;
  updated_at: string;
}

export type ProviderType = 'local' | 'keyring' | 'azure_key_vault';
export type CredentialKind = 'ssh_private_key' | 'ssh_password' | 'rdp_password' | 'cloud_token' | 'kube_token';

export interface CredentialMetadata {
  id: string;
  name: string;
  provider: ProviderType;
  kind: CredentialKind;
  username: string;
  external_ref?: string;
  fingerprint?: string;
  description?: string;
  /** Hosts the credential may be sent to, separated by commas. Missing means any host. */
  allowed_hosts?: string;
  created_by?: string;
  created_at: string;
  rotated_at: string;
  targets_using_count?: number;
  bound_targets?: string[];
  /** How many approvals the change that was just made has ended */
  approvals_ended?: number;
}

/** Hosts in FIPS mode accept only ecdsa. */
export type SSHCAKeyType = 'ed25519' | 'ecdsa';

export interface SSHCAPublicInfo {
  initialised: boolean;
  public_key?: string;
  fingerprint?: string;
  algorithm?: string;
  certs_issued: number;
  created_at?: string;
  rotated_at?: string;
  sshd_config_snippet?: string;
}

export interface IssuedSSHCertRecord {
  serial: number;
  key_id: string;
  principal: string;
  actor_email: string;
  target_id?: string;
  target_name?: string;
  session_id?: string;
  grant_id?: string;
  client_ip?: string;
  ca_fingerprint?: string;
  issued_at: string;
  valid_before: string;
  active: boolean;
  revoked?: boolean;
}

export type RequestStatus = 'pending' | 'approved' | 'denied' | 'cancelled' | 'expired' | 'revoked';

export interface RequestApproval {
  id: string;
  request_id: string;
  reviewer_id: string;
  reviewer_email: string;
  note?: string;
  approved_at: string;
}

export interface AccessRequest {
  id: string;
  target_id: string;
  target_name: string;
  target_protocol: Protocol;
  target_eam_tier: 0 | 1 | 2;
  target_environment: Environment;
  requester_id: string;
  requester_email: string;
  duration_minutes: number;
  reason: string;
  ticket_ref?: string;
  status: RequestStatus;
  approvals_required: number;
  approvals_count: number;
  approvals?: RequestApproval[];
  is_break_glass: boolean;
  break_glass_reviewed_at?: string;
  break_glass_reviewed_by?: string;
  break_glass_review_note?: string;
  reviewer_id?: string;
  reviewer_email?: string;
  review_note?: string;
  created_at: string;
  starts_at?: string;
  reviewed_at?: string;
  approved_at?: string;
  expires_at?: string;
  revoked_at?: string;
  approvers?: string;
  /** You can approve or deny it now, or extend the access. */
  can_decide?: boolean;
}

export type SessionStatus = 'active' | 'ended' | 'killed' | 'expired' | 'failed';

export interface PAMSession {
  id: string;
  grant_id: string;
  target_id: string;
  target_name: string;
  protocol: Protocol;
  user_id: string;
  user_email: string;
  client_ip?: string;
  status: SessionStatus;
  host_key_fingerprint?: string;
  has_recording: boolean;
  recording_sha256?: string;
  recording_bytes: number;
  command_count: number;
  flagged_command_count?: number;
  started_at: string;
  ended_at?: string;
  expires_at: string;
  terminated_by?: string;
  termination_reason?: string;
  /** Why the person asked for access. */
  reason?: string;
  ticket_ref?: string;
}

/** Why someone had access in a session, and who allowed it. */
export interface SessionAccess {
  reason: string;
  ticket_ref?: string;
  duration_minutes: number;
  approvals: AccessDecision[];
  /** Nobody had to approve it. */
  emergency: boolean;
  review?: AccessDecision;
}

export interface AccessDecision {
  by: string;
  at: string;
  note?: string;
}

export interface SessionCommand {
  id: number;
  session_id: string;
  seq: number;
  elapsed_seconds: number;
  command: string;
  redacted: boolean;
  flagged?: boolean;
  flag_reason?: string;
  recorded_at: string;
}

export interface SessionNote {
  id: string;
  session_id: string;
  author_id: string;
  author_email: string;
  author_role: string;
  note: string;
  created_at: string;
}

export interface CommandSearchResult {
  id: number;
  session_id: string;
  target_name: string;
  user_email: string;
  seq: number;
  elapsed_seconds: number;
  command: string;
  redacted: boolean;
  flagged: boolean;
  flag_reason?: string;
  recorded_at: string;
  has_recording: boolean;
}

export interface TranscriptSearchResult {
  session_id: string;
  target_name: string;
  user_email: string;
  protocol: string;
  started_at: string;
  elapsed_seconds: number;
  snippet: string;
  is_marker?: boolean;
  match_count: number;
}

export interface CommandPolicy {
  id: string;
  name: string;
  pattern: string;
  action: 'alert' | 'kill';
  reason: string;
  max_eam_tier: 0 | 1 | 2;
  enabled: boolean;
  created_by?: string;
  created_at: string;
}

export interface PolicyMatchDetail {
  source: 'draft' | 'custom' | 'builtin';
  rule_name: string;
  action: 'alert' | 'kill';
  max_eam_tier: number;
  pattern?: string;
  reason: string;
}

export interface PolicySimulationResult {
  command: string;
  target_eam_tier: number;
  effective_action: 'allow' | 'alert' | 'kill';
  flagged: boolean;
  kill_session: boolean;
  matches: PolicyMatchDetail[];
  builtin_rules_evaluated: number;
  custom_rules_evaluated: number;
}

export interface AuditEvent {
  seq: number;
  event_id: string;
  timestamp: string;
  action: string;
  outcome: string;
  severity: string;
  actor_id?: string;
  actor_email?: string;
  actor_role?: string;
  target_id?: string;
  target_name?: string;
  session_id?: string;
  grant_id?: string;
  client_ip?: string;
  reason?: string;
  ticket_ref?: string;
  details?: Record<string, unknown>;
  prev_hash: string;
  event_hash: string;
  hmac_sig?: string;
}

export interface AuditSinkHealth {
  configured: boolean;
  healthy: boolean;
  required: boolean;
  format?: string;
  delivered_count: number;
  waiting_count: number;
  failed_count: number;
  dropped_count: number;
  consecutive_failures: number;
  last_success_at?: string;
  last_error?: string;
  last_error_at?: string;
}

export interface AuditHealthStatus {
  status: 'ok' | 'degraded';
  chain_valid: boolean;
  head_hash?: string;
  sink: AuditSinkHealth;
}

export interface WebhookDeliveryRecord {
  timestamp: string;
  action: string;
  target_name?: string;
  actor_email?: string;
  status_code?: number;
  attempts: number;
  duration_ms: number;
  success: boolean;
  error?: string;
}

export interface EmailStatus {
  configured: boolean;
  relay?: string;
  sent_count: number;
  failed_count: number;
  waiting_count?: number;
  last_sent_at?: string;
  last_error?: string;
}

export interface WebhookStatus {
  configured: boolean;
  format: string;
  signed: boolean;
  subscribed_events?: string[];
  sent_count: number;
  failed_count: number;
  waiting_count?: number;
  dropped_count: number;
  last_sent_at?: string;
  last_error?: string;
  recent_deliveries?: WebhookDeliveryRecord[];
}

export interface AuditVerification {
  valid: boolean;
  total_events: number;
  first_seq: number;
  last_seq: number;
  head_hash: string;
  hmac_checked: boolean;
  broken_at_seq?: number;
  error?: string;
  verified_at: string;
}

export interface FreezeState {
  frozen: boolean;
  block_break_glass: boolean;
  reason?: string;
  activated_by?: string;
  activated_at?: string;
}

export interface DashboardSummary {
  org_name: string;
  data_residency: string;
  total_targets: number;
  tier0_targets: number;
  pending_requests: number;
  active_grants: number;
  active_sessions: number;
  total_sessions: number;
  recorded_sessions: number;
  recording_files_count?: number;
  recording_bytes_used?: number;
  max_concurrent_sessions?: number;
  max_user_sessions?: number;
  unreviewed_break_glass?: number;
  audit_chain: AuditVerification;
  freeze?: FreezeState;
  siem?: { failing: boolean; required: boolean; waiting: number };
  /** Only if the disk of the server has little space left. */
  disk?: { free_bytes: number; full: boolean } | null;
  /** Sliprail connects only to servers whose host key is saved. */
  strict_host_key?: boolean;
  /** What a new server still needs. Only for administrators, and only until someone has connected to a target. */
  setup?: SetupProgress | null;
}

export interface SetupProgress {
  approver: boolean;
  credential: boolean;
  target: boolean;
  host_key: boolean;
}

/** What an import changes about one target. */
export interface TargetImportChange {
  name: string;
  /** The old and the new value of each setting */
  settings: Record<string, [string, string]>;
  approvals_ended: number;
}

export interface RDPLaunchTicket {
  ticket_id: string;
  session_id: string;
  grant_id: string;
  target_id: string;
  target_name: string;
  gateway_host: string;
  gateway_adapter: string;
  target_hostname: string;
  target_port: number;
  principal: string;
  issued_at: string;
  expires_at: string;
  launch_token: string;
  rdp_descriptor: string;
  credential_injected: boolean;
  notice: string;
}

export interface SSHBastionTicket {
  token: string;
  grant_id: string;
  target_name: string;
  bastion_host: string;
  bastion_port: number;
  expires_at: string;
  ssh_command: string;
  file_transfer?: 'download' | 'upload' | 'both';
  sftp_command?: string;
  host_public_key?: string;
  host_fingerprint?: string;
}

export interface CLITicket {
  ticket_id: string;
  session_id: string;
  grant_id: string;
  target_id?: string;
  protocol: Protocol;
  target_name: string;
  hostname: string;
  port: number;
  principal: string;
  issued_at: string;
  expires_at: string;
  metadata?: Record<string, string>;
  command: string;
  signature: string;
  notice: string;
}

export interface IssuedKubeconfig {
  session_id: string;
  target_name: string;
  expires_at: string;
  filename: string;
  kubeconfig: string;
}

export interface ControlAssessment {
  control_id: string;
  /** The organisation's own number for the control */
  reference?: string;
  framework: string;
  maturity_level?: string;
  title: string;
  status: 'met' | 'partial' | 'attention' | 'external';
  evidence: string;
  recommendation?: string;
}

export interface CompliancePack {
  generated_at: string;
  generated_at_au: string;
  window_days: number;
  window_start: string;
  window_end: string;
  organisation: string;
  data_residency: string;
  sliprail_version: string;
  framework: {
    id: 'essential-eight' | 'asd-essentials';
    name: string;
    subject: string;
    heading: string;
    related_heading: string;
    notice_title: string;
    notice: string;
  };
  result: string;
  result_summary: string;
  source: string;
  summary: {
    total_targets: number;
    tier0_targets: number;
    tier1_targets: number;
    tier2_targets: number;
    dual_approval_targets?: number;
    targets_requiring_approval: number;
    targets_with_vaulted_creds: number;
    targets_with_ssh_ca?: number;
    targets_with_access_windows?: number;
    targets_with_exclusive_lock?: number;
    targets_with_cidr_allowlist?: number;
    targets_with_principal_scope?: number;
    targets_with_idle_override?: number;
    ssh_targets_total?: number;
    ssh_targets_pinned?: number;
    ssh_strict_host_key?: boolean;
    ssh_ca_initialised?: boolean;
    ssh_ca_certs_issued?: number;
    ssh_ca_revoked_certs?: number;
    targets_on_blaktail: number;
    total_credentials: number;
    local_vault_credentials: number;
    keyring_credentials: number;
    azure_key_vault_credentials: number;
    stale_credentials?: number;
    credential_max_age_days?: number;
    requests_in_window: number;
    requests_approved: number;
    requests_denied: number;
    requests_expired: number;
    requests_revoked: number;
    break_glass_requests?: number;
    break_glass_unreviewed?: number;
    mean_grant_duration_minutes: number;
    max_grant_duration_minutes: number;
    sessions_in_window: number;
    recorded_sessions: number;
    verified_recordings: number;
    killed_sessions: number;
    expired_sessions: number;
    total_audited_commands: number;
    flagged_commands?: number;
    redacted_prompt_inputs: number;
    ssh_idle_timeout_minutes?: number;
    siem_sink_configured?: boolean;
    siem_sink_healthy?: boolean;
    siem_sink_required?: boolean;
    auth_mode: string;
    oidc_enabled: boolean;
    demo_mode_active: boolean;
    self_approval_blocked: boolean;
    active_automation_tokens?: number;
  };
  audit_integrity: AuditVerification;
  requirements: ControlAssessment[];
  related_controls: ControlAssessment[];
  gaps?: string[];
}

export interface PostureCheck {
  id: string;
  status: 'pass' | 'warn' | 'fail';
  summary: string;
  recommendation?: string;
}

export interface PostureReport {
  checked_at: string;
  version: string;
  organisation?: string;
  data_residency?: string;
  db_path: string;
  passed: number;
  warnings: number;
  failures: number;
  overall_status: 'pass' | 'warn' | 'fail';
  checks: PostureCheck[];
}

export interface DailyActivityBucket {
  date: string;
  requests: number;
  break_glass: number;
  sessions: number;
  flagged_commands: number;
}

export interface TopTargetStat {
  target_id: string;
  target_name: string;
  protocol: string;
  eam_tier: number;
  request_count: number;
  session_count: number;
}

export interface TopPrincipalStat {
  user_email: string;
  request_count: number;
  session_count: number;
  break_glass_count: number;
}

export interface AccessAnalytics {
  window_days: number;
  generated_at: string;
  daily: DailyActivityBucket[];
  top_targets: TopTargetStat[];
  top_principals: TopPrincipalStat[];
  requests_in_window: number;
  approved_count: number;
  denied_count: number;
  break_glass_count: number;
  pending_overdue_count: number;
  sessions_in_window: number;
  flagged_commands_in_window: number;
  approval_latency_median_seconds: number;
  approval_latency_mean_seconds: number;
}
