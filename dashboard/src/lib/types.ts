// Mirrors docs/api.yaml (generated from the FastAPI server).
export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type RiskStatus =
  "open" | "acknowledged" | "resolved" | "false_positive";
export type Role = "viewer" | "analyst" | "admin";
export type OsType = "linux" | "windows" | "macos";

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
export const STATUSES: RiskStatus[] = [
  "open",
  "acknowledged",
  "resolved",
  "false_positive",
];

export interface Org {
  id: string;
  name: string;
  slug: string;
  plan: string;
  role: Role;
  via_partner?: boolean; // reached as staff of the MSP partner that manages it
  partner_name?: string | null; // the MSP partner that manages this organization (its plan is theirs)
}
export interface PartnerRef {
  id: string;
  name: string;
  role: Role;
  machine_pool: number;
  machines_used: number;
}
export interface PendingInvite {
  id: string;
  org_name: string;
  role: Role;
  invited_by: string | null;
  expires_at: string;
}
export interface Me {
  user_id: string;
  email: string | null;
  orgs: Org[];
  pending_invites: PendingInvite[];
  is_platform_admin: boolean;
  partner?: PartnerRef | null;
}
export interface PartnerClient {
  id: string;
  name: string;
  machine_count: number;
  open_critical: number;
  open_high: number;
  open_total: number;
  last_seen_at: string | null;
  created_at: string;
  suspended: boolean;
}
export interface PartnerOverview {
  partner: PartnerRef;
  clients: PartnerClient[];
}
export interface PartnerStaff {
  user_id: string;
  email: string | null;
  role: Role;
  added_at: string;
}
export interface PartnerBranding {
  brand_name: string | null;
  brand_color: string | null;
  hide_vras_credit: boolean;
  logo_data_url: string | null;
}
export interface PartnerLogItem {
  id: number;
  actor_email: string | null;
  action: string;
  detail: Record<string, unknown>;
  created_at: string;
}
export interface OrgBranding extends PartnerBranding {
  managed_by: string | null;
}
export interface AdminPartner {
  id: string;
  name: string;
  machine_pool: number;
  machines_used: number;
  client_count: number;
  staff_count: number;
  admin_emails: string[];
  created_at: string;
}
export interface OrgDetail {
  id: string;
  name: string;
  slug: string;
  plan: string;
  max_agents: number;
  machine_count: number;
  member_count: number;
  weekly_digest: boolean;
  created_at: string;
}
export interface Member {
  user_id: string;
  email: string | null;
  role: Role;
  joined_at: string;
  is_you: boolean;
}
export interface Invite {
  id: string;
  email: string;
  role: Role;
  created_at: string;
  expires_at: string;
  email_sent: boolean;
}
export interface AuditEntry {
  id: number;
  actor_email: string | null;
  action: string;
  target: string | null;
  detail: Record<string, unknown> | null;
  created_at: string;
}
export interface AuditPage {
  items: AuditEntry[];
  next_before: number | null;
}
export interface AdminOrg {
  id: string;
  name: string;
  plan: string;
  max_agents: number;
  machine_count: number;
  member_count: number;
  open_critical: number;
  admin_emails: string[];
  last_seen_at: string | null;
  created_at: string;
  suspended: boolean;
  billing_status?: string | null;
  partner_id?: string | null;
  partner_name?: string | null;
}
export interface BillingPrice {
  interval: "month" | "year";
  amount: string | null;
  currency: string | null;
}
export interface Billing {
  plan: string;
  max_agents: number;
  machine_count: number;
  free_machines: number;
  pro_machines: number;
  status: "active" | "trialing" | "past_due" | "paused" | "canceled" | null;
  interval: "month" | "year" | null;
  period_end: string | null;
  cancel_at: string | null;
  billing_enabled: boolean;
  can_manage: boolean;
  has_subscription: boolean;
  managed_by_owner: boolean;
  partner_name?: string | null; // set when an MSP partner manages this organization
  partner_machines?: number | null; // machines used across the partner's whole pool
  environment: "sandbox" | "live";
  client_token: string | null;
  prices: BillingPrice[];
}
export interface Checkout {
  transaction_id: string;
  environment: "sandbox" | "live";
  client_token: string;
}
export interface AdminStats {
  orgs: number;
  users: number;
  machines: number;
  open_critical: number;
  suspended_orgs: number;
  orgs_last_7_days: number;
}
export interface RiskSummary {
  critical: number;
  high: number;
  medium: number;
  low: number;
}
export interface TopCve {
  cve_id: string;
  description: string;
  affected_machines: number;
  final_score: number;
  severity_label: Severity;
}
export interface TrendPoint {
  date: string;
  critical: number;
  high: number;
}
export interface DashboardSummary {
  total_machines: number;
  active_machines: number;
  stale_machines: number;
  open_risks: RiskSummary;
  top_cves: TopCve[];
  risk_trend: TrendPoint[];
}
export interface Risk {
  id: string;
  cve_id: string;
  cve_description: string;
  package_name: string;
  package_version: string;
  agent_id: string;
  hostname: string;
  cvss_score: number | null;
  epss_score: number | null;
  has_exploit: boolean;
  final_score: number;
  severity_label: Severity;
  status: RiskStatus;
  resolved_at: string | null;
  computed_at: string;
  fixed_version?: string | null;
  fix_source?: "distro" | "upstream" | null;
  fix_command?: string | null;
  advisory_url?: string | null;
}
export interface RisksPage {
  items: Risk[];
  total: number;
  page: number;
  page_size: number;
}
export interface GroupRef {
  id: string;
  name: string;
}
export interface Group extends GroupRef {
  machine_count: number;
}

export type LifecycleStatus = "supported" | "ending_soon" | "ended";
export interface Lifecycle {
  name: string;
  ends_on: string | null;
  status: LifecycleStatus;
}
export interface Disk {
  name: string;
  total_gb: number;
  free_gb: number;
}
export interface Hardware {
  agent_id: string;
  updated_at: string;
  os_name: string | null;
  os_build: string | null;
  os_edition: string | null;
  manufacturer: string | null;
  model: string | null;
  serial_number: string | null;
  cpu_model: string | null;
  cpu_cores: number | null;
  ram_mb: number | null;
  disks: Disk[] | null;
  mac_addresses: string[] | null;
  uptime_seconds: number | null;
  reboot_required: boolean | null;
}

export interface UpdateSummary {
  total: number;
  security: number;
  security_known: boolean;
  checked_at: string;
  manager: string;
}
export interface PendingFinding {
  cve_id: string;
  severity: Severity;
  score: number;
}
export interface PendingUpdate {
  name: string;
  arch: string | null;
  installed_version: string | null;
  available_version: string;
  security: boolean;
  repo: string | null;
  /** Windows only: what the update is called, Microsoft's label, the CVEs Microsoft lists, restart needed. */
  title?: string | null;
  severity?: string | null;
  cve_ids?: string[];
  reboot_required?: boolean | null;
  clears: PendingFinding[];
  related: number;
}
export interface MachineUpdates {
  agent_id: string;
  manager: string;
  checked_at: string;
  total: number;
  security_total: number;
  security_known: boolean;
  truncated: boolean;
  items: PendingUpdate[];
}

export interface Machine {
  agent_id: string;
  hostname: string;
  display_name: string | null;
  os_families: OsFamily[];
  os_type: OsType;
  os_version: string | null;
  ip_address: string | null;
  last_seen_at: string | null;
  is_active: boolean;
  stale: boolean;
  groups: GroupRef[];
  risk_summary: RiskSummary;
  lifecycle: Lifecycle | null;
  updates: UpdateSummary | null;
  jobs_enabled: boolean;
  reboot_enabled: boolean;
  scripts_enabled: boolean;
}
export interface MachinesResponse {
  items: Machine[];
  total: number;
}
export interface OrgToken {
  org_token: string;
  expires_at: string;
}
export type WebhookKind = "slack" | "teams" | "discord" | "generic";
export const WEBHOOK_KINDS: WebhookKind[] = [
  "slack",
  "teams",
  "discord",
  "generic",
];
export const WEBHOOK_KIND_LABELS: Record<WebhookKind, string> = {
  slack: "Slack",
  teams: "Microsoft Teams",
  discord: "Discord",
  generic: "Other (JSON)",
};
export interface Webhook {
  id: string;
  name: string;
  kind: WebhookKind;
  url_masked: string;
  on_new_finding: boolean;
  severity_threshold: Severity;
  on_new_kev: boolean;
  on_machine_stale: boolean;
  on_exploit_watch: boolean;
  is_active: boolean;
  created_at: string;
  last_attempt_at: string | null;
  last_ok_at: string | null;
  last_error: string | null;
  failures: number;
}
export interface WebhookInput {
  name: string;
  kind: WebhookKind;
  url: string;
  on_new_finding: boolean;
  severity_threshold: Severity;
  on_new_kev: boolean;
  on_machine_stale: boolean;
  on_exploit_watch: boolean;
}

export type TicketKind = "github_link" | "webhook" | "github_api" | "jira_api";
export const TICKET_KINDS: TicketKind[] = [
  "github_link",
  "webhook",
  "github_api",
  "jira_api",
];
export const TICKET_KIND_LABELS: Record<TicketKind, string> = {
  github_link: "GitHub issue link (opens a pre-filled page)",
  webhook: "Ticket webhook (Jira Automation, Zapier, n8n…)",
  github_api: "GitHub: create the issue for me (token)",
  jira_api: "Jira Cloud: create the issue for me (API token)",
};
export interface TicketDestination {
  id: string;
  name: string;
  kind: TicketKind;
  target_label: string;
  created_at: string;
  last_used_at: string | null;
  last_ok_at: string | null;
  last_error: string | null;
}
export interface TicketDestinations {
  destinations: TicketDestination[];
  tokens_available: boolean;
}
export interface TicketDestinationInput {
  name: string;
  kind: TicketKind;
  repo?: string;
  url?: string;
  site?: string;
  project_key?: string;
  issue_type?: string;
  email?: string;
  token?: string;
}
export interface TicketText {
  title: string;
  body: string;
  email_body: string;
}
export interface TicketResult {
  ok: boolean;
  detail: string;
  open_url: string | null;
  ticket_url: string | null;
  ticket_ref: string | null;
}

export interface ExploitWatchItem {
  cve_id: string;
  kind: "kev" | "epss";
  created_at: string;
  epss_before: number | null;
  epss_after: number | null;
  due_date: string | null;
  machines: number;
  package: string | null;
}

export interface AlertRule {
  id: string;
  name: string;
  severity_threshold: Severity;
  notify_email: string[];
  is_active: boolean;
  created_at: string;
}
export interface AlertEvent {
  id: string;
  cve_id: string;
  hostname: string | null;
  rule_name: string;
  sent_at: string;
  channels: string[];
}
/** Must match FAMILIES in server/app/services/osfamily.py. */
export const OS_FAMILIES = [
  "windows",
  "linux",
  "macos",
  "debian_based",
  "ubuntu",
  "kali",
  "debian",
  "redhat",
] as const;
export type OsFamily = (typeof OS_FAMILIES)[number];
export const OS_FAMILY_LABELS: Record<OsFamily, string> = {
  windows: "Windows",
  linux: "Linux (all)",
  macos: "macOS",
  debian_based: "Debian-based (Debian, Ubuntu, Kali…)",
  ubuntu: "Ubuntu",
  kali: "Kali",
  debian: "Debian",
  redhat: "Red Hat family (RHEL, Rocky, Alma…)",
};

export interface RiskFilters {
  os?: OsFamily | "";
  severity?: Severity | "";
  status?: RiskStatus | "";
  agent_id?: string;
  group_id?: string;
  search?: string;
  page?: number;
  page_size?: number;
}

export interface ActionMachine {
  agent_id: string;
  hostname: string;
}
export interface Action {
  key: string;
  package_name: string;
  installed_version: string;
  install_source: string;
  os_type: string | null;
  target_version: string | null;
  fix_source: "distro" | "upstream" | null;
  fix_command: string | null;
  machine_count: number;
  machines: ActionMachine[];
  findings_cleared: number;
  findings_remaining: number;
  worst_severity: Severity;
  top_score: number;
  kev_count: number;
  kev_due: string | null;
  ransomware: boolean;
  risk_removed_pct: number;
  cve_ids: string[];
}
export interface GuideStep {
  text: string;
  command: string | null;
}
export interface Guide {
  headline: string;
  risk: "low" | "medium" | "high";
  restart: "none" | "app" | "service" | "reboot";
  restart_text: string;
  family: string | null;
  before: string[];
  steps: GuideStep[];
  could_break: string[];
  verify: GuideStep[];
  rollback: string[];
  notes: string[];
}
export interface ActionsResponse {
  actions: Action[];
  no_fix: Action[];
  open_findings: number;
  top_actions_pct: number;
  top_actions_count: number;
}

export type InstallSource =
  | "dpkg"
  | "rpm"
  | "pip"
  | "npm"
  | "wmi"
  | "registry"
  | "manual"
  | "brew"
  | "app";
export const INSTALL_SOURCES: InstallSource[] = [
  "dpkg",
  "rpm",
  "pip",
  "npm",
  "wmi",
  "registry",
  "manual",
  "brew",
  "app",
];
export const INSTALL_SOURCE_LABELS: Record<InstallSource, string> = {
  dpkg: "Debian / Ubuntu package (dpkg)",
  rpm: "Red Hat family package (rpm)",
  pip: "Python (pip)",
  npm: "Node.js (npm)",
  wmi: "Windows (installed products)",
  registry: "Windows (programs list)",
  manual: "Other",
  brew: "Mac (Homebrew)",
  app: "Mac (applications)",
};

export interface SoftwareItem {
  name: string;
  version: string;
  install_source: InstallSource;
  vendor: string | null;
  machine_count: number;
  open_findings: number;
  worst_severity: Severity | null;
}
export interface SoftwarePage {
  items: SoftwareItem[];
  total: number;
  page: number;
  page_size: number;
}
export interface SoftwareMachine {
  agent_id: string;
  hostname: string;
  os_type: string;
  open_findings: number;
}
export interface SoftwareExportRow {
  hostname: string;
  os_type: string;
  name: string;
  version: string;
  vendor: string | null;
  install_source: InstallSource;
  source_package: string | null;
}
export interface SoftwareExport {
  items: SoftwareExportRow[];
  truncated: boolean;
}
export interface SoftwareFilters {
  search?: string;
  os?: OsFamily | "";
  install_source?: InstallSource | "";
  agent_id?: string;
  group_id?: string;
  page?: number;
  page_size?: number;
}

// ---- Remediation deadlines (SLAs) and the evidence report ----
export interface SlaPolicy {
  critical_days: number;
  high_days: number;
  medium_days: number;
  low_days: number;
  kev_days: number;
  is_default: boolean;
}
export type SlaPolicyInput = Omit<SlaPolicy, "is_default">;

export interface SlaOpenSeverity {
  severity: Severity;
  open: number;
  breached: number;
  oldest_days: number | null;
  deadline_days: number;
}
export interface SlaWorstFinding {
  cve_id: string;
  hostname: string;
  package: string;
  severity: Severity;
  kev: boolean;
  first_seen_at: string;
  first_seen_estimated: boolean;
  due_at: string;
  days_open: number | null;
  deadline_days: number;
  days_overdue: number | null;
}
export interface SlaClosedStats {
  total: number;
  fixed: number;
  resolved: number;
  false_positive: number;
  other: number;
  measured: number;
  within_deadline: number;
  median_days: number | null;
  p90_days: number | null;
}
export interface RemediationReport {
  period_days: number;
  policy: SlaPolicy;
  coverage: { machines: number; reporting: number; silent: number };
  open: {
    total: number;
    breached: number;
    already_open_at_start: number;
    by_severity: SlaOpenSeverity[];
    worst: SlaWorstFinding[];
  };
  closed: SlaClosedStats & {
    by_severity: (SlaClosedStats & { severity: Severity })[];
  };
  weekly: { week: string; opened: number; closed: number }[];
  tracking_since: string | null;
}
export interface RemediationExportRow {
  cve_id: string;
  hostname: string;
  package: string;
  version: string | null;
  severity: Severity;
  kev: boolean;
  first_seen_at: string;
  first_seen_estimated: boolean;
  closed_at: string | null;
  closed_reason: string | null;
  days_open: number | null;
  deadline_days: number;
  due_at: string;
  verdict: "on time" | "late";
}
export interface RemediationExport {
  items: RemediationExportRow[];
  truncated: boolean;
}

// ---- Saved and scheduled reports ----
export type ReportType =
  | "vulnerabilities"
  | "machines"
  | "software"
  | "remediation"
  | "hardware"
  | "updates";
export type ReportFrequency = "none" | "daily" | "weekly" | "monthly";
export const REPORT_TYPES: ReportType[] = [
  "vulnerabilities",
  "machines",
  "software",
  "remediation",
  "hardware",
  "updates",
];
export const REPORT_TYPE_LABELS: Record<ReportType, string> = {
  vulnerabilities: "Open vulnerabilities",
  machines: "Machines and their open findings",
  software: "Installed software",
  remediation: "Remediation deadlines and time to fix",
  hardware: "Hardware and end-of-support",
  updates: "Missing updates",
};
export interface SavedReportInput {
  name: string;
  report_type: ReportType;
  group_id: string | null;
  period_days: number;
  frequency: ReportFrequency;
  weekday: number | null;
  day_of_month: number | null;
  recipients: string[];
  is_active: boolean;
}
export interface SavedReport extends SavedReportInput {
  id: string;
  group_name: string | null;
  created_at: string;
  last_sent_on: string | null;
  last_attempt_at: string | null;
  last_error: string | null;
}

// ---- API keys ----
export type ApiKeyStatus = "active" | "expired" | "revoked";
export const API_KEY_EXPIRY_CHOICES: { days: number | null; label: string }[] =
  [
    { days: null, label: "Never" },
    { days: 30, label: "30 days" },
    { days: 90, label: "90 days" },
    { days: 180, label: "180 days" },
    { days: 365, label: "1 year" },
  ];
export interface ApiKey {
  id: string;
  name: string;
  key_prefix: string;
  status: ApiKeyStatus;
  created_at: string;
  created_by_email: string | null;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
}
export interface ApiKeyCreated extends ApiKey {
  key: string;
}

export type JobStatus =
  | "pending_approval"
  | "approved"
  | "running"
  | "succeeded"
  | "failed"
  | "rejected"
  | "cancelled"
  | "expired";
export const JOB_STATUS_LABEL: Record<JobStatus, string> = {
  pending_approval: "Waiting for approval",
  approved: "Approved, waiting for the machine",
  running: "Running",
  succeeded: "Done",
  failed: "Failed",
  rejected: "Rejected",
  cancelled: "Cancelled",
  expired: "Expired",
};
export const JOB_ACTIVE: JobStatus[] = [
  "pending_approval",
  "approved",
  "running",
];
export type JobKind =
  | "upgrade_packages"
  | "install_windows_updates"
  | "winget_upgrade"
  | "brew_upgrade"
  | "install_apple_updates"
  | "install_software"
  | "remove_software"
  | "run_script";
export const JOB_KIND_LABEL: Record<JobKind, string> = {
  upgrade_packages: "Package upgrade",
  install_windows_updates: "Windows updates",
  winget_upgrade: "App upgrade (winget)",
  brew_upgrade: "Homebrew upgrade",
  install_apple_updates: "Apple updates",
  install_software: "Install software",
  remove_software: "Remove software",
  run_script: "Run script",
};
export const isSoftwareKind = (k: JobKind): boolean =>
  k === "install_software" || k === "remove_software";
/** Software and script requests are not offered "Try again": they are never repeated without a fresh request. */
export const isNoRetryKind = (k: JobKind): boolean =>
  isSoftwareKind(k) || k === "run_script";
export interface JobResult {
  summary: string;
  packages: { name: string; before: string | null; after: string | null }[];
  output: string;
  reboot_required: boolean | null;
}
export interface Job {
  id: string;
  agent_id: string;
  hostname: string;
  kind: JobKind;
  packages: string[];
  dry_run: boolean;
  status: JobStatus;
  requested_by_email: string | null;
  approved_by_email: string | null;
  created_at: string;
  approved_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  expires_at: string | null;
  can_approve: boolean;
  can_stop_waiting?: boolean;
  result: JobResult | null;
  reboot: "never" | "if_needed";
  ignore_window: boolean;
  attempt: number;
  max_attempts: number;
  not_before: string | null;
  waiting_for_window: boolean;
  window_opens_at: string | null;
  policy_name: string | null;
  ring: number | null;
  batch_id: string | null;
  catalog_item: string | null;
  script_name: string | null;
}
export interface CatalogInput {
  name: string;
  apt_name: string | null;
  dnf_name: string | null;
  winget_id: string | null;
  notes: string | null;
}
export interface CatalogItem extends CatalogInput {
  id: string;
  created_by_email: string | null;
  created_at: string;
}
export interface DeployInput {
  catalog_id: string;
  action: "install" | "remove";
  agent_ids: string[];
  group_id: string | null;
  dry_run: boolean;
  reboot: "never" | "if_needed";
  ignore_window: boolean;
  max_attempts: number;
}
export interface DeploySkipped {
  agent_id: string;
  hostname: string;
  code: string;
  reason: string;
}
export interface DeployResult {
  batch_id: string | null;
  created: Job[];
  skipped: DeploySkipped[];
}
export interface JobOptions {
  reboot?: "never" | "if_needed";
  ignore_window?: boolean;
  max_attempts?: number;
}

export const WEEKDAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
export interface MaintenanceWindow {
  id: string;
  name: string;
  group_id: string | null;
  group_name: string | null;
  days: number[];
  start_time: string;
  duration_minutes: number;
  timezone: string;
  is_active: boolean;
  summary: string;
  machine_count: number;
  next_start: string | null;
}
export interface MaintenanceWindowInput {
  name: string;
  group_id: string | null;
  days: number[];
  start_time: string;
  duration_minutes: number;
  timezone: string;
  is_active: boolean;
}
export interface MaintenanceMachine {
  restricted: boolean;
  open_now: boolean;
  opens_at: string | null;
  closes_at: string | null;
  windows: string[];
}
export interface JobsResponse {
  items: Job[];
  jobs_configured: boolean;
}

export interface PolicyRing {
  position: number;
  group_id: string;
  group_name: string;
  machine_count: number;
}
export interface Policy {
  id: string;
  name: string;
  is_active: boolean;
  scope: "security" | "all";
  auto_approve: boolean;
  auto_approve_active: boolean;
  needs_confirmation: boolean;
  can_confirm: boolean;
  confirmed_by: string | null;
  reboot: boolean;
  max_attempts: number;
  exclude: string[];
  soak_days: number;
  min_success_pct: number;
  rings: PolicyRing[];
  updated_by_email: string | null;
  created_at: string;
  updated_at: string;
}
export interface PolicyInput {
  name: string;
  is_active: boolean;
  scope: "security" | "all";
  auto_approve: boolean;
  reboot: boolean;
  max_attempts: number;
  exclude: string[];
  soak_days: number;
  min_success_pct: number;
  rings: string[];
}
export interface PolicyRingStatus {
  position: number;
  group_name: string;
  machines: number;
  ready: number;
  updates_waiting: number;
  open: number;
  held: number;
  succeeded: number;
  failed: number;
  in_progress: number;
}
export interface PolicyHeldItem {
  ring: number;
  name: string;
  version: string;
  state: "waiting" | "soaking" | "paused";
  detail: string;
}
export interface PolicyStatus {
  rings: PolicyRingStatus[];
  held: PolicyHeldItem[];
  jobs_configured: boolean;
}

export type ScriptShell = "bash" | "powershell";
export const SCRIPT_SHELL_LABEL: Record<ScriptShell, string> = {
  bash: "bash (Linux)",
  powershell: "PowerShell (Windows)",
};
export const MAX_SCRIPT_CHARS = 8000;
export interface ScriptInput {
  name: string;
  shell: ScriptShell;
  description: string;
  body: string;
}
export interface Script extends ScriptInput {
  id: string;
  sha256: string;
  version: number;
  author_email: string | null;
  approved: boolean;
  approved_version: number | null;
  approved_by_email: string | null;
  approved_at: string | null;
  can_approve: boolean;
  created_at: string;
  updated_at: string;
}
export interface ScriptRunInput {
  agent_ids: string[];
  group_id: string | null;
  dry_run: boolean;
  ignore_window: boolean;
  timeout_seconds: number;
}

// ---- Packages (OSV.dev) and SBOM ----
export type AdvisorySeverity = Severity | "UNKNOWN";
export type PackageStatus = "vulnerable" | "clean" | "unchecked" | "all";

export interface PackageAdvisory {
  id: string;
  summary: string;
  severity: AdvisorySeverity;
  aliases: string[];
  fixed_version: string | null;
  known_exploited: boolean;
  url: string;
}

export type PackageEcosystem = "PyPI" | "npm" | "Go" | "Maven" | "crates.io";
export type PackageOrigin = "all" | "installed" | "project";

export interface PackageItem {
  ecosystem: PackageEcosystem;
  origins: ("installed" | "project")[];
  projects: { agent_id: string; hostname: string; folder: string }[];
  name: string;
  version: string;
  checked: boolean;
  machine_count: number;
  machines: { agent_id: string; hostname: string }[];
  advisories: PackageAdvisory[];
  top_severity: AdvisorySeverity | null;
  known_exploited: boolean;
  fix_version: string | null;
}

export interface PackagesSummary {
  packages: number;
  checked: number;
  unchecked: number;
  vulnerable: number;
  advisories: number;
  exploited: number;
  machines_affected: number;
  by_severity: Record<string, number>;
  last_checked_at: string | null;
  project_machines: number;
  project_truncated: number;
}

export interface PackagesPage {
  summary: PackagesSummary;
  total: number;
  items: PackageItem[];
}

export interface PackagesFilters {
  status: PackageStatus;
  origin: PackageOrigin;
  ecosystem: PackageEcosystem | "";
  search: string;
  agent_id: string;
  group_id: string;
  page: number;
  page_size: number;
}

export interface PackagesCheckResult {
  asked: number;
  recorded: number;
  skipped: number;
  advisories_found: number;
  more_to_check: boolean;
  notes: string[];
}

export type ComplianceFrameworkKey =
  "cyber_essentials" | "iso27001" | "pci_dss" | "hipaa";

export interface ComplianceCheck {
  status: "ok" | "attention" | "info";
  text: string;
}

export interface ComplianceControl {
  id: string;
  title: string;
  asks: string;
  coverage: "evidenced" | "partly" | "not_covered";
  note: string;
  result: "ok" | "attention" | "no_data" | "not_assessed";
  checks: ComplianceCheck[];
}

export interface CompliancePack {
  framework: { key: string; name: string; version: string };
  organization: string;
  scope: { group: string | null; label: string };
  period_days: number;
  generated_at: string;
  summary: {
    controls: number;
    evidenced: number;
    partly: number;
    not_covered: number;
    attention: number;
    ok: number;
  };
  controls: ComplianceControl[];
  disclaimer: string;
  fingerprint: string;
}

export interface InsurerAnswer {
  id: string;
  topic: string;
  question: string;
  answer: "yes" | "partly" | "no" | "not_evidenced";
  detail: string;
}

export interface InsurerPack {
  type: string;
  version: number;
  organization: string;
  scope: { group: string | null; label: string };
  period_days: number;
  generated_at: string;
  valid_until: string;
  headline: {
    machines: number;
    reporting: number;
    unsupported_systems: number;
    open_findings: number;
    critical_high_past_deadline: number;
    open_known_exploited: number;
    median_days_to_fix: number | null;
  };
  answers: InsurerAnswer[];
  not_evidenced: InsurerAnswer[];
  statement: string;
  fingerprint: string;
}

export interface InsurerPackView {
  pack: InsurerPack;
  signing_configured: boolean;
  key_id: string | null;
}

export interface EvidenceVerifyResult {
  valid: boolean;
  reason: string;
  organization: string | null;
  generated_at: string | null;
  valid_until: string | null;
  expired: boolean | null;
  key_id: string | null;
}

// ---- configuration checks (9h) ----

export type ConfigStatus = "pass" | "fail" | "unknown" | "na";
export type ConfigSeverity = "high" | "medium" | "low";
export type ConfigOs = "linux" | "windows" | "macos";

export interface ConfigCheckRow {
  id: string;
  os: ConfigOs;
  topic: string;
  topic_label: string;
  severity: ConfigSeverity;
  title: string;
  passed: number;
  failed: number;
  unknown: number;
  na: number;
}

export interface ConfigMachineRow {
  agent_id: string;
  hostname: string;
  os_type: ConfigOs;
  reporting: boolean;
  passed: number;
  failed: number;
  unknown: number;
  worst_severity: ConfigSeverity | null;
  checked_at: string | null;
}

export interface ConfigOverview {
  summary: {
    machines: number;
    reporting: number;
    failed_checks: number;
    machines_with_failures: number;
    high_failures: number;
    last_checked_at: string | null;
  };
  checks: ConfigCheckRow[];
  machines: ConfigMachineRow[];
  note: string;
}

export interface ConfigCheckInfo {
  id: string;
  os: ConfigOs;
  topic: string;
  topic_label: string;
  severity: ConfigSeverity;
  title: string;
  why: string;
  fix: string;
  cis: string | null;
}

export interface ConfigCheckDetail {
  check: ConfigCheckInfo;
  machines: {
    agent_id: string;
    hostname: string;
    os_type: ConfigOs;
    status: ConfigStatus;
    detail: string;
    checked_at: string;
  }[];
  note: string;
}

export interface ConfigMachineDetail {
  agent_id: string;
  hostname: string;
  os_type: ConfigOs;
  results: (ConfigCheckInfo & {
    status: ConfigStatus;
    detail: string;
    checked_at: string;
  })[];
  changes: {
    check_id: string;
    title: string;
    from_status: "pass" | "fail";
    to_status: "pass" | "fail";
    changed_at: string;
  }[];
  note: string;
}

export interface ConfigFilters {
  group_id: string;
  os_type: ConfigOs | "";
}
