// Mirrors docs/api.yaml (generated from the FastAPI server).
export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
export type RiskStatus = "open" | "acknowledged" | "resolved" | "false_positive";
export type Role = "viewer" | "analyst" | "admin";
export type OsType = "linux" | "windows" | "macos";

export const SEVERITIES: Severity[] = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
export const STATUSES: RiskStatus[] = ["open", "acknowledged", "resolved", "false_positive"];

export interface Org {
  id: string;
  name: string;
  slug: string;
  plan: string;
  role: Role;
}
export interface Me {
  user_id: string;
  email: string | null;
  orgs: Org[];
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
}
export interface RisksPage {
  items: Risk[];
  total: number;
  page: number;
  page_size: number;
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
  risk_summary: RiskSummary;
}
export interface MachinesResponse {
  items: Machine[];
  total: number;
}
export interface OrgToken {
  org_token: string;
  expires_at: string;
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
export const OS_FAMILIES = ["windows", "linux", "macos", "debian_based", "ubuntu", "kali", "debian", "redhat"] as const;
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
  search?: string;
  page?: number;
  page_size?: number;
}
