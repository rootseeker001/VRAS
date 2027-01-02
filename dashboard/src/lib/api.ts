import { API_URL } from "./config";
import { supabase } from "./supabase";
import type {
  ActionsResponse,
  CatalogInput,
  CatalogItem,
  Script,
  ScriptInput,
  ScriptRunInput,
  DeployInput,
  DeployResult,
  ApiKey,
  ApiKeyCreated,
  Group,
  Hardware,
  Job,
  JobKind,
  JobOptions,
  MaintenanceMachine,
  MaintenanceWindow,
  MaintenanceWindowInput,
  Policy,
  PolicyInput,
  PolicyStatus,
  JobsResponse,
  MachineUpdates,
  ExploitWatchItem,
  Guide,
  TicketDestinationInput,
  TicketDestinations,
  TicketDestination,
  TicketResult,
  TicketText,
  Webhook,
  WebhookInput,
  RemediationExport,
  ReportType,
  SavedReport,
  SavedReportInput,
  RemediationReport,
  SlaPolicy,
  SlaPolicyInput,
  InstallSource,
  SoftwareExport,
  SoftwareFilters,
  SoftwareMachine,
  SoftwarePage,
  AdminOrg,
  AdminPartner,
  OrgBranding,
  PartnerBranding,
  PartnerClient,
  PartnerLogItem,
  PartnerOverview,
  PartnerStaff,
  Billing,
  Checkout,
  AdminStats,
  AuditPage,
  Invite,
  Member,
  OrgDetail,
  Role,
  AlertEvent,
  AlertRule,
  DashboardSummary,
  Me,
  Machine,
  MachinesResponse,
  Org,
  OrgToken,
  CompliancePack,
  ConfigCheckDetail,
  ConfigFilters,
  ConfigMachineDetail,
  ConfigOverview,
  EvidenceVerifyResult,
  InsurerPackView,
  PackagesCheckResult,
  PackagesFilters,
  PackagesPage,
  Risk,
  RiskFilters,
  RiskStatus,
  RisksPage,
  Severity,
} from "./types";

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

let currentOrgId: string | null = null;
export function setApiOrg(id: string | null): void {
  currentOrgId = id;
}

/**
 * Demo mode (the public /demo): every call is answered from sample data in the browser, and nothing reaches the server.
 * It is switched on only while the demo pages are on screen.
 */
let demoMode = false;
export function setDemoMode(on: boolean): void {
  demoMode = on;
}
export function isDemoMode(): boolean {
  return demoMode;
}
async function demoRequest<T>(method: string, path: string): Promise<T> {
  const demo = await import("./demo");
  const r = demo.demoHandle(method, path);
  if (r.status >= 400) {
    throw new ApiError(
      r.status,
      r.code ?? `HTTP_${r.status}`,
      r.message ?? "Not available in the demo.",
    );
  }
  return r.body as T;
}
async function demoDownloadRefused(): Promise<never> {
  const demo = await import("./demo");
  throw new ApiError(403, "DEMO_READ_ONLY", demo.DEMO_DOWNLOAD_MESSAGE);
}

/** Builds a query string, skipping empty values. */
export function buildQuery(
  params: Record<string, string | number | undefined | null>,
): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
  }
  const s = qs.toString();
  return s ? `?${s}` : "";
}

/** FastAPI returns either {code, detail} or a validation-error list; make both readable. */
export function errorMessage(body: unknown, fallback: string): string {
  if (body && typeof body === "object") {
    const b = body as { detail?: unknown };
    if (typeof b.detail === "string") return b.detail;
    if (Array.isArray(b.detail) && b.detail.length > 0) {
      const first = b.detail[0] as { msg?: string; loc?: unknown[] };
      const field = Array.isArray(first.loc)
        ? first.loc[first.loc.length - 1]
        : undefined;
      return field
        ? `${String(field)}: ${first.msg ?? "invalid"}`
        : (first.msg ?? fallback);
    }
  }
  return fallback;
}

async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  useOrg = true,
): Promise<T> {
  if (demoMode) return demoRequest<T>(method, path);
  const { data } = await supabase.auth.getSession();
  const token = data.session?.access_token;
  const headers: Record<string, string> = { Accept: "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (useOrg && currentOrgId) headers["X-Org-Id"] = currentOrgId;
  if (body !== undefined) headers["Content-Type"] = "application/json";

  let res: Response;
  try {
    res = await fetch(`${API_URL}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new ApiError(
      0,
      "NETWORK",
      "Cannot reach the server. If it was idle it may be waking up; try again in a moment.",
    );
  }
  if (res.status === 204) return undefined as T;
  let json: unknown = null;
  try {
    json = await res.json();
  } catch {
    /* non-JSON error page (e.g. a proxy 502) */
  }
  if (!res.ok) {
    const code =
      (json as { code?: string } | null)?.code ?? `HTTP_${res.status}`;
    throw new ApiError(
      res.status,
      code,
      errorMessage(json, `Request failed (${res.status})`),
    );
  }
  return json as T;
}

/** Fetches a file (a CSV report) with the user's login. Returns the file and the name the server suggests. */
async function download(
  path: string,
  useOrg = true,
): Promise<{ blob: Blob; filename: string }> {
  if (demoMode) return demoDownloadRefused();
  const { data } = await supabase.auth.getSession();
  const headers: Record<string, string> = {};
  if (data.session?.access_token)
    headers.Authorization = `Bearer ${data.session.access_token}`;
  if (useOrg && currentOrgId) headers["X-Org-Id"] = currentOrgId;
  let res: Response;
  try {
    res = await fetch(`${API_URL}${path}`, { headers });
  } catch {
    throw new ApiError(
      0,
      "NETWORK",
      "Cannot reach the server. If it was idle it may be waking up; try again in a moment.",
    );
  }
  if (!res.ok) {
    let json: unknown = null;
    try {
      json = await res.json();
    } catch {
      /* not JSON */
    }
    throw new ApiError(
      res.status,
      (json as { code?: string } | null)?.code ?? `HTTP_${res.status}`,
      errorMessage(json, `Request failed (${res.status})`),
    );
  }
  const match = /filename="([^"]+)"/.exec(
    res.headers.get("Content-Disposition") ?? "",
  );
  const blob = await res.blob();
  // Without a name from the server, at least keep the right kind of file.
  const type = blob.type;
  const fallback = type.includes("pdf")
    ? "vras-report.pdf"
    : type.includes("json")
      ? "vras-report.json"
      : "vras-report.csv";
  return { blob, filename: match?.[1] ?? fallback };
}

/** Sends a file as the request body (the partner logo). */
async function upload<T>(path: string, file: Blob): Promise<T> {
  if (demoMode) return demoDownloadRefused();
  const { data } = await supabase.auth.getSession();
  const headers: Record<string, string> = {
    Accept: "application/json",
    "Content-Type": file.type || "application/octet-stream",
  };
  if (data.session?.access_token)
    headers.Authorization = `Bearer ${data.session.access_token}`;
  let res: Response;
  try {
    res = await fetch(`${API_URL}${path}`, {
      method: "POST",
      headers,
      body: file,
    });
  } catch {
    throw new ApiError(0, "NETWORK", "Cannot reach the server. Try again.");
  }
  let json: unknown = null;
  try {
    json = await res.json();
  } catch {
    /* not JSON */
  }
  if (!res.ok) {
    throw new ApiError(
      res.status,
      (json as { code?: string } | null)?.code ?? `HTTP_${res.status}`,
      errorMessage(json, `Request failed (${res.status})`),
    );
  }
  return json as T;
}

export const api = {
  me: () => request<Me>("GET", "/me", undefined, false),
  createOrg: (name: string) => request<Org>("POST", "/orgs", { name }, false),
  summary: (group_id?: string) =>
    request<DashboardSummary>(
      "GET",
      `/dashboard/summary${buildQuery({ group_id })}`,
    ),
  risks: (f: RiskFilters) =>
    request<RisksPage>(
      "GET",
      `/risks${buildQuery({ severity: f.severity, status: f.status, agent_id: f.agent_id, group_id: f.group_id, os: f.os, search: f.search, page: f.page, page_size: f.page_size })}`,
    ),
  setRiskStatus: (id: string, status: RiskStatus) =>
    request<Risk>("PATCH", `/risks/${id}`, { status }),
  actions: (limit?: number, group_id?: string) =>
    request<ActionsResponse>(
      "GET",
      `/actions${buildQuery({ limit, group_id })}`,
    ),
  actionGuide: (key: string, groupId?: string) =>
    request<Guide>(
      "GET",
      `/actions/${key}/guide${groupId ? `?group_id=${groupId}` : ""}`,
    ),
  software: (f: SoftwareFilters) =>
    request<SoftwarePage>(
      "GET",
      `/software${buildQuery({ search: f.search, os: f.os, install_source: f.install_source, agent_id: f.agent_id, group_id: f.group_id, page: f.page, page_size: f.page_size })}`,
    ),
  softwareMachines: (
    name: string,
    version: string,
    source: InstallSource,
    group_id?: string,
  ) =>
    request<{ machines: SoftwareMachine[] }>(
      "GET",
      `/software/machines?${new URLSearchParams({ name, version, install_source: source, ...(group_id ? { group_id } : {}) }).toString()}`,
    ),
  softwareExport: (f: SoftwareFilters) =>
    request<SoftwareExport>(
      "GET",
      `/software/export${buildQuery({ search: f.search, os: f.os, install_source: f.install_source, agent_id: f.agent_id, group_id: f.group_id })}`,
    ),
  machines: () => request<MachinesResponse>("GET", "/machines"),
  machineHardware: (id: string) =>
    request<Hardware | null>("GET", `/machines/${id}/hardware`),
  machineUpdates: (id: string) =>
    request<MachineUpdates | null>("GET", `/machines/${id}/updates`),
  jobs: (agent_id?: string) =>
    request<JobsResponse>("GET", `/jobs${buildQuery({ agent_id })}`),
  createJob: (
    agent_id: string,
    packages: string[],
    dry_run: boolean,
    kind: JobKind = "upgrade_packages",
    options: JobOptions = {},
  ) =>
    request<Job>("POST", "/jobs", {
      agent_id,
      packages,
      dry_run,
      kind,
      ...options,
    }),
  approveJob: (id: string) => request<Job>("POST", `/jobs/${id}/approve`),
  catalog: () => request<CatalogItem[]>("GET", "/catalog"),
  addCatalogItem: (body: CatalogInput) =>
    request<CatalogItem>("POST", "/catalog", body),
  updateCatalogItem: (id: string, body: CatalogInput) =>
    request<CatalogItem>("PUT", `/catalog/${id}`, body),
  deleteCatalogItem: (id: string) => request<void>("DELETE", `/catalog/${id}`),
  deploy: (body: DeployInput) =>
    request<DeployResult>("POST", "/catalog/deploy", body),
  approveBatch: (batchId: string) =>
    request<{ approved: number; skipped: number }>(
      "POST",
      `/catalog/batches/${batchId}/approve`,
    ),
  scripts: () => request<Script[]>("GET", "/scripts"),
  addScript: (body: ScriptInput) => request<Script>("POST", "/scripts", body),
  updateScript: (id: string, body: ScriptInput) =>
    request<Script>("PUT", `/scripts/${id}`, body),
  deleteScript: (id: string) => request<void>("DELETE", `/scripts/${id}`),
  approveScript: (id: string) =>
    request<Script>("POST", `/scripts/${id}/approve`),
  runScript: (id: string, body: ScriptRunInput) =>
    request<DeployResult>("POST", `/scripts/${id}/run`, body),
  rejectJob: (id: string) => request<Job>("POST", `/jobs/${id}/reject`),
  cancelJob: (id: string) => request<Job>("POST", `/jobs/${id}/cancel`),
  maintenanceWindows: () =>
    request<MaintenanceWindow[]>("GET", "/maintenance/windows"),
  createMaintenanceWindow: (body: MaintenanceWindowInput) =>
    request<MaintenanceWindow>("POST", "/maintenance/windows", body),
  updateMaintenanceWindow: (id: string, body: MaintenanceWindowInput) =>
    request<MaintenanceWindow>("PUT", `/maintenance/windows/${id}`, body),
  deleteMaintenanceWindow: (id: string) =>
    request<void>("DELETE", `/maintenance/windows/${id}`),
  policies: () => request<Policy[]>("GET", "/policies"),
  createPolicy: (body: PolicyInput) =>
    request<Policy>("POST", "/policies", body),
  updatePolicy: (id: string, body: PolicyInput) =>
    request<Policy>("PUT", `/policies/${id}`, body),
  deletePolicy: (id: string) => request<void>("DELETE", `/policies/${id}`),
  confirmPolicy: (id: string) =>
    request<Policy>("POST", `/policies/${id}/confirm`),
  policyStatus: (id: string) =>
    request<PolicyStatus>("GET", `/policies/${id}/status`),
  maintenanceMachine: (id: string) =>
    request<MaintenanceMachine>("GET", `/maintenance/machines/${id}`),
  renameMachine: (id: string, display_name: string | null) =>
    request<Machine>("PATCH", `/machines/${id}`, { display_name }),
  deleteMachine: (id: string) => request<void>("DELETE", `/machines/${id}`),
  groups: () => request<Group[]>("GET", "/groups"),
  createGroup: (name: string) => request<Group>("POST", "/groups", { name }),
  renameGroup: (id: string, name: string) =>
    request<Group>("PATCH", `/groups/${id}`, { name }),
  deleteGroup: (id: string) => request<void>("DELETE", `/groups/${id}`),
  setGroupMachines: (id: string, agent_ids: string[]) =>
    request<Group>("PUT", `/groups/${id}/machines`, { agent_ids }),
  createOrgToken: () => request<OrgToken>("POST", "/org/tokens"),
  alertRules: () => request<AlertRule[]>("GET", "/alerts/rules"),
  createAlertRule: (r: {
    name: string;
    severity_threshold: Severity;
    notify_email: string[];
  }) => request<{ id: string; message?: string }>("POST", "/alerts/rules", r),
  deleteAlertRule: (id: string) =>
    request<void>("DELETE", `/alerts/rules/${id}`),
  apiKeys: () => request<ApiKey[]>("GET", "/api-keys"),
  createApiKey: (name: string, expires_in_days: number | null) =>
    request<ApiKeyCreated>("POST", "/api-keys", { name, expires_in_days }),
  revokeApiKey: (id: string) => request<void>("DELETE", `/api-keys/${id}`),
  webhooks: () => request<Webhook[]>("GET", "/webhooks"),
  exploitWatch: () => request<ExploitWatchItem[]>("GET", "/exploit-watch"),
  packages: (f: PackagesFilters) =>
    request<PackagesPage>(
      "GET",
      `/packages${buildQuery({ status: f.status, origin: f.origin === "all" ? "" : f.origin, ecosystem: f.ecosystem, search: f.search, agent_id: f.agent_id, group_id: f.group_id, limit: f.page_size, offset: (f.page - 1) * f.page_size })}`,
    ),
  checkPackages: () =>
    request<PackagesCheckResult>("POST", "/packages/check", {}),
  sbom: (agent_id?: string, group_id?: string) =>
    download(`/sbom${buildQuery({ agent_id, group_id })}`),
  compliancePack: (framework: string, days: number, group_id?: string) =>
    request<CompliancePack>(
      "GET",
      `/compliance/${framework}${buildQuery({ days, group_id })}`,
    ),
  complianceFile: (
    framework: string,
    kind: "pdf" | "csv",
    days: number,
    group_id?: string,
  ) =>
    download(
      `/compliance/${framework}/${kind}${buildQuery({ days, group_id })}`,
    ),
  configOverview: (f: ConfigFilters) =>
    request<ConfigOverview>(
      "GET",
      `/config${buildQuery({ group_id: f.group_id, os_type: f.os_type })}`,
    ),
  configCheck: (id: string, group_id?: string) =>
    request<ConfigCheckDetail>(
      "GET",
      `/config/checks/${encodeURIComponent(id)}${buildQuery({ group_id })}`,
    ),
  configMachine: (agent_id: string) =>
    request<ConfigMachineDetail>(
      "GET",
      `/config/machines/${encodeURIComponent(agent_id)}`,
    ),
  configCsv: (f: ConfigFilters) =>
    download(
      `/config/export.csv${buildQuery({ group_id: f.group_id, os_type: f.os_type })}`,
    ),
  insurerPack: (days: number, group_id?: string) =>
    request<InsurerPackView>(
      "GET",
      `/insurer-pack${buildQuery({ days, group_id })}`,
    ),
  insurerFile: (kind: "pdf" | "json", days: number, group_id?: string) =>
    download(`/insurer-pack/${kind}${buildQuery({ days, group_id })}`),
  verifyEvidence: (envelope: unknown) =>
    request<EvidenceVerifyResult>("POST", "/evidence/verify", envelope, false),
  createWebhook: (b: WebhookInput) => request<Webhook>("POST", "/webhooks", b),
  setWebhookActive: (id: string, is_active: boolean) =>
    request<Webhook>("PATCH", `/webhooks/${id}`, { is_active }),
  deleteWebhook: (id: string) => request<void>("DELETE", `/webhooks/${id}`),
  testWebhook: (id: string) =>
    request<{ ok: boolean; detail: string }>("POST", `/webhooks/${id}/test`),
  ticketDestinations: () =>
    request<TicketDestinations>("GET", "/tickets/destinations"),
  createTicketDestination: (b: TicketDestinationInput) =>
    request<TicketDestination>("POST", "/tickets/destinations", b),
  deleteTicketDestination: (id: string) =>
    request<void>("DELETE", `/tickets/destinations/${id}`),
  ticketText: (key: string, groupId?: string) =>
    request<TicketText>(
      "GET",
      `/actions/${key}/ticket${groupId ? `?group_id=${groupId}` : ""}`,
    ),
  createTicket: (key: string, destinationId: string, groupId?: string) =>
    request<TicketResult>("POST", `/actions/${key}/ticket`, {
      destination_id: destinationId,
      group_id: groupId ?? null,
    }),
  savedReports: () => request<SavedReport[]>("GET", "/saved-reports"),
  createSavedReport: (b: SavedReportInput) =>
    request<SavedReport>("POST", "/saved-reports", b),
  updateSavedReport: (id: string, b: SavedReportInput) =>
    request<SavedReport>("PUT", `/saved-reports/${id}`, b),
  deleteSavedReport: (id: string) =>
    request<void>("DELETE", `/saved-reports/${id}`),
  sendSavedReport: (id: string) =>
    request<{ ok: boolean; detail: string }>(
      "POST",
      `/saved-reports/${id}/send`,
    ),
  downloadSavedReport: (id: string) =>
    download(`/saved-reports/${id}/download`),
  downloadReport: (type: ReportType, days: number, group_id?: string) =>
    download(
      `/reports/download?report_type=${type}&days=${days}${group_id ? `&group_id=${group_id}` : ""}`,
    ),
  sla: () => request<SlaPolicy>("GET", "/sla"),
  saveSla: (b: SlaPolicyInput) => request<SlaPolicy>("PUT", "/sla", b),
  resetSla: () => request<SlaPolicy>("DELETE", "/sla"),
  remediation: (days: number, group_id?: string) =>
    request<RemediationReport>(
      "GET",
      `/reports/remediation?days=${days}${group_id ? `&group_id=${group_id}` : ""}`,
    ),
  remediationExport: (days: number, group_id?: string) =>
    request<RemediationExport>(
      "GET",
      `/reports/remediation/export?days=${days}${group_id ? `&group_id=${group_id}` : ""}`,
    ),
  billing: () => request<Billing>("GET", "/billing"),
  billingCheckout: (interval: "month" | "year") =>
    request<Checkout>("POST", "/billing/checkout", { interval }),
  billingPortal: () => request<{ url: string }>("POST", "/billing/portal"),
  org: () => request<OrgDetail>("GET", "/org"),
  updateOrg: (b: { name?: string; weekly_digest?: boolean }) =>
    request<OrgDetail>("PATCH", "/org", b),
  members: () => request<Member[]>("GET", "/org/members"),
  setRole: (userId: string, role: Role) =>
    request<Member>("PATCH", `/org/members/${userId}`, { role }),
  removeMember: (userId: string) =>
    request<void>("DELETE", `/org/members/${userId}`),
  invites: () => request<Invite[]>("GET", "/org/invites"),
  invite: (email: string, role: Role) =>
    request<Invite>("POST", "/org/invites", { email, role }),
  revokeInvite: (id: string) => request<void>("DELETE", `/org/invites/${id}`),
  acceptInvite: (id: string) =>
    request<void>("POST", `/invites/${id}/accept`, undefined, false),
  declineInvite: (id: string) =>
    request<void>("POST", `/invites/${id}/decline`, undefined, false),
  audit: (before?: number) =>
    request<AuditPage>("GET", `/org/audit${buildQuery({ before, limit: 50 })}`),
  exportOrg: () => request<Record<string, unknown>>("GET", "/org/export"),
  deleteOrg: (confirm_name: string) =>
    request<void>("DELETE", "/org", { confirm_name }),
  adminStats: () =>
    request<AdminStats>("GET", "/admin/stats", undefined, false),
  adminOrgs: () => request<AdminOrg[]>("GET", "/admin/orgs", undefined, false),
  adminUpdateOrg: (
    id: string,
    b: { plan?: string; max_agents?: number; suspended?: boolean },
  ) => request<AdminOrg>("PATCH", `/admin/orgs/${id}`, b, false),
  partner: () => request<PartnerOverview>("GET", "/partner", undefined, false),
  partnerClientsCsv: () => download("/partner/clients.csv", false),
  createPartnerClient: (name: string) =>
    request<PartnerClient>("POST", "/partner/clients", { name }, false),
  partnerStaff: () =>
    request<PartnerStaff[]>("GET", "/partner/staff", undefined, false),
  addPartnerStaff: (email: string, role: string) =>
    request<PartnerStaff>("POST", "/partner/staff", { email, role }, false),
  setPartnerStaffRole: (id: string, role: string) =>
    request<PartnerStaff>("PATCH", `/partner/staff/${id}`, { role }, false),
  removePartnerStaff: (id: string) =>
    request<void>("DELETE", `/partner/staff/${id}`, undefined, false),
  partnerBranding: () =>
    request<PartnerBranding>("GET", "/partner/branding", undefined, false),
  setPartnerBranding: (b: {
    brand_name: string | null;
    brand_color: string | null;
    hide_vras_credit: boolean;
  }) => request<PartnerBranding>("PUT", "/partner/branding", b, false),
  uploadPartnerLogo: (file: Blob) =>
    upload<PartnerBranding>("/partner/logo", file),
  removePartnerLogo: () =>
    request<PartnerBranding>("DELETE", "/partner/logo", undefined, false),
  partnerActivity: () =>
    request<PartnerLogItem[]>("GET", "/partner/activity", undefined, false),
  orgBranding: () => request<OrgBranding>("GET", "/branding"),
  adminPartners: () =>
    request<AdminPartner[]>("GET", "/admin/partners", undefined, false),
  adminCreatePartner: (b: {
    name: string;
    machine_pool: number;
    admin_email: string;
  }) => request<AdminPartner>("POST", "/admin/partners", b, false),
  adminUpdatePartner: (
    id: string,
    b: { name?: string; machine_pool?: number },
  ) => request<AdminPartner>("PATCH", `/admin/partners/${id}`, b, false),
  adminAttachClient: (id: string, org_id: string) =>
    request<AdminPartner>(
      "POST",
      `/admin/partners/${id}/clients`,
      { org_id },
      false,
    ),
  adminDetachClient: (id: string, org_id: string) =>
    request<AdminPartner>(
      "DELETE",
      `/admin/partners/${id}/clients/${org_id}`,
      undefined,
      false,
    ),
  alertEvents: (limit = 50) =>
    request<AlertEvent[]>("GET", `/alerts/events${buildQuery({ limit })}`),
};
