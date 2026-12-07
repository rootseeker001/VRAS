import type {
  AuditEntry,
  Lifecycle,
  Role,
  Severity,
  UpdateSummary,
} from "./types";

export function timeAgo(iso: string | null, now: Date = new Date()): string {
  if (!iso) return "never";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "unknown";
  const s = Math.max(0, Math.round((now.getTime() - t) / 1000));
  if (s < 60) return "just now";
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} h ago`;
  const d = Math.floor(h / 24);
  return `${d} day${d === 1 ? "" : "s"} ago`;
}

/** An agent reports hourly; treat >3h of silence as stale. */
export function isStale(
  lastSeen: string | null,
  now: Date = new Date(),
): boolean {
  if (!lastSeen) return true;
  return now.getTime() - new Date(lastSeen).getTime() > 3 * 3600 * 1000;
}

export function formatEpss(v: number | null): string {
  if (v === null || v === undefined) return "n/a";
  const pct = v * 100;
  return pct > 0 && pct < 0.1 ? "<0.1%" : `${pct.toFixed(pct < 10 ? 1 : 0)}%`;
}

export function formatCvss(v: number | null): string {
  return v === null || v === undefined ? "n/a" : v.toFixed(1);
}

export function nvdUrl(cve: string): string {
  return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`;
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

export const ROLE_RANK: Record<Role, number> = {
  viewer: 1,
  analyst: 2,
  admin: 3,
};
export function atLeast(role: Role | undefined, needed: Role): boolean {
  return role !== undefined && ROLE_RANK[role] >= ROLE_RANK[needed];
}

export function statusLabel(s: string): string {
  return s === "false_positive"
    ? "False positive"
    : s.charAt(0).toUpperCase() + s.slice(1);
}

/** CSV with formula-injection protection: cells starting with = + - @ are prefixed with a quote. */
export function toCsv(rows: (string | number | boolean | null)[][]): string {
  const cell = (v: string | number | boolean | null): string => {
    let s = v === null ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return rows.map((r) => r.map(cell).join(",")).join("\r\n");
}

type LabelledMachine = {
  agent_id: string;
  hostname: string;
  display_name?: string | null;
  ip_address: string | null;
  os_version?: string | null;
  os_type?: string;
};

const nameOf = (m: LabelledMachine) => m.display_name?.trim() || m.hostname;

/**
 * Display names for machines. Neither hostnames nor IPs are unique (two Kali VMs are both "kali",
 * and VirtualBox gives every VM 10.0.2.15), so a name an admin set is used as is, and a name shared
 * by several machines gets its IP, or a short id when the IP is shared too.
 */
export function machineLabels(
  machines: LabelledMachine[],
): Map<string, string> {
  const byName = new Map<string, LabelledMachine[]>();
  for (const m of machines) {
    const key = nameOf(m).toLowerCase();
    byName.set(key, [...(byName.get(key) ?? []), m]);
  }
  const out = new Map<string, string>();
  for (const group of byName.values()) {
    for (const m of group) {
      if (group.length === 1) {
        out.set(m.agent_id, nameOf(m));
        continue;
      }
      const ipShared =
        !m.ip_address ||
        group.some((o) => o !== m && o.ip_address === m.ip_address);
      out.set(
        m.agent_id,
        `${nameOf(m)} (${ipShared ? `#${m.agent_id.slice(0, 4)}` : m.ip_address})`,
      );
    }
  }
  return out;
}

/** The facts that help tell machines apart: "Kali GNU/Linux Rolling · 10.0.2.15" (+ "· #a3f2" with withId). */
export function machineDetail(m: LabelledMachine, withId = false): string {
  return [
    m.os_version || m.os_type,
    m.ip_address,
    withId ? `#${m.agent_id.slice(0, 4)}` : null,
  ]
    .filter(Boolean)
    .join(" · ");
}

/** The OS filter options worth showing: only families that at least one machine belongs to. */
export function presentFamilies<T extends string>(
  machines: { os_families: T[] }[],
  order: readonly T[],
): T[] {
  const seen = new Set(machines.flatMap((m) => m.os_families));
  return order.filter((f) => seen.has(f));
}

const AUDIT_TEXT: Record<string, string> = {
  "org.create": "created the organization",
  "org.update": "changed organization settings",
  "org.export": "downloaded the organization's data",
  "owner.update": "plan or limits changed by the VRAS owner",
  "token.create": "created a machine install token",
  "machine.register": "a machine was registered",
  "machine.rename": "renamed a machine",
  "machine.delete": "deleted a machine",
  "finding.status": "changed a finding's status",
  "report.create": "saved a report",
  "report.update": "changed a saved report",
  "report.delete": "deleted a saved report",
  "report.send": "e-mailed a saved report",
  "job.request": "asked a machine to install updates",
  "job.approve": "approved an update request",
  "job.reject": "rejected an update request",
  "job.cancel": "cancelled an update request",
  "job.result": "the machine reported an update result",
  "job.retry": "an update was tried again after a temporary failure",
  "policy.create": "created an update policy",
  "policy.update": "changed an update policy",
  "policy.confirm": "confirmed that an update policy may approve by itself",
  "policy.delete": "deleted an update policy",
  "catalog.create": "added a program to the software catalog",
  "catalog.update": "changed a program in the software catalog",
  "catalog.delete": "removed a program from the software catalog",
  "script.create": "saved a new script",
  "script.update": "changed a saved script",
  "script.approve": "approved a script",
  "script.delete": "deleted a saved script",
  "maintenance.create": "added a maintenance window",
  "maintenance.update": "changed a maintenance window",
  "maintenance.delete": "deleted a maintenance window",
  "api_key.create": "created an API key",
  "api_key.revoke": "revoked an API key",
  "sla.update": "changed the remediation deadlines",
  "sla.reset": "reset the remediation deadlines to the defaults",
  "member.role": "changed someone's role",
  "member.remove": "removed a person",
  "member.leave": "left the organization",
  "invite.create": "invited someone",
  "invite.revoke": "revoked an invitation",
  "invite.accept": "accepted an invitation",
  "invite.decline": "declined an invitation",
  "billing.checkout_started": "started a plan upgrade",
  "billing.subscription": "subscription updated",
};

/** One readable line for an audit-log row, e.g. "invited someone: bob@example.com (analyst)". */
export function auditLabel(
  e: Pick<AuditEntry, "action" | "target" | "detail">,
): string {
  let base = AUDIT_TEXT[e.action] ?? e.action;
  const d = e.detail ?? {};
  const bits: string[] = [];
  if (e.action === "job.request" && d.kind === "install_software")
    base = "asked a machine to install software";
  if (e.action === "job.request" && d.kind === "remove_software")
    base = "asked a machine to remove software";
  if (e.action === "job.request" && d.kind === "run_script")
    base = "asked a machine to run a script";
  if (typeof d.catalog_item === "string") bits.push(d.catalog_item);
  if (e.action.startsWith("job.") && typeof d.script === "string")
    bits.push(d.script);
  if (e.action.startsWith("invite.") && e.target) bits.push(e.target);
  if (typeof d.hostname === "string") bits.push(d.hostname);
  if (typeof d.name === "string") bits.push(d.name);
  if (typeof d.role === "string") bits.push(d.role);
  if (typeof d.status === "string") bits.push(d.status);
  if (typeof d.from === "string" && typeof d.to === "string")
    bits.push(`${d.from} → ${d.to}`);
  if (typeof d.plan === "string") bits.push(`plan ${d.plan}`);
  if (typeof d.max_agents === "number") bits.push(`${d.max_agents} machines`);
  if (typeof d.suspended === "boolean")
    bits.push(d.suspended ? "suspended" : "reactivated");
  if (typeof d.email === "string") bits.push(d.email);
  if (Array.isArray(d.packages) && d.packages.length)
    bits.push(
      d.packages.slice(0, 5).join(" ") + (d.packages.length > 5 ? " …" : ""),
    );
  if (d.dry_run === true) bits.push("preview only");
  if (e.action === "job.result" && typeof d.summary === "string")
    bits.push(d.summary);
  return bits.length ? `${base}: ${bits.join(", ")}` : base;
}

/** "due in 4 days" / "overdue by 3 days" for a YYYY-MM-DD date (whole days, local time). */
export function dueLabel(
  due: string,
  now: Date = new Date(),
): { text: string; overdue: boolean } {
  const [y, m, d] = due.split("-").map(Number);
  const target = Date.UTC(y, m - 1, d);
  const today = Date.UTC(now.getFullYear(), now.getMonth(), now.getDate());
  const days = Math.round((target - today) / 86_400_000);
  if (days < 0) {
    const n = -days;
    return { text: `overdue by ${n} day${n === 1 ? "" : "s"}`, overdue: true };
  }
  if (days === 0) return { text: "due today", overdue: false };
  return {
    text: `due in ${days} day${days === 1 ? "" : "s"}`,
    overdue: false,
  };
}

/** Saves rows as a CSV file in the browser. */
export function downloadCsv(
  filename: string,
  rows: (string | number | boolean | null)[][],
): void {
  const blob = new Blob([toCsv(rows)], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

/** Saves a file the browser already holds (for example a downloaded report). */
export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

const WEEKDAYS = [
  "Monday",
  "Tuesday",
  "Wednesday",
  "Thursday",
  "Friday",
  "Saturday",
  "Sunday",
];
export { WEEKDAYS };

/** "Every Monday", "Every day", "On day 7 of each month", "Not scheduled". Times are UTC. */
export function scheduleText(r: {
  frequency: "none" | "daily" | "weekly" | "monthly";
  weekday: number | null;
  day_of_month: number | null;
}): string {
  if (r.frequency === "daily") return "Every day";
  if (r.frequency === "weekly" && r.weekday !== null)
    return `Every ${WEEKDAYS[r.weekday]}`;
  if (r.frequency === "monthly" && r.day_of_month !== null)
    return `On day ${r.day_of_month} of each month`;
  return "Not scheduled";
}

/** "3 days 4 h", "5 h", "12 min". Uptime is a rough indicator, so two units at most. */
export function formatUptime(seconds: number | null): string {
  if (seconds === null || seconds === undefined) return "–";
  const m = Math.floor(seconds / 60);
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} h`;
  const d = Math.floor(h / 24);
  return `${d} day${d === 1 ? "" : "s"} ${h % 24} h`;
}

export function formatRam(mb: number | null): string {
  if (mb === null || mb === undefined) return "–";
  return mb >= 1024
    ? `${(mb / 1024).toFixed(mb >= 10240 ? 0 : 1)} GB`
    : `${mb} MB`;
}

export function formatGb(gb: number): string {
  return gb >= 1000 ? `${(gb / 1024).toFixed(1)} TB` : `${Math.round(gb)} GB`;
}

/** The end-of-support badge text, or null when there is nothing worth flagging. */
export function lifecycleBadge(l: Lifecycle | null): string | null {
  if (!l || l.status === "supported") return null;
  if (l.status === "ending_soon") {
    return l.ends_on ? `Support ends ${l.ends_on}` : "Support ending soon";
  }
  return l.ends_on ? `Support ended ${l.ends_on}` : "Support ended";
}

/** "12 waiting (3 security)", "Up to date", or "–" when the agent does not report updates. */
export function updatesText(u: UpdateSummary | null): string {
  if (!u) return "–";
  if (u.total === 0) return "Up to date";
  if (!u.security_known) return `${u.total} waiting`;
  return u.security > 0
    ? `${u.total} waiting (${u.security} security)`
    : `${u.total} waiting`;
}

const percent = (x: number | null) => `${Math.round((x ?? 0) * 100)}%`;
/** One short sentence about an exploit-watch event. */
export function watchText(e: {
  kind: "kev" | "epss";
  epss_before: number | null;
  epss_after: number | null;
  due_date: string | null;
}): string {
  return e.kind === "kev"
    ? `now on CISA’s exploited list${e.due_date ? ` (due ${e.due_date})` : ""}`
    : `chance of exploitation rose from ${percent(e.epss_before)} to ${percent(e.epss_after)}`;
}
