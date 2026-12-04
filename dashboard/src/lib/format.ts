import type { Role, Severity } from "./types";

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
export function isStale(lastSeen: string | null, now: Date = new Date()): boolean {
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

export const SEVERITY_ORDER: Record<Severity, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

export const ROLE_RANK: Record<Role, number> = { viewer: 1, analyst: 2, admin: 3 };
export function atLeast(role: Role | undefined, needed: Role): boolean {
  return role !== undefined && ROLE_RANK[role] >= ROLE_RANK[needed];
}

export function statusLabel(s: string): string {
  return s === "false_positive" ? "False positive" : s.charAt(0).toUpperCase() + s.slice(1);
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

/**
 * Display names for machines. Hostnames are not unique (two Kali boxes are both "kali"), so a
 * hostname shared by several machines gets its IP, or a short id when the IP is shared too.
 */
export function machineLabels(machines: { agent_id: string; hostname: string; ip_address: string | null }[]): Map<string, string> {
  const byHost = new Map<string, typeof machines>();
  for (const m of machines) {
    const key = m.hostname.toLowerCase();
    byHost.set(key, [...(byHost.get(key) ?? []), m]);
  }
  const out = new Map<string, string>();
  for (const group of byHost.values()) {
    for (const m of group) {
      if (group.length === 1) {
        out.set(m.agent_id, m.hostname);
        continue;
      }
      const ipShared = !m.ip_address || group.some((o) => o !== m && o.ip_address === m.ip_address);
      out.set(m.agent_id, `${m.hostname} (${ipShared ? `#${m.agent_id.slice(0, 4)}` : m.ip_address})`);
    }
  }
  return out;
}
