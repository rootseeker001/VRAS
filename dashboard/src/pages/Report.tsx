import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useAuth } from "../auth/AuthProvider";
import {
  GroupSelect,
  useGroupParam,
  useGroups,
} from "../components/GroupSelect";
import { Remediation } from "../components/Remediation";
import { ErrorBox, PageHeader, SeverityBadge, Spinner } from "../components/ui";
import { api } from "../lib/api";

const TOP = 30;

/** A one-page summary for managers and auditors. "Print / Save as PDF" uses the browser's own print dialog. */
export function Report() {
  const { org } = useAuth();
  const [group, setGroup] = useGroupParam();
  const groupName = useGroups().data?.find((g) => g.id === group)?.name;
  const summary = useQuery({
    queryKey: ["summary", org?.id, group],
    queryFn: () => api.summary(group),
    placeholderData: keepPreviousData,
  });
  const risks = useQuery({
    queryKey: ["report-risks", org?.id, group],
    queryFn: () =>
      api.risks({ status: "open", page: 1, page_size: 100, group_id: group }),
    placeholderData: keepPreviousData,
  });
  const machines = useQuery({
    queryKey: ["machines", org?.id],
    queryFn: api.machines,
  });
  // The partner's look, when an MSP manages this organization. A failure just means no branding.
  const branding = useQuery({
    queryKey: ["branding", org?.id],
    queryFn: api.orgBranding,
    retry: false,
  });
  if (summary.isLoading || risks.isLoading || machines.isLoading)
    return <Spinner label="Preparing report…" />;
  const err = summary.error ?? risks.error ?? machines.error;
  if (err || !summary.data || !risks.data || !machines.data)
    return <ErrorBox error={err} />;
  const s = summary.data;
  const worst = machines.data.items
    .filter((m) => !group || m.groups.some((g) => g.id === group))
    .sort(
      (a, b) =>
        b.risk_summary.critical - a.risk_summary.critical ||
        b.risk_summary.high - a.risk_summary.high,
    )
    .slice(0, 10);

  const brand = branding.data;
  const branded = Boolean(
    brand &&
    (brand.brand_name ||
      brand.brand_color ||
      brand.logo_data_url ||
      brand.hide_vras_credit),
  );
  const accent = brand?.brand_color ?? undefined;
  const brandName = brand?.brand_name ?? null;

  return (
    <div className="max-w-4xl">
      {branded && (brand?.logo_data_url || brandName) && (
        <div
          className="mb-4 flex items-center gap-3"
          aria-label="Report branding"
        >
          {brand?.logo_data_url && (
            <img src={brand.logo_data_url} alt="" className="h-12 w-auto" />
          )}
          {brandName && (
            <span
              className="text-xl font-bold"
              style={accent ? { color: accent } : undefined}
            >
              {brandName}
            </span>
          )}
        </div>
      )}
      <PageHeader
        title="Security report"
        subtitle={`${org?.name}${groupName ? ` · group: ${groupName}` : ""} · ${new Date().toLocaleDateString(undefined, { dateStyle: "long" })}`}
        actions={
          <button
            className="btn-primary print:hidden"
            onClick={() => window.print()}
          >
            Print / Save as PDF
          </button>
        }
      />
      <div className="mb-4 max-w-xs print:hidden">
        <GroupSelect id="r-group" value={group} onChange={setGroup} />
      </div>
      <section className="card mb-4 p-4" aria-label="Summary">
        <h2 className="text-base font-semibold">Summary</h2>
        <p className="mt-2 text-sm">
          {s.total_machines} machines are monitored ({s.active_machines}{" "}
          reported in the last 24 hours
          {s.stale_machines > 0
            ? `, ${s.stale_machines} have not reported for over 2 days, so their results may be out of date`
            : ""}
          ). There are{" "}
          <b className="text-red-700">{s.open_risks.critical} critical</b>,{" "}
          <b className="text-orange-700">{s.open_risks.high} high</b>,{" "}
          {s.open_risks.medium} medium and {s.open_risks.low} low open findings.
        </p>
        <p className="mt-2 text-xs text-slate-500">
          Score 0-100 combines severity (CVSS), likelihood of exploitation
          (EPSS) and public exploit availability. 80+ critical, 60+ high, 30+
          medium.
        </p>
      </section>

      <Remediation group={group} />

      <section
        className="card mb-4 overflow-x-auto"
        aria-label="Most urgent vulnerabilities"
      >
        <h2 className="px-4 pt-4 text-base font-semibold">
          Most urgent open findings
        </h2>
        <table className="mt-2 w-full text-left text-sm">
          <thead className="bg-slate-50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-3 py-2">CVE</th>
              <th className="px-3 py-2">Severity</th>
              <th className="px-3 py-2 text-right">Score</th>
              <th className="px-3 py-2">Package</th>
              <th className="px-3 py-2">Machine</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {risks.data.items.slice(0, TOP).map((r) => (
              <tr key={r.id} className="break-inside-avoid">
                <td className="px-3 py-2 font-mono text-xs">{r.cve_id}</td>
                <td className="px-3 py-2">
                  <SeverityBadge severity={r.severity_label} />
                </td>
                <td className="px-3 py-2 text-right tabular-nums">
                  {r.final_score.toFixed(1)}
                </td>
                <td className="px-3 py-2">
                  {r.package_name}{" "}
                  <span className="text-slate-500">{r.package_version}</span>
                </td>
                <td className="px-3 py-2">{r.hostname}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {risks.data.total > TOP && (
          <p className="px-4 py-2 text-xs text-slate-500">
            Showing {TOP} of {risks.data.total} open findings. Export the full
            list as CSV from the Risks page.
          </p>
        )}
      </section>

      <section
        className="card overflow-x-auto"
        aria-label="Machines needing attention"
      >
        <h2 className="px-4 pt-4 text-base font-semibold">
          Machines needing attention
        </h2>
        <table className="mt-2 w-full text-left text-sm">
          <thead className="bg-slate-50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-3 py-2">Machine</th>
              <th className="px-3 py-2 text-right">Critical</th>
              <th className="px-3 py-2 text-right">High</th>
              <th className="px-3 py-2 text-right">Medium</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {worst.map((m) => (
              <tr key={m.agent_id}>
                <td className="px-3 py-2">
                  {m.display_name ?? m.hostname}
                  {m.stale && (
                    <span className="ml-2 text-xs text-amber-800">
                      (not reporting)
                    </span>
                  )}
                </td>
                <td className="px-3 py-2 text-right tabular-nums">
                  {m.risk_summary.critical}
                </td>
                <td className="px-3 py-2 text-right tabular-nums">
                  {m.risk_summary.high}
                </td>
                <td className="px-3 py-2 text-right tabular-nums">
                  {m.risk_summary.medium}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
      {branded && !brand?.hide_vras_credit && (
        <p className="mt-6 text-xs text-slate-500">Powered by VRAS</p>
      )}
    </div>
  );
}
