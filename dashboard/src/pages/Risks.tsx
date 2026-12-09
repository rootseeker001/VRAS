import {
  keepPreviousData,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { Fragment, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { CopyBlock } from "../components/CopyBlock";
import {
  GroupSelect,
  useGroupParam,
  useGroups,
} from "../components/GroupSelect";
import {
  EmptyState,
  ErrorBox,
  PageHeader,
  ScoreChip,
  SeverityBadge,
  Spinner,
  StatusBadge,
} from "../components/ui";
import { api } from "../lib/api";
import {
  atLeast,
  formatCvss,
  formatEpss,
  machineDetail,
  machineLabels,
  nvdUrl,
  presentFamilies,
  statusLabel,
  toCsv,
} from "../lib/format";
import {
  OS_FAMILIES,
  OS_FAMILY_LABELS,
  SEVERITIES,
  STATUSES,
  type OsFamily,
  type Risk,
  type RiskFilters,
  type RiskStatus,
  type Severity,
} from "../lib/types";

const PAGE_SIZE = 50;
const EXPORT_MAX_PAGES = 10; // 2000 rows

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

export function Risks() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const severity = (params.get("severity") ?? "") as Severity | "";
  // Default view is open findings; "all" is stored in the URL so it survives a reload.
  const statusParam = params.get("status");
  const status = (
    statusParam === null ? "open" : statusParam === "all" ? "" : statusParam
  ) as RiskStatus | "";
  const agentId = params.get("agent_id") ?? "";
  const os = (params.get("os") ?? "") as OsFamily | "";
  const [group, setGroup] = useGroupParam();
  const hasGroups = (useGroups().data?.length ?? 0) > 0;
  const page = Math.max(1, Number(params.get("page") ?? 1) || 1);
  const [searchInput, setSearchInput] = useState(params.get("search") ?? "");
  const search = useDebounced(searchInput.trim(), 350);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const canEdit = atLeast(org?.role, "analyst");

  function setParam(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== "page") next.delete("page");
    setParams(next, { replace: true });
  }

  // Push the debounced search into the URL (resets to page 1).
  useEffect(() => {
    if ((params.get("search") ?? "") !== search) {
      const next = new URLSearchParams(params);
      if (search) next.set("search", search);
      else next.delete("search");
      next.delete("page");
      setParams(next, { replace: true });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search]);

  const filters: RiskFilters = {
    severity,
    status,
    agent_id: agentId,
    group_id: group,
    os,
    search: params.get("search") ?? "",
    page,
    page_size: PAGE_SIZE,
  };
  const risks = useQuery({
    queryKey: ["risks", org?.id, filters],
    queryFn: () => api.risks(filters),
    placeholderData: keepPreviousData,
  });
  const machines = useQuery({
    queryKey: ["machines", org?.id],
    queryFn: api.machines,
  });
  const allMachines = machines.data?.items ?? [];
  const labels = machineLabels(allMachines);
  const byId = new Map(allMachines.map((m) => [m.agent_id, m]));
  const osOptions = presentFamilies(allMachines, OS_FAMILIES);
  const machineOptions = allMachines
    .filter((m) => !os || m.os_families.includes(os))
    .filter((m) => !group || m.groups.some((g) => g.id === group));

  const update = useMutation({
    mutationFn: ({ id, status }: { id: string; status: RiskStatus }) =>
      api.setRiskStatus(id, status),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["risks"] });
      void qc.invalidateQueries({ queryKey: ["summary"] });
      void qc.invalidateQueries({ queryKey: ["machines"] });
    },
  });

  async function exportCsv() {
    setExporting(true);
    try {
      const rows: (string | number | boolean | null)[][] = [
        [
          "no",
          "cve_id",
          "severity",
          "score",
          "cvss",
          "epss",
          "public_exploit",
          "package",
          "version",
          "fixed_version",
          "fix_command",
          "machine",
          "status",
          "description",
        ],
      ];
      for (let p = 1; p <= EXPORT_MAX_PAGES; p++) {
        const res = await api.risks({ ...filters, page: p, page_size: 200 });
        for (const [i, r] of res.items.entries()) {
          rows.push([
            (p - 1) * 200 + i + 1,
            r.cve_id,
            r.severity_label,
            r.final_score,
            r.cvss_score,
            r.epss_score,
            r.has_exploit,
            r.package_name,
            r.package_version,
            r.fixed_version ?? "",
            r.fix_command ?? "",
            r.hostname,
            r.status,
            r.cve_description,
          ]);
        }
        if (p * 200 >= res.total) break;
      }
      const blob = new Blob([toCsv(rows)], { type: "text/csv;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `vras-risks-${new Date().toISOString().slice(0, 10)}.csv`;
      a.click();
      URL.revokeObjectURL(url);
    } finally {
      setExporting(false);
    }
  }

  const data = risks.data;
  const totalPages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1;

  return (
    <>
      <PageHeader
        title="Risks"
        subtitle="Findings are ranked by risk score: CVSS severity, exploit likelihood (EPSS) and public exploits combined."
        actions={
          canEdit ? (
            <button
              className="btn-secondary"
              onClick={() => void exportCsv()}
              disabled={exporting || !data || data.total === 0}
            >
              {exporting ? "Exporting…" : "Export CSV"}
            </button>
          ) : undefined
        }
      />

      <div
        className={`card mb-4 grid gap-3 p-3 sm:grid-cols-2 ${hasGroups ? "lg:grid-cols-6" : "lg:grid-cols-5"}`}
      >
        <div>
          <label htmlFor="f-search" className="label">
            Search
          </label>
          <input
            id="f-search"
            className="input"
            placeholder="CVE, package or text"
            maxLength={100}
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
          />
        </div>
        <div>
          <label htmlFor="f-sev" className="label">
            Severity
          </label>
          <select
            id="f-sev"
            className="input"
            value={severity}
            onChange={(e) => setParam("severity", e.target.value)}
          >
            <option value="">All</option>
            {SEVERITIES.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="f-status" className="label">
            Status
          </label>
          <select
            id="f-status"
            className="input"
            value={status || "all"}
            onChange={(e) => setParam("status", e.target.value)}
          >
            <option value="all">All</option>
            {STATUSES.map((s) => (
              <option key={s} value={s}>
                {statusLabel(s)}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="f-os" className="label">
            Operating system
          </label>
          <select
            id="f-os"
            className="input"
            value={os}
            onChange={(e) => {
              // a machine picked earlier may not belong to the new family: reset it with the page
              const next = new URLSearchParams(params);
              if (e.target.value) next.set("os", e.target.value);
              else next.delete("os");
              next.delete("agent_id");
              next.delete("page");
              setParams(next, { replace: true });
            }}
          >
            <option value="">All systems</option>
            {osOptions.map((f) => (
              <option key={f} value={f}>
                {OS_FAMILY_LABELS[f]}
              </option>
            ))}
          </select>
        </div>
        <GroupSelect id="f-group" value={group} onChange={setGroup} />
        <div>
          <label htmlFor="f-machine" className="label">
            Machine
          </label>
          <select
            id="f-machine"
            className="input"
            value={agentId}
            onChange={(e) => setParam("agent_id", e.target.value)}
          >
            <option value="">All machines</option>
            {machineOptions.map((m) => (
              <option key={m.agent_id} value={m.agent_id}>
                {labels.get(m.agent_id) ?? m.hostname} — {machineDetail(m)}
              </option>
            ))}
          </select>
        </div>
      </div>

      {risks.isLoading ? (
        <Spinner />
      ) : risks.error ? (
        <ErrorBox error={risks.error} onRetry={() => void risks.refetch()} />
      ) : data && data.items.length === 0 ? (
        <EmptyState title="No findings match these filters">
          Try clearing a filter. If you have just added a machine, results
          appear within a minute of its first report.
        </EmptyState>
      ) : (
        data && (
          <div
            className={`card overflow-hidden ${risks.isFetching ? "opacity-70" : ""}`}
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                  <tr>
                    <th
                      className="px-3 py-2 text-right"
                      scope="col"
                      title="Serial number"
                    >
                      #
                    </th>
                    <th className="px-3 py-2">CVE</th>
                    <th className="px-3 py-2">Severity</th>
                    <th className="px-3 py-2">Score</th>
                    <th className="px-3 py-2">CVSS</th>
                    <th className="px-3 py-2">EPSS</th>
                    <th className="px-3 py-2">Package</th>
                    <th className="px-3 py-2">Fix</th>
                    <th className="px-3 py-2">Machine</th>
                    <th className="px-3 py-2">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {data.items.map((r, i) => (
                    <Fragment key={r.id}>
                      <tr
                        className="cursor-pointer hover:bg-slate-50"
                        onClick={() =>
                          setExpanded(expanded === r.id ? null : r.id)
                        }
                      >
                        <td className="px-3 py-2 text-right tabular-nums text-slate-500">
                          {(page - 1) * PAGE_SIZE + i + 1}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 font-mono">
                          <button
                            className="text-left text-sky-700 hover:underline"
                            aria-expanded={expanded === r.id}
                            aria-label={`Details for ${r.cve_id}`}
                          >
                            {r.cve_id}
                          </button>
                          {r.has_exploit && (
                            <span
                              className="ml-2 rounded bg-red-700 px-1.5 py-0.5 font-sans text-[10px] font-semibold text-white"
                              title="A public exploit exists"
                            >
                              EXPLOIT
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2">
                          <SeverityBadge severity={r.severity_label} />
                        </td>
                        <td className="px-3 py-2">
                          <ScoreChip
                            score={r.final_score}
                            severity={r.severity_label}
                          />
                        </td>
                        <td className="px-3 py-2 tabular-nums">
                          {formatCvss(r.cvss_score)}
                        </td>
                        <td className="px-3 py-2 tabular-nums">
                          {formatEpss(r.epss_score)}
                        </td>
                        <td className="px-3 py-2">
                          {r.package_name}{" "}
                          <span className="text-slate-500">
                            {r.package_version}
                          </span>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 text-xs">
                          {r.fixed_version ? (
                            <span title="First version that is not affected">
                              ≥ {r.fixed_version}
                            </span>
                          ) : (
                            <span className="text-slate-400">—</span>
                          )}
                        </td>
                        <td className="px-3 py-2">
                          {labels.get(r.agent_id) ?? r.hostname}
                          {byId.get(r.agent_id) && (
                            <div className="text-xs text-slate-500">
                              {machineDetail(byId.get(r.agent_id)!)}
                            </div>
                          )}
                        </td>
                        <td
                          className="px-3 py-2"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {canEdit ? (
                            <select
                              aria-label={`Status of ${r.cve_id} on ${r.hostname}`}
                              className="rounded border border-slate-300 bg-white px-1.5 py-1 text-xs"
                              value={r.status}
                              disabled={update.isPending}
                              onChange={(e) =>
                                update.mutate({
                                  id: r.id,
                                  status: e.target.value as RiskStatus,
                                })
                              }
                            >
                              {STATUSES.map((s) => (
                                <option key={s} value={s}>
                                  {statusLabel(s)}
                                </option>
                              ))}
                            </select>
                          ) : (
                            <StatusBadge status={r.status} />
                          )}
                        </td>
                      </tr>
                      {expanded === r.id && (
                        <tr className="bg-slate-50">
                          <td
                            colSpan={10}
                            className="px-4 py-3 text-sm text-slate-700"
                          >
                            <p>{r.cve_description}</p>
                            <FixPanel risk={r} />
                            <p className="mt-2 text-xs text-slate-500">
                              <a
                                className="text-sky-700 hover:underline"
                                href={nvdUrl(r.cve_id)}
                                target="_blank"
                                rel="noreferrer"
                              >
                                View on NVD ↗
                              </a>
                              {" · "}Score {r.final_score.toFixed(1)} = CVSS×7 +
                              EPSS×200
                              {r.has_exploit ? " + 10 (public exploit)" : ""},
                              capped at 100
                            </p>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="flex items-center justify-between border-t border-slate-200 px-3 py-2 text-sm">
              <span className="text-slate-600">
                {data.total.toLocaleString()} finding
                {data.total === 1 ? "" : "s"}
              </span>
              <div className="flex items-center gap-2">
                <button
                  className="btn-secondary"
                  disabled={page <= 1}
                  onClick={() => setParam("page", String(page - 1))}
                >
                  Previous
                </button>
                <span className="tabular-nums text-slate-600">
                  {page} / {totalPages}
                </span>
                <button
                  className="btn-secondary"
                  disabled={page >= totalPages}
                  onClick={() => setParam("page", String(page + 1))}
                >
                  Next
                </button>
              </div>
            </div>
          </div>
        )
      )}
      {update.error && (
        <div className="mt-3">
          <ErrorBox error={update.error} />
        </div>
      )}
    </>
  );
}

function FixPanel({ risk: r }: { risk: Risk }) {
  return (
    <section
      aria-label={`How to fix ${r.cve_id}`}
      className="mt-3 rounded-md border border-slate-200 bg-white p-3"
    >
      <h3 className="text-sm font-semibold text-slate-900">How to fix</h3>
      {r.fixed_version ? (
        <p className="mt-1">
          Update <strong>{r.package_name}</strong> to{" "}
          <strong>{r.fixed_version}</strong> or later.{" "}
          <span className="text-xs text-slate-500">
            {r.fix_source === "distro"
              ? "This is the exact package version your Linux release ships the fix in."
              : "This is the project's own release number. Your vendor may deliver the fix under a different version, so check after updating."}
          </span>
        </p>
      ) : (
        <p className="mt-1 text-slate-600">
          No fixed version is known yet. Install the newest update your vendor
          offers and check the advisory.
        </p>
      )}
      {r.fix_command && (
        <div className="mt-2">
          <CopyBlock
            label="Command (review it before you run it)"
            text={r.fix_command}
          />
        </div>
      )}
      {r.advisory_url && (
        <p className="mt-2 text-xs">
          <a
            className="text-sky-700 hover:underline"
            href={r.advisory_url}
            target="_blank"
            rel="noreferrer noopener"
          >
            Advisory / reference ↗
          </a>
        </p>
      )}
    </section>
  );
}
