import { useQuery } from "@tanstack/react-query";
import { Fragment, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { GroupSelect, useGroupParam } from "../components/GroupSelect";
import {
  EmptyState,
  ErrorBox,
  PageHeader,
  Spinner,
  StatCard,
} from "../components/ui";
import { api } from "../lib/api";
import { atLeast, saveBlob, timeAgo } from "../lib/format";
import type {
  ConfigFilters,
  ConfigOs,
  ConfigSeverity,
  ConfigStatus,
} from "../lib/types";

const OS_LABELS: Record<ConfigOs, string> = {
  linux: "Linux",
  windows: "Windows",
  macos: "macOS",
};

const STATUS_TEXT: Record<ConfigStatus, string> = {
  pass: "Pass",
  fail: "Fail",
  unknown: "Could not tell",
  na: "Not applicable",
};

const STATUS_STYLE: Record<ConfigStatus, string> = {
  pass: "bg-emerald-50 text-emerald-700 ring-emerald-200",
  fail: "bg-red-50 text-red-700 ring-red-200",
  unknown: "bg-slate-100 text-slate-600 ring-slate-200",
  na: "bg-slate-50 text-slate-500 ring-slate-200",
};

const SEVERITY_STYLE: Record<ConfigSeverity, string> = {
  high: "bg-orange-50 text-orange-700 ring-orange-200",
  medium: "bg-amber-50 text-amber-800 ring-amber-200",
  low: "bg-slate-100 text-slate-600 ring-slate-200",
};

function StatusPill({ status }: { status: ConfigStatus }) {
  return (
    <span
      className={`inline-block rounded-full px-2 py-0.5 text-xs font-semibold ring-1 ring-inset ${STATUS_STYLE[status]}`}
      title={
        status === "unknown"
          ? "The agent could not read this setting (often because it was not allowed to). It is not a pass."
          : undefined
      }
    >
      {STATUS_TEXT[status]}
    </span>
  );
}

function SeverityPill({ severity }: { severity: ConfigSeverity }) {
  return (
    <span
      className={`inline-block rounded-full px-2 py-0.5 text-xs font-semibold capitalize ring-1 ring-inset ${SEVERITY_STYLE[severity]}`}
      title="How much a failure matters (our own rating)"
    >
      {severity}
    </span>
  );
}

function CheckDetail({ id, group }: { id: string; group: string }) {
  const q = useQuery({
    queryKey: ["config-check", id, group],
    queryFn: () => api.configCheck(id, group || undefined),
  });
  if (q.isLoading) return <Spinner />;
  if (q.error)
    return <ErrorBox error={q.error} onRetry={() => void q.refetch()} />;
  const d = q.data;
  if (!d) return null;
  return (
    <div className="space-y-3 text-sm">
      <p className="text-slate-700">
        <strong>Why it matters.</strong> {d.check.why}
      </p>
      <p className="text-slate-700">
        <strong>How to fix it.</strong> {d.check.fix}
      </p>
      {d.check.cis && (
        <p className="text-xs text-slate-500">
          Nearest reference: {d.check.cis} (unverified pointer; see the note at
          the bottom of the page).
        </p>
      )}
      <ul className="divide-y divide-slate-100 rounded border border-slate-200 bg-white">
        {d.machines.map((m) => (
          <li
            key={m.agent_id}
            className="flex flex-wrap items-center gap-2 px-3 py-2"
          >
            <StatusPill status={m.status} />
            <span className="font-medium text-slate-800">{m.hostname}</span>
            {m.detail && (
              <span className="text-xs text-slate-600">{m.detail}</span>
            )}
            <span className="ml-auto text-xs text-slate-400">
              {timeAgo(m.checked_at)}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function MachineDetail({ id }: { id: string }) {
  const q = useQuery({
    queryKey: ["config-machine", id],
    queryFn: () => api.configMachine(id),
  });
  const [open, setOpen] = useState<string | null>(null);
  if (q.isLoading) return <Spinner />;
  if (q.error)
    return <ErrorBox error={q.error} onRetry={() => void q.refetch()} />;
  const d = q.data;
  if (!d) return null;
  return (
    <div className="space-y-3 text-sm">
      <ul className="divide-y divide-slate-100 rounded border border-slate-200 bg-white">
        {d.results.map((r) => (
          <li key={r.id} className="px-3 py-2">
            <div className="flex flex-wrap items-center gap-2">
              <StatusPill status={r.status} />
              <SeverityPill severity={r.severity} />
              <button
                className="text-left font-medium text-sky-700 hover:underline"
                aria-expanded={open === r.id}
                onClick={() => setOpen(open === r.id ? null : r.id)}
              >
                {r.title}
              </button>
              {r.detail && (
                <span className="text-xs text-slate-600">{r.detail}</span>
              )}
            </div>
            {open === r.id && (
              <div className="mt-2 space-y-1 rounded bg-slate-50 p-3 text-slate-700">
                <p>
                  <strong>Why it matters.</strong> {r.why}
                </p>
                <p>
                  <strong>How to fix it.</strong> {r.fix}
                </p>
              </div>
            )}
          </li>
        ))}
      </ul>
      {d.changes.length > 0 && (
        <div>
          <h4 className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">
            Changes in the last 90 days
          </h4>
          <ul className="space-y-1 text-xs text-slate-600">
            {d.changes.map((c, i) => (
              <li key={`${c.check_id}${c.changed_at}${i}`}>
                {timeAgo(c.changed_at)}: {c.title} went from{" "}
                {STATUS_TEXT[c.from_status].toLowerCase()} to{" "}
                {STATUS_TEXT[c.to_status].toLowerCase()}.
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export function Configuration() {
  const { org } = useAuth();
  const canExport = atLeast(org?.role, "analyst");
  const [params, setParams] = useSearchParams();
  const [group, setGroup] = useGroupParam();
  const os = (params.get("os") ?? "") as ConfigOs | "";
  const view = params.get("view") === "machines" ? "machines" : "checks";
  const [expanded, setExpanded] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");

  function setParam(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
    setExpanded(null);
  }

  const filters: ConfigFilters = { group_id: group, os_type: os };
  const q = useQuery({
    queryKey: ["config", org?.id, filters],
    queryFn: () => api.configOverview(filters),
  });

  async function download() {
    setExporting(true);
    setExportError("");
    try {
      const { blob, filename } = await api.configCsv(filters);
      saveBlob(blob, filename);
    } catch (e) {
      setExportError(e instanceof Error ? e.message : "Download failed.");
    } finally {
      setExporting(false);
    }
  }

  const d = q.data;
  const s = d?.summary;

  return (
    <>
      <PageHeader
        title="Configuration"
        subtitle="How each machine is set up: remote login, firewall, disk encryption, automatic updates and similar. The agent only reads these settings; it never changes them. Kept apart from Risks because a setting is not a vulnerability, so these never raise alerts or appear in Actions."
        actions={
          canExport && (
            <button
              className="btn-secondary"
              onClick={() => void download()}
              disabled={exporting}
              title="One row per machine and check, with the fix for each failure"
            >
              {exporting ? "Preparing…" : "Download CSV"}
            </button>
          )
        }
      />
      {exportError && (
        <p role="alert" className="mb-3 text-sm text-red-700">
          {exportError}
        </p>
      )}

      {s && (
        <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <StatCard
            label="Machines reporting"
            value={`${s.reporting} of ${s.machines}`}
            hint={
              s.reporting < s.machines
                ? "The rest need agent 0.14.0 or newer"
                : "All machines"
            }
          />
          <StatCard
            label="Failed checks"
            value={s.failed_checks}
            tone={s.failed_checks > 0 ? "MEDIUM" : undefined}
            hint={`on ${s.machines_with_failures} machine${s.machines_with_failures === 1 ? "" : "s"}`}
          />
          <StatCard
            label="High-impact failures"
            value={s.high_failures}
            tone={s.high_failures > 0 ? "HIGH" : undefined}
            hint="Fix these first"
          />
          <StatCard
            label="Machines with a failure"
            value={s.machines_with_failures}
          />
          <StatCard
            label="Last checked"
            value={s.last_checked_at ? timeAgo(s.last_checked_at) : "never"}
          />
        </div>
      )}

      <div className="card mb-4 grid gap-3 p-3 sm:grid-cols-3">
        <div>
          <label htmlFor="c-view" className="label">
            View
          </label>
          <select
            id="c-view"
            className="input"
            value={view}
            onChange={(e) =>
              setParam(
                "view",
                e.target.value === "checks" ? "" : e.target.value,
              )
            }
          >
            <option value="checks">By check</option>
            <option value="machines">By machine</option>
          </select>
        </div>
        <div>
          <label htmlFor="c-os" className="label">
            System
          </label>
          <select
            id="c-os"
            className="input"
            value={os}
            onChange={(e) => setParam("os", e.target.value)}
          >
            <option value="">All systems</option>
            {(Object.keys(OS_LABELS) as ConfigOs[]).map((k) => (
              <option key={k} value={k}>
                {OS_LABELS[k]}
              </option>
            ))}
          </select>
        </div>
        <GroupSelect id="c-group" value={group} onChange={setGroup} />
      </div>

      {q.isLoading ? (
        <Spinner />
      ) : q.error ? (
        <ErrorBox error={q.error} onRetry={() => void q.refetch()} />
      ) : d && s && s.reporting === 0 ? (
        <EmptyState title="No configuration results yet">
          {s.machines === 0
            ? "Add a machine first."
            : "Machines report these settings once they run agent 0.14.0 or newer. Nothing is changed on the machine: the agent only reads."}
        </EmptyState>
      ) : (
        d && (
          <div className="card overflow-hidden">
            <div className="overflow-x-auto">
              {view === "checks" ? (
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                    <tr>
                      <th className="px-3 py-2">Check</th>
                      <th className="px-3 py-2">System</th>
                      <th className="px-3 py-2">Impact</th>
                      <th className="px-3 py-2 text-right">Fail</th>
                      <th className="px-3 py-2 text-right">Pass</th>
                      <th className="px-3 py-2 text-right">Could not tell</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {d.checks.map((c) => (
                      <Fragment key={c.id}>
                        <tr
                          className="cursor-pointer hover:bg-slate-50"
                          onClick={() =>
                            setExpanded(expanded === c.id ? null : c.id)
                          }
                        >
                          <td className="px-3 py-2">
                            <button
                              className="text-left text-sky-700 hover:underline"
                              aria-expanded={expanded === c.id}
                              aria-label={`Details for ${c.title}`}
                            >
                              {c.title}
                            </button>
                            <span className="ml-2 text-xs text-slate-400">
                              {c.topic_label}
                            </span>
                          </td>
                          <td className="px-3 py-2">{OS_LABELS[c.os]}</td>
                          <td className="px-3 py-2">
                            <SeverityPill severity={c.severity} />
                          </td>
                          <td
                            className={`px-3 py-2 text-right tabular-nums ${c.failed ? "font-semibold text-red-700" : "text-slate-400"}`}
                          >
                            {c.failed}
                          </td>
                          <td className="px-3 py-2 text-right tabular-nums">
                            {c.passed}
                          </td>
                          <td className="px-3 py-2 text-right tabular-nums text-slate-500">
                            {c.unknown}
                          </td>
                        </tr>
                        {expanded === c.id && (
                          <tr>
                            <td colSpan={6} className="bg-slate-50 px-4 py-3">
                              <CheckDetail id={c.id} group={group} />
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    ))}
                  </tbody>
                </table>
              ) : (
                <table className="w-full text-left text-sm">
                  <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                    <tr>
                      <th className="px-3 py-2">Machine</th>
                      <th className="px-3 py-2">System</th>
                      <th className="px-3 py-2">Worst failure</th>
                      <th className="px-3 py-2 text-right">Fail</th>
                      <th className="px-3 py-2 text-right">Pass</th>
                      <th className="px-3 py-2 text-right">Could not tell</th>
                      <th className="px-3 py-2">Checked</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {d.machines.map((m) => (
                      <Fragment key={m.agent_id}>
                        <tr
                          className={
                            m.reporting
                              ? "cursor-pointer hover:bg-slate-50"
                              : ""
                          }
                          onClick={() =>
                            m.reporting &&
                            setExpanded(
                              expanded === m.agent_id ? null : m.agent_id,
                            )
                          }
                        >
                          <td className="px-3 py-2">
                            {m.reporting ? (
                              <button
                                className="text-left text-sky-700 hover:underline"
                                aria-expanded={expanded === m.agent_id}
                                aria-label={`Results for ${m.hostname}`}
                              >
                                {m.hostname}
                              </button>
                            ) : (
                              m.hostname
                            )}
                          </td>
                          <td className="px-3 py-2">{OS_LABELS[m.os_type]}</td>
                          <td className="px-3 py-2">
                            {!m.reporting ? (
                              <span className="text-xs text-slate-400">
                                Not reporting yet
                              </span>
                            ) : m.worst_severity ? (
                              <SeverityPill severity={m.worst_severity} />
                            ) : (
                              <span className="text-xs text-slate-400">
                                None
                              </span>
                            )}
                          </td>
                          <td
                            className={`px-3 py-2 text-right tabular-nums ${m.failed ? "font-semibold text-red-700" : "text-slate-400"}`}
                          >
                            {m.reporting ? m.failed : "–"}
                          </td>
                          <td className="px-3 py-2 text-right tabular-nums">
                            {m.reporting ? m.passed : "–"}
                          </td>
                          <td className="px-3 py-2 text-right tabular-nums text-slate-500">
                            {m.reporting ? m.unknown : "–"}
                          </td>
                          <td className="px-3 py-2 text-xs text-slate-500">
                            {m.checked_at ? timeAgo(m.checked_at) : ""}
                          </td>
                        </tr>
                        {expanded === m.agent_id && (
                          <tr>
                            <td colSpan={7} className="bg-slate-50 px-4 py-3">
                              <MachineDetail id={m.agent_id} />
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    ))}
                  </tbody>
                </table>
              )}
            </div>
          </div>
        )
      )}

      <p className="mt-4 text-xs text-slate-500">
        {d?.note ??
          "These are VRAS's own plain-language checks, not the CIS Benchmarks: a clean page is not CIS compliance."}{" "}
        “Could not tell” means the agent was not able to read the setting, for
        example because it was not allowed to; it is never counted as a pass.
        Some checks can flag on purpose, such as a host firewall on a cloud
        server that relies on the provider's firewall.
      </p>
    </>
  );
}
