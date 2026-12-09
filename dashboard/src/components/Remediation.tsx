import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useAuth } from "../auth/AuthProvider";
import { api } from "../lib/api";
import { atLeast, downloadCsv } from "../lib/format";
import type { SlaClosedStats, SlaPolicy, SlaPolicyInput } from "../lib/types";
import { ErrorBox, SeverityBadge, Spinner } from "./ui";

const PERIODS = [30, 90, 180, 365] as const;

const FIELDS: { key: keyof SlaPolicyInput; label: string }[] = [
  { key: "critical_days", label: "Critical" },
  { key: "high_days", label: "High" },
  { key: "medium_days", label: "Medium" },
  { key: "low_days", label: "Low" },
  { key: "kev_days", label: "Known exploited (CISA)" },
];

const days = (n: number | null) =>
  n === null ? "–" : `${n.toFixed(n < 10 ? 1 : 0)} days`;

function pct(part: number, whole: number): string {
  return whole === 0 ? "–" : `${Math.round((part / whole) * 100)}%`;
}

function policyOrderError(p: SlaPolicyInput): string {
  if (!(
    p.critical_days <= p.high_days &&
    p.high_days <= p.medium_days &&
    p.medium_days <= p.low_days
  ))
    return "Deadlines must not get shorter as severity drops: critical ≤ high ≤ medium ≤ low.";
  return "";
}

/** Admins change the deadlines here; everyone else sees them as a sentence in the report. */
function PolicyEditor({ policy }: { policy: SlaPolicy }) {
  const qc = useQueryClient();
  const [values, setValues] = useState<Record<string, string>>(
    Object.fromEntries(FIELDS.map((f) => [f.key, String(policy[f.key])])),
  );
  const [error, setError] = useState("");
  const done = () => {
    void qc.invalidateQueries({ queryKey: ["remediation"] });
    void qc.invalidateQueries({ queryKey: ["sla"] });
  };
  const save = useMutation({
    mutationFn: (b: SlaPolicyInput) => api.saveSla(b),
    onSuccess: done,
    onError: (e: Error) => setError(e.message),
  });
  const reset = useMutation({
    mutationFn: () => api.resetSla(),
    onSuccess: (p) => {
      setValues(
        Object.fromEntries(FIELDS.map((f) => [f.key, String(p[f.key])])),
      );
      setError("");
      done();
    },
    onError: (e: Error) => setError(e.message),
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    const nums = Object.fromEntries(
      FIELDS.map((f) => [f.key, Number(values[f.key])]),
    ) as unknown as SlaPolicyInput;
    if (
      FIELDS.some(
        (f) =>
          !Number.isInteger(nums[f.key]) ||
          nums[f.key] < 1 ||
          nums[f.key] > 730,
      )
    )
      return setError(
        "Each deadline must be a whole number of days from 1 to 730.",
      );
    const order = policyOrderError(nums);
    if (order) return setError(order);
    setError("");
    save.mutate(nums);
  }

  return (
    <form
      noValidate
      onSubmit={submit}
      className="mt-3 rounded border border-slate-200 p-3 print:hidden"
    >
      <p className="text-sm text-slate-600">
        Days allowed to fix a finding, counted from the day it was first seen. A
        finding CISA lists as actively exploited gets the shorter of its
        severity&apos;s deadline and the last one.
      </p>
      <div className="mt-3 grid grid-cols-2 gap-3 sm:grid-cols-5">
        {FIELDS.map((f) => (
          <label key={f.key} className="block text-sm">
            <span className="text-slate-700">{f.label}</span>
            <input
              className="input mt-1 w-full"
              type="number"
              min={1}
              max={730}
              inputMode="numeric"
              value={values[f.key]}
              onChange={(e) =>
                setValues({ ...values, [f.key]: e.target.value })
              }
            />
          </label>
        ))}
      </div>
      {error && (
        <p role="alert" className="mt-2 text-sm text-red-800">
          {error}
        </p>
      )}
      <div className="mt-3 flex gap-2">
        <button className="btn-primary" disabled={save.isPending}>
          Save deadlines
        </button>
        <button
          type="button"
          className="btn"
          disabled={reset.isPending || policy.is_default}
          onClick={() => reset.mutate()}
        >
          Back to defaults
        </button>
        {save.isSuccess && !error && (
          <span role="status" className="self-center text-sm text-green-800">
            Saved.
          </span>
        )}
      </div>
    </form>
  );
}

function ClosedRow({
  label,
  c,
}: {
  label: React.ReactNode;
  c: SlaClosedStats;
}) {
  return (
    <tr>
      <td className="px-3 py-2">{label}</td>
      <td className="px-3 py-2 text-right tabular-nums">
        {c.fixed + c.resolved}
      </td>
      <td className="px-3 py-2 text-right tabular-nums">
        {days(c.median_days)}
      </td>
      <td className="px-3 py-2 text-right tabular-nums">{days(c.p90_days)}</td>
      <td className="px-3 py-2 text-right tabular-nums">
        {pct(c.within_deadline, c.measured)}
      </td>
    </tr>
  );
}

/** How fast findings get fixed, against the organization's own deadlines. Built from finding history. */
export function Remediation({ group }: { group?: string }) {
  const { org } = useAuth();
  const isAdmin = atLeast(org?.role, "admin");
  const [period, setPeriod] = useState<number>(90);
  const [editing, setEditing] = useState(false);
  const [note, setNote] = useState("");
  const q = useQuery({
    queryKey: ["remediation", org?.id, period, group],
    queryFn: () => api.remediation(period, group),
  });
  if (q.isLoading) return <Spinner label="Loading remediation figures…" />;
  if (q.error || !q.data) return <ErrorBox error={q.error} />;
  const r = q.data;
  const p = r.policy;
  const fixed = r.closed.fixed + r.closed.resolved;
  const maxWeek = Math.max(1, ...r.weekly.flatMap((w) => [w.opened, w.closed]));

  async function exportCsv() {
    setNote("");
    const res = await api.remediationExport(period, group);
    downloadCsv(
      `vras-remediation-${new Date().toISOString().slice(0, 10)}.csv`,
      [
        [
          "cve",
          "machine",
          "software",
          "version",
          "severity",
          "known_exploited",
          "first_seen",
          "first_seen_is_estimate",
          "closed",
          "closed_reason",
          "days_open",
          "deadline_days",
          "due",
          "verdict",
        ],
        ...res.items.map((i) => [
          i.cve_id,
          i.hostname,
          i.package,
          i.version ?? "",
          i.severity,
          i.kev,
          i.first_seen_at,
          i.first_seen_estimated,
          i.closed_at ?? "",
          i.closed_reason ?? "",
          i.days_open ?? "",
          i.deadline_days,
          i.due_at,
          i.verdict,
        ]),
      ],
    );
    if (res.truncated)
      setNote(
        `The file holds the first ${res.items.length.toLocaleString()} rows. Choose a shorter period to get the rest.`,
      );
  }

  return (
    <section className="card mb-4 p-4" aria-label="Remediation speed">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-base font-semibold">Remediation speed</h2>
        <div className="flex items-center gap-2 print:hidden">
          <label className="text-sm text-slate-600" htmlFor="rem-period">
            Period
          </label>
          <select
            id="rem-period"
            className="input"
            value={period}
            onChange={(e) => setPeriod(Number(e.target.value))}
          >
            {PERIODS.map((d) => (
              <option key={d} value={d}>
                Last {d} days
              </option>
            ))}
          </select>
          {atLeast(org?.role, "analyst") && (
            <button className="btn" onClick={() => void exportCsv()}>
              Export CSV
            </button>
          )}
        </div>
      </div>
      {note && (
        <p role="status" className="mt-1 text-xs text-slate-600">
          {note}
        </p>
      )}

      <p className="mt-2 text-sm">
        Deadlines{p.is_default ? " (defaults)" : ""}: critical {p.critical_days}{" "}
        days, high {p.high_days}, medium {p.medium_days}, low {p.low_days};{" "}
        {p.kev_days} for findings CISA lists as actively exploited.{" "}
        {isAdmin && (
          <button
            className="text-blue-700 underline print:hidden"
            onClick={() => setEditing(!editing)}
          >
            {editing ? "Close" : "Change deadlines"}
          </button>
        )}
      </p>
      {editing && isAdmin && (
        <PolicyEditor key={JSON.stringify(p)} policy={p} />
      )}

      <p className="mt-3 text-sm">
        <b className={r.open.breached ? "text-red-700" : ""}>
          {r.open.breached} of {r.open.total}
        </b>{" "}
        open findings are past their deadline. In the last {r.period_days} days{" "}
        <b>{fixed}</b> {fixed === 1 ? "finding was" : "findings were"} fixed
        {r.closed.measured > 0 && (
          <>
            : the middle one took {days(r.closed.median_days)}, nine in ten took{" "}
            {days(r.closed.p90_days)} or less, and{" "}
            <b>{pct(r.closed.within_deadline, r.closed.measured)}</b> were fixed
            within their deadline
          </>
        )}
        .
      </p>

      <table className="mt-3 w-full text-left text-sm">
        <caption className="pb-1 text-left text-xs font-semibold uppercase text-slate-500">
          Open now
        </caption>
        <thead className="bg-slate-50 text-xs uppercase text-slate-500">
          <tr>
            <th className="px-3 py-2">Severity</th>
            <th className="px-3 py-2 text-right">Deadline</th>
            <th className="px-3 py-2 text-right">Open</th>
            <th className="px-3 py-2 text-right">Past deadline</th>
            <th className="px-3 py-2 text-right">Oldest</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {r.open.by_severity.map((s) => (
            <tr key={s.severity}>
              <td className="px-3 py-2">
                <SeverityBadge severity={s.severity} />
              </td>
              <td className="px-3 py-2 text-right tabular-nums">
                {s.deadline_days} days
              </td>
              <td className="px-3 py-2 text-right tabular-nums">{s.open}</td>
              <td
                className={`px-3 py-2 text-right tabular-nums ${s.breached ? "font-semibold text-red-700" : ""}`}
              >
                {s.breached}
              </td>
              <td className="px-3 py-2 text-right tabular-nums">
                {days(s.oldest_days)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      <table className="mt-4 w-full text-left text-sm">
        <caption className="pb-1 text-left text-xs font-semibold uppercase text-slate-500">
          Fixed in the last {r.period_days} days
        </caption>
        <thead className="bg-slate-50 text-xs uppercase text-slate-500">
          <tr>
            <th className="px-3 py-2">Severity</th>
            <th className="px-3 py-2 text-right">Fixed</th>
            <th className="px-3 py-2 text-right">Median time</th>
            <th className="px-3 py-2 text-right">90% within</th>
            <th className="px-3 py-2 text-right">On time</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {r.closed.by_severity.map((s) => (
            <ClosedRow
              key={s.severity}
              label={<SeverityBadge severity={s.severity} />}
              c={s}
            />
          ))}
          <ClosedRow label={<b>All</b>} c={r.closed} />
        </tbody>
      </table>
      {r.closed.false_positive + r.closed.other > 0 && (
        <p className="mt-1 text-xs text-slate-500">
          Not counted as fixed: {r.closed.false_positive} marked false positive
          and {r.closed.other} closed because the vulnerability data changed or
          the machine was removed.
        </p>
      )}

      <div className="mt-4 break-inside-avoid">
        <h3 className="text-xs font-semibold uppercase text-slate-500">
          Week by week
        </h3>
        <ul
          className="mt-1 space-y-1"
          aria-label="Findings opened and fixed each week"
        >
          {r.weekly.map((w) => (
            <li
              key={w.week}
              className="grid grid-cols-[5.5rem_1fr_7rem] items-center gap-2 text-xs"
            >
              <span className="text-slate-500">{w.week}</span>
              <span className="flex flex-col gap-0.5" aria-hidden="true">
                <span
                  className="h-1.5 rounded bg-red-400"
                  style={{ width: `${(w.opened / maxWeek) * 100}%` }}
                />
                <span
                  className="h-1.5 rounded bg-green-500"
                  style={{ width: `${(w.closed / maxWeek) * 100}%` }}
                />
              </span>
              <span className="tabular-nums">
                {w.opened} new · {w.closed} fixed
              </span>
            </li>
          ))}
        </ul>
      </div>

      {r.open.worst.length > 0 && (
        <table className="mt-4 w-full text-left text-sm">
          <caption className="pb-1 text-left text-xs font-semibold uppercase text-slate-500">
            Furthest past deadline
          </caption>
          <thead className="bg-slate-50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-3 py-2">CVE</th>
              <th className="px-3 py-2">Machine</th>
              <th className="px-3 py-2">Software</th>
              <th className="px-3 py-2 text-right">Open for</th>
              <th className="px-3 py-2 text-right">Overdue by</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {r.open.worst.slice(0, 10).map((w) => (
              <tr
                key={`${w.cve_id}-${w.hostname}-${w.package}`}
                className="break-inside-avoid"
              >
                <td className="px-3 py-2 font-mono text-xs">
                  {w.cve_id}
                  {w.kev && (
                    <span
                      className="ml-1 text-red-700"
                      title="CISA lists this as actively exploited"
                    >
                      KEV
                    </span>
                  )}
                </td>
                <td className="px-3 py-2">{w.hostname}</td>
                <td className="px-3 py-2">{w.package}</td>
                <td className="px-3 py-2 text-right tabular-nums">
                  {w.first_seen_estimated ? "at least " : ""}
                  {days(w.days_open)}
                </td>
                <td className="px-3 py-2 text-right tabular-nums">
                  {days(w.days_overdue)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <p className="mt-3 text-xs text-slate-500">
        {r.coverage.machines} machines monitored
        {r.coverage.silent > 0
          ? `; ${r.coverage.silent} have not reported for over 2 days, so their figures may be out of date`
          : "; all reported in the last 2 days"}
        .{" "}
        {r.open.already_open_at_start > 0 &&
          `${r.open.already_open_at_start} open findings were already there when history tracking began, so their age is a minimum and they are left out of the time-to-fix figures. `}
        Time to fix counts findings that were updated away or marked resolved.
      </p>
    </section>
  );
}
