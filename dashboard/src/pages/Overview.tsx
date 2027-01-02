import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { useAuth } from "../auth/AuthProvider";
import {
  EmptyState,
  ErrorBox,
  PageHeader,
  ScoreChip,
  SeverityBadge,
  Spinner,
  StatCard,
} from "../components/ui";
import { api } from "../lib/api";
import { nvdUrl, watchText } from "../lib/format";
import { actionTitle } from "../components/ActionCard";
import { GroupSelect, useGroupParam } from "../components/GroupSelect";

type TipPayload = { name?: string; value?: number; color?: string };

/** The chart's hover card: white, 12px corners, numbers aligned. */
function TrendTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: TipPayload[];
  label?: string;
}) {
  if (!active || !payload?.length) return null;
  return (
    <div className="rounded-card border border-slate-200 bg-white px-3 py-2 text-xs shadow-card">
      <div className="mb-1 font-medium text-slate-700">{label}</div>
      {payload.map((p) => (
        <div key={p.name} className="flex items-center justify-between gap-4">
          <span className="flex items-center gap-1.5 text-slate-600">
            <span
              className="h-2 w-2 rounded-full"
              style={{ background: p.color }}
              aria-hidden
            />
            {p.name}
          </span>
          <span className="font-semibold tabular-nums text-slate-900">
            {p.value}
          </span>
        </div>
      ))}
    </div>
  );
}

export function Overview() {
  const { org } = useAuth();
  const [group, setGroup] = useGroupParam();
  const q = useQuery({
    queryKey: ["summary", org?.id, group],
    queryFn: () => api.summary(group),
    placeholderData: keepPreviousData,
    refetchInterval: 60_000,
  });

  // A bonus card: if it fails the rest of the page still works.
  const topActions = useQuery({
    queryKey: ["actions-top", org?.id, group],
    queryFn: () => api.actions(3, group),
    placeholderData: keepPreviousData,
    refetchInterval: 60_000,
    retry: false,
  });

  // Another bonus card: vulnerabilities that became more dangerous recently.
  const watch = useQuery({
    queryKey: ["exploit-watch", org?.id],
    queryFn: api.exploitWatch,
    retry: false,
  });

  if (q.isLoading) return <Spinner />;
  if (q.error)
    return <ErrorBox error={q.error} onRetry={() => void q.refetch()} />;
  const s = q.data!;
  const open = s.open_risks;

  if (s.total_machines === 0 && !group) {
    return (
      <>
        <PageHeader title="Overview" />
        <EmptyState title="No machines yet">
          Add your first machine to start scanning for vulnerabilities.
          <div className="mt-4">
            <Link className="btn-primary" to="/machines?add=1">
              Add a machine
            </Link>
          </div>
        </EmptyState>
      </>
    );
  }

  const trend = s.risk_trend.map((p) => ({ ...p, label: p.date.slice(5) }));

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle={`${s.active_machines} of ${s.total_machines} machines reported recently`}
      />
      <div className="mb-4 max-w-xs">
        <GroupSelect id="o-group" value={group} onChange={setGroup} />
      </div>
      {s.stale_machines > 0 && (
        <p
          role="status"
          className="mb-4 rounded bg-amber-50 p-3 text-sm text-amber-900"
        >
          {s.stale_machines} machine{s.stale_machines === 1 ? " has" : "s have"}{" "}
          not reported for over 2 days, so{" "}
          {s.stale_machines === 1 ? "its" : "their"} findings may be out of
          date.{" "}
          <Link to="/machines" className="font-medium underline">
            See machines
          </Link>
        </p>
      )}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <StatCard
          label="Critical"
          value={open.critical}
          tone="CRITICAL"
          hint="open findings"
        />
        <StatCard
          label="High"
          value={open.high}
          tone="HIGH"
          hint="open findings"
        />
        <StatCard
          label="Medium"
          value={open.medium}
          tone="MEDIUM"
          hint="open findings"
        />
        <StatCard
          label="Low"
          value={open.low}
          tone="LOW"
          hint="open findings"
        />
      </div>

      {topActions.data && topActions.data.actions.length > 0 && (
        <section className="card mt-6 p-4" aria-labelledby="actions-h">
          <div className="flex items-center justify-between">
            <h2 id="actions-h" className="text-sm font-semibold text-slate-700">
              Fix this first
            </h2>
            <Link
              to={group ? `/actions?group=${group}` : "/actions"}
              className="text-sm text-sky-700 hover:underline"
            >
              All actions →
            </Link>
          </div>
          <ol className="mt-2 divide-y divide-slate-100 text-sm">
            {topActions.data.actions.map((a) => (
              <li
                key={a.key}
                className="flex flex-wrap items-center gap-2 py-2"
              >
                <span className="font-medium text-slate-900">
                  {actionTitle(a)}
                </span>
                <span className="text-slate-500">
                  on {a.machine_count} machine{a.machine_count === 1 ? "" : "s"}
                </span>
                {a.kev_count > 0 && (
                  <span className="rounded bg-red-700 px-1.5 py-0.5 text-xs font-semibold text-white">
                    Exploited in the wild
                  </span>
                )}
              </li>
            ))}
          </ol>
        </section>
      )}

      {watch.data && watch.data.length > 0 && (
        <section className="card mt-6 p-4" aria-labelledby="watch-h">
          <h2 id="watch-h" className="text-sm font-semibold text-slate-700">
            Exploit watch, last 30 days
          </h2>
          <ul className="mt-2 divide-y divide-slate-100 text-sm">
            {watch.data.slice(0, 8).map((e) => (
              <li
                key={`${e.cve_id}/${e.kind}/${e.created_at}`}
                className="flex flex-wrap items-center gap-2 py-2"
              >
                <span className="font-mono font-medium text-slate-900">
                  {e.cve_id}
                </span>
                <span className="text-slate-700">{watchText(e)}</span>
                <span className="text-slate-500">
                  {e.package ? `${e.package} · ` : ""}on {e.machines} machine
                  {e.machines === 1 ? "" : "s"}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="card mt-6 p-4" aria-labelledby="trend-h">
        <h2 id="trend-h" className="mb-3 text-sm font-semibold text-slate-700">
          Critical and high findings, last 30 days
        </h2>
        {group ? (
          <p className="py-10 text-center text-sm text-slate-500">
            The trend is kept for all machines together. Choose “All machines”
            to see it.
          </p>
        ) : trend.length < 2 ? (
          <p className="py-10 text-center text-sm text-slate-500">
            The trend appears after a second day of data.
          </p>
        ) : (
          <div
            className="h-64"
            role="img"
            aria-label="Area chart of open critical and high findings over the last 30 days"
          >
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart
                data={trend}
                margin={{ top: 5, right: 12, bottom: 0, left: -12 }}
              >
                <defs>
                  <linearGradient
                    id="trend-critical"
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                  >
                    <stop offset="0%" stopColor="#dc2626" stopOpacity={0.28} />
                    <stop offset="100%" stopColor="#dc2626" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="trend-high" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#ea580c" stopOpacity={0.22} />
                    <stop offset="100%" stopColor="#ea580c" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid
                  stroke="#e2e8f0"
                  strokeDasharray="3 3"
                  vertical={false}
                />
                <XAxis
                  dataKey="label"
                  tick={{ fontSize: 12, fill: "#64748b" }}
                  tickLine={false}
                  axisLine={false}
                  minTickGap={28}
                />
                <YAxis
                  allowDecimals={false}
                  tick={{ fontSize: 12, fill: "#64748b" }}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip
                  cursor={{ stroke: "#cbd5e1", strokeDasharray: "3 3" }}
                  content={<TrendTooltip />}
                />
                <Legend iconType="circle" iconSize={8} />
                <Area
                  type="monotone"
                  dataKey="high"
                  name="High"
                  stroke="#ea580c"
                  strokeWidth={2}
                  fill="url(#trend-high)"
                  dot={false}
                  activeDot={{ r: 4, strokeWidth: 2, stroke: "#fff" }}
                />
                <Area
                  type="monotone"
                  dataKey="critical"
                  name="Critical"
                  stroke="#dc2626"
                  strokeWidth={2}
                  fill="url(#trend-critical)"
                  dot={false}
                  activeDot={{ r: 4, strokeWidth: 2, stroke: "#fff" }}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </section>

      <section className="card mt-6 overflow-hidden" aria-labelledby="top-h">
        <div className="flex items-center justify-between p-4">
          <h2 id="top-h" className="text-sm font-semibold text-slate-700">
            Top vulnerabilities to fix first
          </h2>
          <Link
            to={group ? `/risks?group=${group}` : "/risks"}
            className="text-sm text-sky-700 hover:underline"
          >
            All risks →
          </Link>
        </div>
        {s.top_cves.length === 0 ? (
          <p className="px-4 pb-6 text-sm text-slate-500">
            No open findings. Nothing to fix right now.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-y border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-4 py-2">CVE</th>
                  <th className="px-4 py-2">Severity</th>
                  <th className="px-4 py-2">Score</th>
                  <th className="px-4 py-2">Machines</th>
                  <th className="px-4 py-2">Description</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {s.top_cves.map((c) => (
                  <tr key={c.cve_id}>
                    <td className="whitespace-nowrap px-4 py-2 font-mono">
                      <a
                        className="text-sky-700 hover:underline"
                        href={nvdUrl(c.cve_id)}
                        target="_blank"
                        rel="noreferrer"
                      >
                        {c.cve_id}
                      </a>
                    </td>
                    <td className="px-4 py-2">
                      <SeverityBadge severity={c.severity_label} />
                    </td>
                    <td className="px-4 py-2">
                      <ScoreChip
                        score={c.final_score}
                        severity={c.severity_label}
                      />
                    </td>
                    <td className="px-4 py-2 tabular-nums">
                      {c.affected_machines}
                    </td>
                    <td
                      className="max-w-md truncate px-4 py-2 text-slate-600"
                      title={c.description}
                    >
                      {c.description}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
