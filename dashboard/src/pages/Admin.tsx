import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Navigate } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import {
  EmptyState,
  ErrorBox,
  PageHeader,
  Spinner,
  StatCard,
} from "../components/ui";
import { api } from "../lib/api";
import { timeAgo } from "../lib/format";
import type { AdminOrg } from "../lib/types";

const PLANS = ["free", "pro", "enterprise"];

/** Owner console: every organization on the platform. The API answers 404 to anyone who is not an owner. */
export function Admin() {
  const { me } = useAuth();
  const qc = useQueryClient();
  const stats = useQuery({
    queryKey: ["admin-stats"],
    queryFn: api.adminStats,
    retry: false,
    enabled: Boolean(me?.is_platform_admin),
  });
  const orgs = useQuery({
    queryKey: ["admin-orgs"],
    queryFn: api.adminOrgs,
    retry: false,
    enabled: Boolean(me?.is_platform_admin),
  });
  const [search, setSearch] = useState("");
  const [error, setError] = useState<string | null>(null);
  const update = useMutation({
    mutationFn: (v: {
      id: string;
      b: { plan?: string; max_agents?: number; suspended?: boolean };
    }) => api.adminUpdateOrg(v.id, v.b),
    onSuccess: () => {
      setError(null);
      void qc.invalidateQueries({ queryKey: ["admin-orgs"] });
      void qc.invalidateQueries({ queryKey: ["admin-stats"] });
    },
    onError: (e) => setError(e instanceof Error ? e.message : "Update failed"),
  });

  if (me && !me.is_platform_admin) return <Navigate to="/" replace />;
  if (orgs.isLoading || stats.isLoading) return <Spinner />;
  if (orgs.error || !orgs.data)
    return <ErrorBox error={orgs.error} onRetry={() => void orgs.refetch()} />;
  const term = search.trim().toLowerCase();
  const shown = orgs.data.filter(
    (o) =>
      !term ||
      o.name.toLowerCase().includes(term) ||
      o.admin_emails.some((e) => e.includes(term)),
  );
  const s = stats.data;

  return (
    <div>
      <PageHeader
        title="Owner console"
        subtitle="All organizations on this VRAS installation"
      />
      {s && (
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
          <StatCard
            label="Organizations"
            value={s.orgs}
            hint={`${s.orgs_last_7_days} new in 7 days`}
          />
          <StatCard label="People" value={s.users} />
          <StatCard label="Machines" value={s.machines} />
          <StatCard
            label="Critical"
            value={s.open_critical}
            tone="CRITICAL"
            hint="open, all clients"
          />
          <StatCard label="Suspended" value={s.suspended_orgs} />
        </div>
      )}
      <div className="mt-6 flex items-center gap-3">
        <label htmlFor="admin-search" className="label mb-0">
          Search
        </label>
        <input
          id="admin-search"
          className="input max-w-xs"
          placeholder="Name or admin e-mail"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>
      {error && (
        <p
          role="alert"
          className="mt-3 rounded bg-red-50 p-2 text-sm text-red-800"
        >
          {error}
        </p>
      )}
      {shown.length === 0 ? (
        <div className="mt-4">
          <EmptyState title="No organizations match" />
        </div>
      ) : (
        <div className="card mt-4 overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 text-xs uppercase text-slate-500">
              <tr>
                <th className="px-3 py-2">Organization</th>
                <th className="px-3 py-2">Admins</th>
                <th className="px-3 py-2">Plan</th>
                <th className="px-3 py-2">Billing</th>
                <th className="px-3 py-2">Machines / limit</th>
                <th className="px-3 py-2 text-right">People</th>
                <th className="px-3 py-2 text-right">Critical</th>
                <th className="px-3 py-2">Last report</th>
                <th className="px-3 py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {shown.map((o) => (
                <OrgRow
                  key={o.id}
                  o={o}
                  busy={update.isPending}
                  onChange={(b) => update.mutate({ id: o.id, b })}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

function OrgRow({
  o,
  busy,
  onChange,
}: {
  o: AdminOrg;
  busy: boolean;
  onChange: (b: {
    plan?: string;
    max_agents?: number;
    suspended?: boolean;
  }) => void;
}) {
  const [limit, setLimit] = useState(String(o.max_agents));
  return (
    <tr className={o.suspended ? "bg-red-50/50" : undefined}>
      <td className="px-3 py-2 font-medium">
        {o.name}
        <div className="text-xs font-normal text-slate-500">
          since {new Date(o.created_at).toLocaleDateString()}
        </div>
      </td>
      <td className="px-3 py-2 text-slate-600">
        {o.admin_emails.join(", ") || "-"}
      </td>
      <td className="px-3 py-2">
        <select
          aria-label={`Plan for ${o.name}`}
          className="input py-1"
          value={o.plan}
          disabled={busy}
          onChange={(e) => onChange({ plan: e.target.value })}
        >
          {PLANS.map((p) => (
            <option key={p}>{p}</option>
          ))}
        </select>
      </td>
      <td className="px-3 py-2 text-xs">
        {o.billing_status ? (
          <span
            className={`rounded px-2 py-0.5 font-medium ${o.billing_status === "past_due" ? "bg-amber-100 text-amber-900" : o.billing_status === "active" || o.billing_status === "trialing" ? "bg-emerald-100 text-emerald-900" : "bg-slate-100 text-slate-700"}`}
          >
            {o.billing_status.replace("_", " ")}
          </span>
        ) : (
          <span className="text-slate-400">-</span>
        )}
      </td>
      <td className="px-3 py-2">
        <span className="tabular-nums">{o.machine_count} / </span>
        <input
          aria-label={`Machine limit for ${o.name}`}
          type="number"
          min={1}
          className="input inline-block w-20 py-1"
          value={limit}
          disabled={busy}
          onChange={(e) => setLimit(e.target.value)}
          onBlur={() => {
            const n = Number(limit);
            if (Number.isInteger(n) && n >= 1 && n !== o.max_agents)
              onChange({ max_agents: n });
            else setLimit(String(o.max_agents));
          }}
        />
      </td>
      <td className="px-3 py-2 text-right tabular-nums">{o.member_count}</td>
      <td className="px-3 py-2 text-right font-semibold tabular-nums text-red-700">
        {o.open_critical}
      </td>
      <td className="px-3 py-2 text-slate-600">{timeAgo(o.last_seen_at)}</td>
      <td className="px-3 py-2">
        <button
          className={
            o.suspended ? "btn-secondary" : "text-red-700 hover:underline"
          }
          disabled={busy}
          onClick={() => {
            if (
              o.suspended ||
              window.confirm(
                `Suspend ${o.name}? Their people and machines will be locked out until you reactivate them.`,
              )
            )
              onChange({ suspended: !o.suspended });
          }}
        >
          {o.suspended ? "Reactivate" : "Suspend"}
        </button>
      </td>
    </tr>
  );
}
