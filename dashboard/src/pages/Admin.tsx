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
import type { AdminOrg, AdminPartner } from "../lib/types";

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

  const detach = useMutation({
    mutationFn: (v: { partnerId: string; orgId: string }) =>
      api.adminDetachClient(v.partnerId, v.orgId),
    onSuccess: () => {
      setError(null);
      void qc.invalidateQueries({ queryKey: ["admin-orgs"] });
      void qc.invalidateQueries({ queryKey: ["admin-partners"] });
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
                <th className="px-3 py-2">Partner</th>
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
                  onDetach={(partnerId) =>
                    detach.mutate({ partnerId, orgId: o.id })
                  }
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
      <PartnersSection orgs={orgs.data} />
    </div>
  );
}

/** MSP partners: create one, set its shared machine pool, attach an existing organization. */
/** Two organizations may share a name, so the pickers also show who runs it and a short id. */
function orgLabel(o: { id: string; name: string; admin_emails: string[] }) {
  const who = o.admin_emails[0] ? ` · ${o.admin_emails[0]}` : "";
  return `${o.name}${who} · #${o.id.slice(0, 4)}`;
}

function PartnersSection({ orgs }: { orgs: AdminOrg[] }) {
  const qc = useQueryClient();
  const partners = useQuery({
    queryKey: ["admin-partners"],
    queryFn: api.adminPartners,
    retry: false,
  });
  const [name, setName] = useState("");
  const [pool, setPool] = useState("25");
  const [email, setEmail] = useState("");
  const [error, setError] = useState<string | null>(null);
  const refresh = () => {
    setError(null);
    void qc.invalidateQueries({ queryKey: ["admin-partners"] });
    void qc.invalidateQueries({ queryKey: ["admin-orgs"] });
  };
  const fail = (e: unknown) =>
    setError(e instanceof Error ? e.message : "Failed");
  const create = useMutation({
    mutationFn: () =>
      api.adminCreatePartner({
        name: name.trim(),
        machine_pool: Number(pool),
        admin_email: email.trim(),
      }),
    onSuccess: () => {
      setName("");
      setEmail("");
      refresh();
    },
    onError: fail,
  });
  const update = useMutation({
    mutationFn: (v: { id: string; machine_pool: number }) =>
      api.adminUpdatePartner(v.id, { machine_pool: v.machine_pool }),
    onSuccess: refresh,
    onError: fail,
  });
  const attach = useMutation({
    mutationFn: (v: { id: string; orgId: string }) =>
      api.adminAttachClient(v.id, v.orgId),
    onSuccess: refresh,
    onError: fail,
  });
  const free = orgs.filter((o) => !o.partner_id);

  return (
    <section className="mt-10" aria-label="MSP partners">
      <h2 className="text-lg font-semibold">MSP partners</h2>
      <p className="mt-1 text-sm text-slate-600">
        A partner looks after several client organizations from one account. Its
        clients share one machine pool, which you set here. Billing for those
        clients is arranged with the partner outside VRAS.
      </p>
      {error && (
        <p
          role="alert"
          className="mt-3 rounded bg-red-50 p-2 text-sm text-red-800"
        >
          {error}
        </p>
      )}
      <form
        className="card mt-3 flex flex-wrap items-end gap-3 p-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (name.trim() && email.trim()) create.mutate();
        }}
      >
        <div className="min-w-48 flex-1">
          <label htmlFor="partner-name" className="label">
            Partner name
          </label>
          <input
            id="partner-name"
            className="input"
            value={name}
            maxLength={80}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div className="w-28">
          <label htmlFor="partner-pool" className="label">
            Machine pool
          </label>
          <input
            id="partner-pool"
            type="number"
            min={0}
            className="input"
            value={pool}
            onChange={(e) => setPool(e.target.value)}
          />
        </div>
        <div className="min-w-56 flex-1">
          <label htmlFor="partner-admin" className="label">
            First admin (existing account e-mail)
          </label>
          <input
            id="partner-admin"
            type="email"
            className="input"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        </div>
        <button
          className="btn-primary"
          disabled={!name.trim() || !email.trim() || create.isPending}
        >
          Create partner
        </button>
      </form>
      {partners.isLoading ? (
        <Spinner />
      ) : partners.error || !partners.data ? (
        <div className="mt-3">
          <ErrorBox error={partners.error} />
        </div>
      ) : partners.data.length === 0 ? (
        <div className="mt-3">
          <EmptyState title="No partners yet" />
        </div>
      ) : (
        <div className="card mt-3 overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 text-xs uppercase text-slate-500">
              <tr>
                <th className="px-3 py-2">Partner</th>
                <th className="px-3 py-2">Admins</th>
                <th className="px-3 py-2 text-right">Clients</th>
                <th className="px-3 py-2 text-right">Staff</th>
                <th className="px-3 py-2">Machines / pool</th>
                <th className="px-3 py-2">Attach an organization</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {partners.data.map((p) => (
                <PartnerRow
                  key={p.id}
                  p={p}
                  free={free}
                  busy={update.isPending || attach.isPending}
                  onPool={(n) => update.mutate({ id: p.id, machine_pool: n })}
                  onAttach={(orgId) => attach.mutate({ id: p.id, orgId })}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function PartnerRow({
  p,
  free,
  busy,
  onPool,
  onAttach,
}: {
  p: AdminPartner;
  free: AdminOrg[];
  busy: boolean;
  onPool: (n: number) => void;
  onAttach: (orgId: string) => void;
}) {
  const [pool, setPool] = useState(String(p.machine_pool));
  const [pick, setPick] = useState("");
  return (
    <tr>
      <td className="px-3 py-2 font-medium">{p.name}</td>
      <td className="px-3 py-2 text-slate-600">
        {p.admin_emails.join(", ") || "-"}
      </td>
      <td className="px-3 py-2 text-right tabular-nums">{p.client_count}</td>
      <td className="px-3 py-2 text-right tabular-nums">{p.staff_count}</td>
      <td className="px-3 py-2">
        <span className="tabular-nums">{p.machines_used} / </span>
        <input
          aria-label={`Machine pool for ${p.name}`}
          type="number"
          min={0}
          className="input inline-block w-24 py-1"
          value={pool}
          disabled={busy}
          onChange={(e) => setPool(e.target.value)}
          onBlur={() => {
            const n = Number(pool);
            if (Number.isInteger(n) && n >= 0 && n !== p.machine_pool)
              onPool(n);
          }}
        />
      </td>
      <td className="px-3 py-2">
        <div className="flex gap-2">
          <select
            aria-label={`Organization to attach to ${p.name}`}
            className="input py-1"
            value={pick}
            onChange={(e) => setPick(e.target.value)}
          >
            <option value="">Choose…</option>
            {free.map((o) => (
              <option key={o.id} value={o.id}>
                {orgLabel(o)}
              </option>
            ))}
          </select>
          <button
            className="btn-secondary py-1"
            disabled={!pick || busy}
            onClick={() => {
              onAttach(pick);
              setPick("");
            }}
          >
            Attach
          </button>
        </div>
      </td>
    </tr>
  );
}

function OrgRow({
  o,
  busy,
  onChange,
  onDetach,
}: {
  o: AdminOrg;
  busy: boolean;
  onDetach: (partnerId: string) => void;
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
          since {new Date(o.created_at).toLocaleDateString()} · #
          {o.id.slice(0, 4)}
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
        {o.partner_name && o.partner_id ? (
          <>
            {o.partner_name}
            <button
              className="ml-2 text-red-700 hover:underline"
              disabled={busy}
              aria-label={`Detach ${o.name} from ${o.partner_name}`}
              onClick={() => {
                if (window.confirm(`Take ${o.name} out of ${o.partner_name}?`))
                  onDetach(o.partner_id as string);
              }}
            >
              Detach
            </button>
          </>
        ) : (
          <span className="text-slate-400">-</span>
        )}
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
