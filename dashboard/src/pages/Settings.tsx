import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { ApiKeys } from "../components/ApiKeys";
import { MfaSetup } from "../components/Mfa";
import {
  EmptyState,
  ErrorBox,
  Modal,
  PageHeader,
  Spinner,
} from "../components/ui";
import { api } from "../lib/api";
import { CONTACT_EMAIL } from "../lib/config";
import { auditLabel } from "../lib/format";
import type { Invite, Member, Role } from "../lib/types";

const ROLES: Role[] = ["viewer", "analyst", "admin"];
const ROLE_HELP: Record<Role, string> = {
  viewer: "can look but not change anything",
  analyst: "can also change finding status",
  admin: "can also manage machines, people and settings",
};
type Tab = "team" | "org" | "keys" | "audit" | "security";

export function Settings() {
  const { org } = useAuth();
  const isAdmin = org?.role === "admin";
  const [tab, setTab] = useState<Tab>("team");
  const tabs: { id: Tab; label: string; show: boolean }[] = [
    { id: "team", label: "Team", show: true },
    { id: "org", label: "Organization", show: true },
    { id: "keys", label: "API keys", show: isAdmin },
    { id: "audit", label: "Audit log", show: isAdmin },
    { id: "security", label: "My security", show: true },
  ];
  return (
    <div className="max-w-4xl">
      <PageHeader title="Settings" subtitle={org?.name} />
      <div
        role="tablist"
        aria-label="Settings sections"
        className="mb-5 flex gap-1 border-b border-slate-200"
      >
        {tabs
          .filter((t) => t.show)
          .map((t) => (
            <button
              key={t.id}
              role="tab"
              aria-selected={tab === t.id}
              className={`-mb-px border-b-2 px-3 py-2 text-sm font-medium ${tab === t.id ? "border-sky-600 text-sky-800" : "border-transparent text-slate-600 hover:text-slate-900"}`}
              onClick={() => setTab(t.id)}
            >
              {t.label}
            </button>
          ))}
      </div>
      {tab === "team" && <TeamTab isAdmin={isAdmin} />}
      {tab === "org" && <OrgTab isAdmin={isAdmin} />}
      {tab === "keys" && isAdmin && <ApiKeys />}
      {tab === "audit" && isAdmin && <AuditTab />}
      {tab === "security" && <SecurityTab />}
    </div>
  );
}

// ------------------------------------------------------------------ team

function TeamTab({ isAdmin }: { isAdmin: boolean }) {
  const { org, refreshMe } = useAuth();
  const qc = useQueryClient();
  const members = useQuery({
    queryKey: ["members", org?.id],
    queryFn: api.members,
  });
  const invites = useQuery({
    queryKey: ["invites", org?.id],
    queryFn: api.invites,
    enabled: isAdmin,
  });
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("analyst");
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["members"] });
    void qc.invalidateQueries({ queryKey: ["invites"] });
    void qc.invalidateQueries({ queryKey: ["org"] });
  };
  const fail = (e: unknown) =>
    setError(e instanceof Error ? e.message : "Something went wrong");

  const invite = useMutation({
    mutationFn: () => api.invite(email.trim(), role),
    onSuccess: (inv: Invite) => {
      setNotice(
        inv.email_sent
          ? `Invitation e-mailed to ${inv.email}.`
          : `Invitation saved for ${inv.email}. E-mail delivery is not set up, so tell them to open ${window.location.origin} and sign up or sign in with that address; the invitation will be waiting.`,
      );
      setError(null);
      setEmail("");
      refresh();
    },
    onError: fail,
  });
  const changeRole = useMutation({
    mutationFn: (v: { id: string; role: Role }) => api.setRole(v.id, v.role),
    onSuccess: refresh,
    onError: fail,
  });
  const remove = useMutation({
    mutationFn: (m: Member) => api.removeMember(m.user_id),
    onSuccess: async (_d, m) => {
      refresh();
      if (m.is_you) await refreshMe(); // you left: the org list changes
    },
    onError: fail,
  });
  const revoke = useMutation({
    mutationFn: (id: string) => api.revokeInvite(id),
    onSuccess: refresh,
    onError: fail,
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    setNotice(null);
    setError(null);
    invite.mutate();
  }

  if (members.isLoading) return <Spinner />;
  if (members.error)
    return (
      <ErrorBox error={members.error} onRetry={() => void members.refetch()} />
    );

  return (
    <div className="space-y-6">
      {error && (
        <p role="alert" className="rounded bg-red-50 p-2 text-sm text-red-800">
          {error}
        </p>
      )}
      {notice && (
        <p
          role="status"
          className="rounded bg-emerald-50 p-2 text-sm text-emerald-900"
        >
          {notice}
        </p>
      )}
      <section className="card overflow-x-auto" aria-labelledby="members-h">
        <h2 id="members-h" className="px-4 pt-4 text-base font-semibold">
          People ({members.data?.length ?? 0})
        </h2>
        <table className="mt-2 w-full text-left text-sm">
          <thead className="bg-slate-50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-4 py-2">Email</th>
              <th className="px-4 py-2">Role</th>
              <th className="px-4 py-2">Joined</th>
              <th className="px-4 py-2" />
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {members.data?.map((m) => (
              <tr key={m.user_id}>
                <td className="px-4 py-2">
                  {m.email ?? <span className="text-slate-400">(unknown)</span>}
                  {m.is_you && (
                    <span className="ml-2 rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-600">
                      you
                    </span>
                  )}
                </td>
                <td className="px-4 py-2">
                  {isAdmin ? (
                    <select
                      aria-label={`Role for ${m.email ?? m.user_id}`}
                      className="input py-1"
                      value={m.role}
                      disabled={changeRole.isPending}
                      onChange={(e) =>
                        changeRole.mutate({
                          id: m.user_id,
                          role: e.target.value as Role,
                        })
                      }
                    >
                      {ROLES.map((r) => (
                        <option key={r} value={r}>
                          {r}
                        </option>
                      ))}
                    </select>
                  ) : (
                    m.role
                  )}
                </td>
                <td className="px-4 py-2 text-slate-600">
                  {new Date(m.joined_at).toLocaleDateString()}
                </td>
                <td className="px-4 py-2 text-right">
                  {(isAdmin || m.is_you) && (
                    <button
                      className="text-sm text-red-700 hover:underline"
                      onClick={() => {
                        const q = m.is_you
                          ? "Leave this organization?"
                          : `Remove ${m.email ?? "this person"} from the organization?`;
                        if (window.confirm(q)) remove.mutate(m);
                      }}
                    >
                      {m.is_you ? "Leave" : "Remove"}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      {isAdmin && (
        <section className="card p-4" aria-labelledby="invite-h">
          <h2 id="invite-h" className="text-base font-semibold">
            Invite someone
          </h2>
          <form
            onSubmit={submit}
            className="mt-3 flex flex-wrap items-end gap-3"
          >
            <div className="min-w-[14rem] flex-1">
              <label htmlFor="inv-email" className="label">
                Email
              </label>
              <input
                id="inv-email"
                type="email"
                required
                className="input"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="inv-role" className="label">
                Role
              </label>
              <select
                id="inv-role"
                className="input"
                value={role}
                onChange={(e) => setRole(e.target.value as Role)}
              >
                {ROLES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
            <button
              className="btn-primary"
              disabled={invite.isPending || !email.trim()}
            >
              {invite.isPending ? "Sending…" : "Send invitation"}
            </button>
          </form>
          <p className="mt-2 text-xs text-slate-500">
            Viewer {ROLE_HELP.viewer}; analyst {ROLE_HELP.analyst}; admin{" "}
            {ROLE_HELP.admin}. Invitations last 14 days.
          </p>
          {invites.data && invites.data.length > 0 && (
            <ul
              className="mt-4 divide-y divide-slate-100 text-sm"
              aria-label="Pending invitations"
            >
              {invites.data.map((i) => (
                <li
                  key={i.id}
                  className="flex items-center justify-between py-2"
                >
                  <span>
                    {i.email}{" "}
                    <span className="text-slate-500">
                      as {i.role}, expires{" "}
                      {new Date(i.expires_at).toLocaleDateString()}
                    </span>
                  </span>
                  <button
                    className="text-red-700 hover:underline"
                    onClick={() => revoke.mutate(i.id)}
                  >
                    Revoke
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}
    </div>
  );
}

// ------------------------------------------------------------------ organization

function OrgTab({ isAdmin }: { isAdmin: boolean }) {
  const { org, refreshMe } = useAuth();
  const qc = useQueryClient();
  const detail = useQuery({ queryKey: ["org", org?.id], queryFn: api.org });
  const [name, setName] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [showDelete, setShowDelete] = useState(false);

  const save = useMutation({
    mutationFn: (b: { name?: string; weekly_digest?: boolean }) =>
      api.updateOrg(b),
    onSuccess: async () => {
      setError(null);
      setSaved(true);
      setName(null);
      await qc.invalidateQueries({ queryKey: ["org"] });
      await refreshMe();
    },
    onError: (e) => setError(e instanceof Error ? e.message : "Could not save"),
  });

  async function exportData() {
    try {
      const data = await api.exportOrg();
      const blob = new Blob([JSON.stringify(data, null, 2)], {
        type: "application/json",
      });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `vras-export-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Export failed");
    }
  }

  if (detail.isLoading) return <Spinner />;
  if (detail.error || !detail.data)
    return (
      <ErrorBox error={detail.error} onRetry={() => void detail.refetch()} />
    );
  const d = detail.data;
  const pct = Math.min(100, Math.round((d.machine_count / d.max_agents) * 100));

  return (
    <div className="space-y-6">
      {error && (
        <p role="alert" className="rounded bg-red-50 p-2 text-sm text-red-800">
          {error}
        </p>
      )}
      {saved && (
        <p
          role="status"
          className="rounded bg-emerald-50 p-2 text-sm text-emerald-900"
        >
          Saved.
        </p>
      )}
      <section className="card p-4" aria-labelledby="org-h">
        <h2 id="org-h" className="text-base font-semibold">
          Organization
        </h2>
        <form
          className="mt-3 flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            setSaved(false);
            if (name !== null) save.mutate({ name });
          }}
        >
          <div className="min-w-[14rem] flex-1">
            <label htmlFor="org-name" className="label">
              Name
            </label>
            <input
              id="org-name"
              className="input"
              maxLength={255}
              disabled={!isAdmin}
              value={name ?? d.name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          {isAdmin && (
            <button
              className="btn-primary"
              disabled={save.isPending || name === null || !name.trim()}
            >
              Save name
            </button>
          )}
        </form>
        <label className="mt-4 flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={d.weekly_digest}
            disabled={!isAdmin || save.isPending}
            onChange={(e) => {
              setSaved(false);
              save.mutate({ weekly_digest: e.target.checked });
            }}
          />
          E-mail admins a weekly summary every Monday
        </label>
      </section>

      <section className="card p-4" aria-labelledby="plan-h">
        <h2 id="plan-h" className="text-base font-semibold">
          Plan and usage
        </h2>
        <p className="mt-2 text-sm">
          <span className="rounded bg-slate-100 px-2 py-0.5 font-medium capitalize">
            {d.plan}
          </span>{" "}
          plan · {d.machine_count} of {d.max_agents} machines · {d.member_count}{" "}
          people
        </p>
        <div
          className="mt-2 h-2 w-full max-w-sm rounded bg-slate-100"
          aria-hidden
        >
          <div
            className={`h-2 rounded ${pct >= 90 ? "bg-red-500" : "bg-sky-500"}`}
            style={{ width: `${pct}%` }}
          />
        </div>
        <p className="mt-2 text-sm text-slate-600">
          Need more machines? See{" "}
          <Link className="text-sky-700 hover:underline" to="/subscription">
            Subscription
          </Link>
          , or{" "}
          {CONTACT_EMAIL ? (
            <a
              className="text-sky-700 hover:underline"
              href={`mailto:${CONTACT_EMAIL}?subject=VRAS plan for ${encodeURIComponent(d.name)}`}
            >
              Contact us
            </a>
          ) : (
            "Contact the VRAS owner."
          )}
        </p>
      </section>

      {isAdmin && (
        <section className="card border-red-200 p-4" aria-labelledby="danger-h">
          <h2 id="danger-h" className="text-base font-semibold text-red-800">
            Your data
          </h2>
          <p className="mt-2 text-sm text-slate-600">
            Download everything VRAS holds about this organization (machines,
            findings, people) as a JSON file.
          </p>
          <button
            className="btn-secondary mt-2"
            onClick={() => void exportData()}
          >
            Download my data
          </button>
          <p className="mt-5 text-sm text-slate-600">
            Deleting the organization removes all machines, findings,
            invitations and history for everyone. It cannot be undone.
          </p>
          <button
            className="btn-danger mt-2"
            onClick={() => setShowDelete(true)}
          >
            Delete this organization…
          </button>
        </section>
      )}
      {showDelete && (
        <DeleteOrg
          name={d.name}
          onClose={() => setShowDelete(false)}
          onDeleted={async () => {
            setShowDelete(false);
            await refreshMe(); // no organization left: the app returns to the "set up your organization" screen
          }}
        />
      )}
    </div>
  );
}

function DeleteOrg({
  name,
  onClose,
  onDeleted,
}: {
  name: string;
  onClose: () => void;
  onDeleted: () => Promise<void>;
}) {
  const [typed, setTyped] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function go(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await api.deleteOrg(typed);
      await onDeleted();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
      setBusy(false);
    }
  }
  return (
    <Modal title="Delete organization" onClose={onClose}>
      <form onSubmit={go} className="space-y-3">
        <p className="text-sm">
          This permanently deletes <b>{name}</b> and everything in it. Download
          your data first if you need it. Type the organization name to confirm.
        </p>
        <input
          aria-label="Organization name"
          className="input"
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          autoFocus
        />
        {error && (
          <p
            role="alert"
            className="rounded bg-red-50 p-2 text-sm text-red-800"
          >
            {error}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button
            className="btn-danger"
            disabled={busy || typed.trim() !== name}
          >
            {busy ? "Deleting…" : "Delete forever"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

// ------------------------------------------------------------------ audit

function AuditTab() {
  const { org } = useAuth();
  const [before, setBefore] = useState<number[]>([]); // stack of page cursors
  const cursor = before[before.length - 1];
  const q = useQuery({
    queryKey: ["audit", org?.id, cursor],
    queryFn: () => api.audit(cursor),
  });
  if (q.isLoading) return <Spinner />;
  if (q.error || !q.data)
    return <ErrorBox error={q.error} onRetry={() => void q.refetch()} />;
  if (q.data.items.length === 0)
    return <EmptyState title="Nothing recorded yet" />;
  return (
    <section className="card overflow-x-auto" aria-label="Audit log">
      <table className="w-full text-left text-sm">
        <thead className="bg-slate-50 text-xs uppercase text-slate-500">
          <tr>
            <th className="px-4 py-2">When</th>
            <th className="px-4 py-2">Who</th>
            <th className="px-4 py-2">What</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {q.data.items.map((e) => (
            <tr key={e.id}>
              <td className="whitespace-nowrap px-4 py-2 text-slate-600">
                {new Date(e.created_at).toLocaleString()}
              </td>
              <td className="px-4 py-2">
                {e.actor_email ?? (
                  <span className="text-slate-400">system</span>
                )}
              </td>
              <td className="px-4 py-2">{auditLabel(e)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="flex justify-between border-t border-slate-100 px-4 py-2 text-sm">
        <button
          className="text-sky-700 hover:underline disabled:text-slate-400"
          disabled={before.length === 0}
          onClick={() => setBefore(before.slice(0, -1))}
        >
          ← Newer
        </button>
        <button
          className="text-sky-700 hover:underline disabled:text-slate-400"
          disabled={q.data.next_before === null}
          onClick={() =>
            q.data.next_before !== null &&
            setBefore([...before, q.data.next_before])
          }
        >
          Older →
        </button>
      </div>
    </section>
  );
}

// ------------------------------------------------------------------ security

function SecurityTab() {
  return (
    <div className="space-y-6">
      <section className="card p-4">
        <h2 className="text-base font-semibold">Password</h2>
        <p className="mt-1 text-sm text-slate-600">
          Choose a new password for your account.
        </p>
        <Link to="/reset-password" className="btn-secondary mt-3 inline-block">
          Change password
        </Link>
      </section>
      <MfaSetup />
    </div>
  );
}
