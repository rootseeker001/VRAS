import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useAuth } from "../auth/AuthProvider";
import { useGroups } from "../components/GroupSelect";
import {
  EmptyState,
  ErrorBox,
  Modal,
  PageHeader,
  Spinner,
} from "../components/ui";
import { api } from "../lib/api";
import { atLeast } from "../lib/format";
import type { Policy, PolicyInput } from "../lib/types";

function blank(): PolicyInput {
  return {
    name: "",
    is_active: true,
    scope: "security",
    auto_approve: false,
    reboot: false,
    max_attempts: 1,
    exclude: ["linux-image*", "kernel*"],
    soak_days: 2,
    min_success_pct: 90,
    rings: [],
  };
}

function toInput(p: Policy): PolicyInput {
  return {
    name: p.name,
    is_active: p.is_active,
    scope: p.scope,
    auto_approve: p.auto_approve,
    reboot: p.reboot,
    max_attempts: p.max_attempts,
    exclude: p.exclude,
    soak_days: p.soak_days,
    min_success_pct: p.min_success_pct,
    rings: p.rings.map((r) => r.group_id),
  };
}

function PolicyForm({
  initial,
  editing,
  onClose,
}: {
  initial: PolicyInput;
  editing: Policy | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const groups = useGroups();
  const [f, setF] = useState<PolicyInput>(initial);
  const [exclude, setExclude] = useState(initial.exclude.join(" "));
  const save = useMutation({
    mutationFn: () => {
      const body = {
        ...f,
        exclude: exclude
          .split(/[\s,]+/)
          .map((x) => x.trim())
          .filter(Boolean),
      };
      return editing
        ? api.updatePolicy(editing.id, body)
        : api.createPolicy(body);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["policies"] });
      onClose();
    },
  });
  const unused = (groups.data ?? []).filter((g) => !f.rings.includes(g.id));
  const nameOf = (id: string) =>
    groups.data?.find((g) => g.id === id)?.name ?? "(deleted group)";
  const move = (i: number, d: -1 | 1) =>
    setF((p) => {
      const r = [...p.rings];
      const j = i + d;
      if (j < 0 || j >= r.length) return p;
      [r[i], r[j]] = [r[j]!, r[i]!];
      return { ...p, rings: r };
    });
  const ok = f.name.trim() !== "" && f.rings.length > 0;
  return (
    <Modal
      title={editing ? "Change update policy" : "New update policy"}
      onClose={onClose}
    >
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          if (ok) save.mutate();
        }}
      >
        <div>
          <label htmlFor="pol-name" className="label">
            Name
          </label>
          <input
            id="pol-name"
            className="input"
            maxLength={60}
            placeholder="for example: Security patches"
            value={f.name}
            onChange={(e) => setF({ ...f, name: e.target.value })}
          />
        </div>
        <fieldset>
          <legend className="label">
            Rings (first ring gets updates first)
          </legend>
          {f.rings.length === 0 && (
            <p className="text-xs text-slate-500">
              Add at least one group. Machines get requests only if they are in
              a ring, have opted in to update-now, and have a waiting update.
            </p>
          )}
          <ol className="space-y-1">
            {f.rings.map((id, i) => (
              <li key={id} className="flex items-center gap-2 text-sm">
                <span className="w-14 text-slate-500">Ring {i + 1}</span>
                <span className="flex-1">{nameOf(id)}</span>
                <button
                  type="button"
                  className="btn-secondary"
                  aria-label={`Move ${nameOf(id)} earlier`}
                  disabled={i === 0}
                  onClick={() => move(i, -1)}
                >
                  ↑
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  aria-label={`Move ${nameOf(id)} later`}
                  disabled={i === f.rings.length - 1}
                  onClick={() => move(i, 1)}
                >
                  ↓
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  aria-label={`Remove ${nameOf(id)}`}
                  onClick={() =>
                    setF({ ...f, rings: f.rings.filter((x) => x !== id) })
                  }
                >
                  Remove
                </button>
              </li>
            ))}
          </ol>
          {f.rings.length < 5 && unused.length > 0 && (
            <select
              aria-label="Add a ring"
              className="input mt-2"
              value=""
              onChange={(e) =>
                e.target.value &&
                setF({ ...f, rings: [...f.rings, e.target.value] })
              }
            >
              <option value="">Add a group as the next ring…</option>
              {unused.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name} ({g.machine_count})
                </option>
              ))}
            </select>
          )}
          {groups.data?.length === 0 && (
            <p className="mt-1 text-xs text-amber-800">
              Create groups first (Groups page), for example Canary and Everyone
              else.
            </p>
          )}
        </fieldset>
        <fieldset>
          <legend className="label">Which updates</legend>
          <label className="mr-4 text-sm">
            <input
              type="radio"
              name="scope"
              className="mr-1"
              checked={f.scope === "security"}
              onChange={() => setF({ ...f, scope: "security" })}
            />
            Security updates only
          </label>
          <label className="text-sm">
            <input
              type="radio"
              name="scope"
              className="mr-1"
              checked={f.scope === "all"}
              onChange={() => setF({ ...f, scope: "all", auto_approve: false })}
            />
            All waiting updates
          </label>
        </fieldset>
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-1"
            checked={f.auto_approve}
            disabled={f.scope !== "security"}
            onChange={(e) => setF({ ...f, auto_approve: e.target.checked })}
          />
          <span>
            Approve requests automatically
            <span className="block text-xs text-slate-500">
              Only for security updates. With two or more admins a second admin
              has to confirm it, and again after every change. Without it, each
              request waits on the Jobs page for an admin.
            </span>
          </span>
        </label>
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-1"
            checked={f.reboot}
            onChange={(e) => setF({ ...f, reboot: e.target.checked })}
          />
          <span>
            Restart afterwards if the update needs it
            <span className="block text-xs text-slate-500">
              Only machines whose owner allowed restarts; they follow their
              maintenance window.
            </span>
          </span>
        </label>
        <div className="flex flex-wrap gap-3">
          <div>
            <label htmlFor="pol-soak" className="label">
              Wait after each ring (days)
            </label>
            <input
              id="pol-soak"
              type="number"
              min={0}
              max={30}
              className="input w-24"
              value={f.soak_days}
              onChange={(e) =>
                setF({ ...f, soak_days: Number(e.target.value) })
              }
            />
          </div>
          <div>
            <label htmlFor="pol-pct" className="label">
              Machines that must succeed
            </label>
            <select
              id="pol-pct"
              className="input"
              value={f.min_success_pct}
              onChange={(e) =>
                setF({ ...f, min_success_pct: Number(e.target.value) })
              }
            >
              {[100, 90, 80, 70, 50].map((n) => (
                <option key={n} value={n}>
                  {n}%
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="pol-tries" className="label">
              Temporary failures
            </label>
            <select
              id="pol-tries"
              className="input"
              value={f.max_attempts}
              onChange={(e) =>
                setF({ ...f, max_attempts: Number(e.target.value) })
              }
            >
              <option value={1}>try once</option>
              <option value={2}>up to 2 times</option>
              <option value={3}>up to 3 times</option>
            </select>
          </div>
        </div>
        <div>
          <label htmlFor="pol-exclude" className="label">
            Never touch these packages
          </label>
          <input
            id="pol-exclude"
            className="input"
            value={exclude}
            onChange={(e) => setExclude(e.target.value)}
          />
          <p className="mt-1 text-xs text-slate-500">
            Names separated by spaces; end with * to match a prefix (for example
            linux-image*).
          </p>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={f.is_active}
            onChange={(e) => setF({ ...f, is_active: e.target.checked })}
          />
          In use (untick to pause the policy)
        </label>
        {save.error && <ErrorBox error={save.error} />}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>
            Back
          </button>
          <button className="btn-primary" disabled={!ok || save.isPending}>
            {save.isPending ? "Saving…" : "Save"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function StatusPanel({ policy }: { policy: Policy }) {
  const { org } = useAuth();
  const q = useQuery({
    queryKey: ["policies", org?.id, policy.id, "status"],
    queryFn: () => api.policyStatus(policy.id),
    retry: false,
  });
  if (q.isLoading) return <Spinner />;
  if (q.error) return <ErrorBox error={q.error} />;
  const s = q.data!;
  return (
    <div className="mt-3 space-y-3 text-sm">
      {!s.jobs_configured && (
        <p className="text-amber-800">
          Update-now is not switched on for this server, so no requests are
          made.
        </p>
      )}
      <table className="w-full text-left text-xs">
        <thead className="text-slate-500">
          <tr>
            <th className="py-1">Ring</th>
            <th>Machines (ready)</th>
            <th>Updates to ask for</th>
            <th>Open now</th>
            <th>Held back</th>
            <th>30 days: done / failed / running</th>
          </tr>
        </thead>
        <tbody>
          {s.rings.map((r) => (
            <tr key={r.position} className="border-t border-slate-100">
              <td className="py-1">
                {r.position}. {r.group_name}
              </td>
              <td>
                {r.machines} ({r.ready})
              </td>
              <td>{r.updates_waiting}</td>
              <td>{r.open}</td>
              <td>{r.held}</td>
              <td>
                {r.succeeded} / {r.failed} / {r.in_progress}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {s.held.length > 0 && (
        <div>
          <div className="font-medium">Held back</div>
          <ul className="text-xs text-slate-700">
            {s.held.map((h) => (
              <li key={`${h.ring}-${h.name}-${h.version}`}>
                Ring {h.ring}: <strong>{h.name}</strong> {h.version} —{" "}
                {h.state === "paused" ? "paused" : h.state}: {h.detail}
              </li>
            ))}
          </ul>
        </div>
      )}
      <p className="text-xs text-slate-500">
        &ldquo;Ready&rdquo; machines are active, opted in and seen in the last 2
        days. A policy asks for each update version at most once per machine.
      </p>
    </div>
  );
}

export function Policies() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const isAdmin = atLeast(org?.role, "admin");
  const [form, setForm] = useState<{
    initial: PolicyInput;
    editing: Policy | null;
  } | null>(null);
  const [remove, setRemove] = useState<Policy | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const q = useQuery({
    queryKey: ["policies", org?.id],
    queryFn: api.policies,
  });
  const refresh = () => void qc.invalidateQueries({ queryKey: ["policies"] });
  const del = useMutation({
    mutationFn: (id: string) => api.deletePolicy(id),
    onSuccess: () => {
      setRemove(null);
      refresh();
    },
  });
  const confirm = useMutation({
    mutationFn: (id: string) => api.confirmPolicy(id),
    onSuccess: refresh,
  });
  const pause = useMutation({
    mutationFn: (p: Policy) =>
      api.updatePolicy(p.id, { ...toInput(p), is_active: !p.is_active }),
    onSuccess: refresh,
  });
  return (
    <>
      <PageHeader
        title="Update policies"
        subtitle="Let VRAS ask for updates on its own, one ring of machines at a time."
      />
      <p className="mb-4 text-sm text-slate-600">
        A policy covers up to five rings (groups of machines). Ring 1 gets a
        waiting update first. The next ring only gets that exact update after
        the previous ring has installed it on enough machines, and after the
        wait you chose. Requests are ordinary update-now requests: they follow
        maintenance windows, machine opt-in and restart permission, and show on
        the Jobs page. A policy asks for each update version at most once per
        machine. Machines need agent 0.8.0 or newer if a maintenance window
        applies.
      </p>
      {isAdmin && (
        <div className="mb-4">
          <button
            className="btn-primary"
            onClick={() => setForm({ initial: blank(), editing: null })}
          >
            New policy
          </button>
        </div>
      )}
      {confirm.error && (
        <div className="mb-3">
          <ErrorBox error={confirm.error} />
        </div>
      )}
      {q.isLoading ? (
        <Spinner />
      ) : q.error ? (
        <ErrorBox error={q.error} onRetry={() => void q.refetch()} />
      ) : q.data && q.data.length === 0 ? (
        <EmptyState title="No update policies">
          Without one, updates are only requested by hand in Machines, Details.
        </EmptyState>
      ) : (
        <ul className="card divide-y divide-slate-100">
          {q.data?.map((p) => (
            <li key={p.id} className="p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-medium">{p.name}</span>
                    {!p.is_active && (
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-700">
                        paused
                      </span>
                    )}
                    {p.auto_approve_active && (
                      <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-xs text-emerald-900">
                        approves by itself
                      </span>
                    )}
                    {p.needs_confirmation && (
                      <span className="rounded bg-amber-100 px-1.5 py-0.5 text-xs text-amber-900">
                        waiting for a second admin to confirm
                      </span>
                    )}
                  </div>
                  <div className="text-sm text-slate-700">
                    {p.scope === "security"
                      ? "Security updates"
                      : "All waiting updates"}
                    {": "}
                    {p.rings.map((r) => r.group_name).join(" → ")}
                  </div>
                  <div className="text-xs text-slate-500">
                    Wait {p.soak_days} day(s) and {p.min_success_pct}% success
                    between rings
                    {p.reboot && " · restarts if needed"}
                    {p.max_attempts > 1 && ` · up to ${p.max_attempts} tries`}
                    {p.exclude.length > 0 &&
                      ` · never: ${p.exclude.join(", ")}`}
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    className="btn-secondary"
                    onClick={() => setOpen(open === p.id ? null : p.id)}
                  >
                    {open === p.id ? "Hide status" : "Status"}
                  </button>
                  {p.can_confirm && (
                    <button
                      className="btn-primary"
                      disabled={confirm.isPending}
                      onClick={() => confirm.mutate(p.id)}
                    >
                      Confirm automatic approval
                    </button>
                  )}
                  {isAdmin && (
                    <>
                      <button
                        className="btn-secondary"
                        disabled={pause.isPending}
                        onClick={() => pause.mutate(p)}
                      >
                        {p.is_active ? "Pause" : "Resume"}
                      </button>
                      <button
                        className="btn-secondary"
                        onClick={() =>
                          setForm({ initial: toInput(p), editing: p })
                        }
                      >
                        Change
                      </button>
                      <button
                        className="btn-secondary"
                        onClick={() => setRemove(p)}
                      >
                        Delete
                      </button>
                    </>
                  )}
                </div>
              </div>
              {open === p.id && <StatusPanel policy={p} />}
            </li>
          ))}
        </ul>
      )}
      {form && (
        <PolicyForm
          initial={form.initial}
          editing={form.editing}
          onClose={() => setForm(null)}
        />
      )}
      {remove && (
        <Modal
          title="Delete this policy?"
          onClose={() => {
            setRemove(null);
            del.reset();
          }}
        >
          <p className="text-sm text-slate-700">
            Delete <strong>{remove.name}</strong>? It stops asking for updates.
            Requests it already made stay on the Jobs page.
          </p>
          {del.error && (
            <div className="mt-3">
              <ErrorBox error={del.error} />
            </div>
          )}
          <div className="mt-5 flex justify-end gap-2">
            <button className="btn-secondary" onClick={() => setRemove(null)}>
              Back
            </button>
            <button
              className="btn-primary"
              disabled={del.isPending}
              onClick={() => del.mutate(remove.id)}
            >
              {del.isPending ? "Deleting…" : "Delete policy"}
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}
