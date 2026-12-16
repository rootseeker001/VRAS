import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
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
import {
  MAX_SCRIPT_CHARS,
  SCRIPT_SHELL_LABEL,
  type DeployResult,
  type Script,
  type ScriptInput,
  type ScriptShell,
} from "../lib/types";

const blank = (): ScriptInput => ({
  name: "",
  shell: "bash",
  description: "",
  body: "",
});

const OS_OF: Record<ScriptShell, string> = {
  bash: "linux",
  powershell: "windows",
};

function ScriptForm({
  editing,
  onClose,
}: {
  editing: Script | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [f, setF] = useState<ScriptInput>(
    editing
      ? {
          name: editing.name,
          shell: editing.shell,
          description: editing.description,
          body: editing.body,
        }
      : blank(),
  );
  const changesText =
    editing !== null && (f.body !== editing.body || f.shell !== editing.shell);
  const ok = f.name.trim() !== "" && f.body.trim() !== "";
  const save = useMutation({
    mutationFn: () => {
      const body: ScriptInput = { ...f, name: f.name.trim() };
      return editing ? api.updateScript(editing.id, body) : api.addScript(body);
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["scripts"] });
      onClose();
    },
  });
  return (
    <Modal
      title={editing ? "Change this script" : "Add a script"}
      onClose={onClose}
    >
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          if (ok) save.mutate();
        }}
      >
        <p
          role="note"
          className="rounded bg-amber-50 p-2 text-xs text-amber-900"
        >
          Never put passwords, keys or tokens in a script. Its text is stored
          here and sent to the machines, and anyone who can approve scripts can
          read it. Scripts take no arguments and cannot ask questions.
        </p>
        <div>
          <label htmlFor="scr-name" className="label">
            Name
          </label>
          <input
            id="scr-name"
            className="input"
            maxLength={60}
            placeholder="for example: Clear old temp files"
            value={f.name}
            onChange={(e) => setF({ ...f, name: e.target.value })}
          />
        </div>
        <div>
          <label htmlFor="scr-shell" className="label">
            Runs on
          </label>
          <select
            id="scr-shell"
            className="input"
            value={f.shell}
            onChange={(e) =>
              setF({ ...f, shell: e.target.value as ScriptShell })
            }
          >
            {(Object.keys(SCRIPT_SHELL_LABEL) as ScriptShell[]).map((s) => (
              <option key={s} value={s}>
                {SCRIPT_SHELL_LABEL[s]}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="scr-desc" className="label">
            What it does (optional)
          </label>
          <input
            id="scr-desc"
            className="input"
            maxLength={200}
            value={f.description}
            onChange={(e) => setF({ ...f, description: e.target.value })}
          />
        </div>
        <div>
          <label htmlFor="scr-body" className="label">
            Script
          </label>
          <textarea
            id="scr-body"
            className="input h-56 font-mono text-xs"
            spellCheck={false}
            maxLength={MAX_SCRIPT_CHARS}
            value={f.body}
            onChange={(e) => setF({ ...f, body: e.target.value })}
          />
          <p className="mt-1 text-xs text-slate-500">
            {f.body.length} of {MAX_SCRIPT_CHARS} characters.
          </p>
        </div>
        {changesText && editing?.approved && (
          <p role="status" className="text-xs text-amber-800">
            Changing the text makes a new version. It has to be approved again
            before it can run for real.
          </p>
        )}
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

function Run({ script, onClose }: { script: Script; onClose: () => void }) {
  const qc = useQueryClient();
  const groups = useGroups();
  const machines = useQuery({
    queryKey: ["machines-all"],
    queryFn: api.machines,
  });
  const [mode, setMode] = useState<"machines" | "group">("machines");
  const [picked, setPicked] = useState<string[]>([]);
  const [groupId, setGroupId] = useState("");
  const [preview, setPreview] = useState(!script.approved);
  const [timeout, setTimeoutSeconds] = useState(300);
  const [runNow, setRunNow] = useState(false);
  const [result, setResult] = useState<DeployResult | null>(null);
  const list = (machines.data?.items ?? []).filter(
    (m) => m.is_active && m.jobs_enabled && m.os_type === OS_OF[script.shell],
  );
  const send = useMutation({
    mutationFn: () =>
      api.runScript(script.id, {
        agent_ids: mode === "machines" ? picked : [],
        group_id: mode === "group" ? groupId : null,
        dry_run: preview,
        ignore_window: runNow && !preview,
        timeout_seconds: timeout,
      }),
    onSuccess: (r) => {
      setResult(r);
      void qc.invalidateQueries({ queryKey: ["jobs"] });
    },
  });
  const approveAll = useMutation({
    mutationFn: (id: string) => api.approveBatch(id),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["jobs"] }),
  });
  const ready = mode === "machines" ? picked.length > 0 : groupId !== "";
  const waiting = result?.created.filter(
    (j) => j.status === "pending_approval",
  );
  return (
    <Modal title={`Run ${script.name}`} onClose={onClose}>
      {result ? (
        <div className="space-y-3 text-sm">
          <p>
            {result.created.length === 0
              ? "Nothing was requested."
              : `${result.created.length} ${result.created.length === 1 ? "request was" : "requests were"} made${preview ? " (a preview runs as soon as the machine asks, and runs nothing)" : ""}.`}
          </p>
          {result.skipped.length > 0 && (
            <div>
              <p className="font-medium">
                {result.skipped.length} could not be included:
              </p>
              <ul className="mt-1 list-disc space-y-0.5 pl-5 text-slate-700">
                {result.skipped.map((s) => (
                  <li key={s.agent_id}>
                    <strong>{s.hostname}</strong>: {s.reason}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {waiting && waiting.length > 0 && (
            <p className="text-slate-700">
              Each real run has to be approved on the{" "}
              <Link to="/jobs" className="text-sky-700 hover:underline">
                Jobs page
              </Link>
              .
              {result.batch_id && waiting.some((j) => j.can_approve) && (
                <>
                  {" "}
                  Or approve them all now:{" "}
                  <button
                    className="btn-primary ml-1"
                    disabled={approveAll.isPending || approveAll.isSuccess}
                    onClick={() => approveAll.mutate(result.batch_id as string)}
                  >
                    {approveAll.isPending ? "Approving…" : "Approve all"}
                  </button>
                </>
              )}
            </p>
          )}
          {approveAll.isSuccess && (
            <p className="text-emerald-800">
              Approved {approveAll.data.approved}
              {approveAll.data.skipped > 0 &&
                `; ${approveAll.data.skipped} left for another admin`}
              .
            </p>
          )}
          {approveAll.error && <ErrorBox error={approveAll.error} />}
          <div className="flex justify-end">
            <button className="btn-secondary" onClick={onClose}>
              Close
            </button>
          </div>
        </div>
      ) : (
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (ready) send.mutate();
          }}
        >
          <p className="text-sm text-slate-700">
            Runs <strong>{script.name}</strong> (version {script.version}) once
            on each machine, as the system account, and shows what it printed on
            the Jobs page. It is never run a second time on its own.
          </p>
          {!script.approved && (
            <p
              role="note"
              className="rounded bg-amber-50 p-2 text-xs text-amber-900"
            >
              This version has not been approved yet, so only a preview is
              possible: the machine checks the script for typing mistakes and
              runs nothing.
            </p>
          )}
          <fieldset className="text-sm">
            <legend className="label">Where</legend>
            <label className="mr-4 inline-flex items-center gap-1">
              <input
                type="radio"
                name="where"
                checked={mode === "machines"}
                onChange={() => setMode("machines")}
              />
              Chosen machines
            </label>
            <label className="inline-flex items-center gap-1">
              <input
                type="radio"
                name="where"
                checked={mode === "group"}
                onChange={() => setMode("group")}
              />
              A whole group
            </label>
          </fieldset>
          {mode === "machines" ? (
            machines.isLoading ? (
              <Spinner />
            ) : list.length === 0 ? (
              <p className="text-sm text-slate-600">
                No {script.shell === "bash" ? "Linux" : "Windows"} machine has
                been set up to take requests from VRAS yet. Run{" "}
                <span className="font-mono">allow-jobs --allow-scripts</span> on
                a machine first (see Help).
              </p>
            ) : (
              <ul className="max-h-48 divide-y divide-slate-100 overflow-auto rounded border border-slate-200 text-sm">
                {list.map((m) => (
                  <li key={m.agent_id}>
                    <label className="flex items-center gap-2 px-3 py-1.5">
                      <input
                        type="checkbox"
                        checked={picked.includes(m.agent_id)}
                        onChange={() =>
                          setPicked((p) =>
                            p.includes(m.agent_id)
                              ? p.filter((x) => x !== m.agent_id)
                              : [...p, m.agent_id],
                          )
                        }
                      />
                      {m.display_name ?? m.hostname}
                      <span className="text-xs text-slate-500">
                        {m.scripts_enabled
                          ? (m.os_version ?? m.os_type)
                          : "scripts not switched on here"}
                      </span>
                    </label>
                  </li>
                ))}
              </ul>
            )
          ) : (
            <div>
              <label htmlFor="run-group" className="label">
                Group
              </label>
              <select
                id="run-group"
                className="input"
                value={groupId}
                onChange={(e) => setGroupId(e.target.value)}
              >
                <option value="">Choose a group…</option>
                {groups.data?.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name} ({g.machine_count})
                  </option>
                ))}
              </select>
              <p className="mt-1 text-xs text-slate-500">
                Machines in the group of the other kind, or that have not
                switched scripts on, are skipped, and you are told why.
              </p>
            </div>
          )}
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={preview}
              disabled={!script.approved}
              onChange={(e) => setPreview(e.target.checked)}
            />
            Preview only (check the script for mistakes, run nothing)
          </label>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-1"
              checked={runNow && !preview}
              disabled={preview}
              onChange={(e) => setRunNow(e.target.checked)}
            />
            <span>
              Run now even outside the maintenance window
              <span className="block text-xs text-slate-500">
                Only matters for machines under a window that is closed (without
                this the request waits for it). Your choice is recorded in the
                audit log.
              </span>
            </span>
          </label>
          <div>
            <label htmlFor="run-timeout" className="label">
              Stop it after
            </label>
            <select
              id="run-timeout"
              className="input"
              value={timeout}
              onChange={(e) => setTimeoutSeconds(Number(e.target.value))}
            >
              <option value={30}>30 seconds</option>
              <option value={120}>2 minutes</option>
              <option value={300}>5 minutes</option>
              <option value={900}>15 minutes</option>
            </select>
          </div>
          {send.error && <ErrorBox error={send.error} />}
          <div className="flex justify-end gap-2">
            <button type="button" className="btn-secondary" onClick={onClose}>
              Back
            </button>
            <button className="btn-primary" disabled={!ready || send.isPending}>
              {send.isPending ? "Asking…" : preview ? "Preview" : "Ask to run"}
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}

export function Scripts() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const isAdmin = atLeast(org?.role, "admin");
  const [form, setForm] = useState<{ editing: Script | null } | null>(null);
  const [run, setRun] = useState<Script | null>(null);
  const [remove, setRemove] = useState<Script | null>(null);
  const q = useQuery({
    queryKey: ["scripts", org?.id],
    queryFn: api.scripts,
    enabled: isAdmin,
  });
  const approve = useMutation({
    mutationFn: (id: string) => api.approveScript(id),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["scripts"] }),
  });
  const del = useMutation({
    mutationFn: (id: string) => api.deleteScript(id),
    onSuccess: () => {
      setRemove(null);
      void qc.invalidateQueries({ queryKey: ["scripts"] });
    },
  });
  if (!isAdmin) {
    return (
      <>
        <PageHeader title="Scripts" />
        <p className="text-sm text-slate-600">
          Only admins can see and use saved scripts.
        </p>
      </>
    );
  }
  return (
    <>
      <PageHeader
        title="Scripts"
        subtitle="Saved scripts that admins have approved to run on your machines. Nothing typed on the spot ever reaches a machine."
      />
      <p className="mb-4 text-sm text-slate-600">
        A script has to be approved before it can run, by another admin if you
        have two, and every change to its text needs approving again. Each run
        is then approved on the{" "}
        <Link to="/jobs" className="text-sky-700 hover:underline">
          Jobs page
        </Link>{" "}
        as well, signed, and only goes to machines whose owner switched scripts
        on (<span className="font-mono">allow-jobs --allow-scripts</span>, agent
        0.10.0 or newer). Scripts take no arguments, are never repeated
        automatically, and what they print is shortened and has anything that
        looks like a secret hidden.
      </p>
      <div className="mb-4">
        <button
          className="btn-primary"
          onClick={() => setForm({ editing: null })}
        >
          Add a script
        </button>
      </div>
      {approve.error && (
        <div className="mb-3">
          <ErrorBox error={approve.error} />
        </div>
      )}
      {q.isLoading ? (
        <Spinner />
      ) : q.error ? (
        <ErrorBox error={q.error} onRetry={() => void q.refetch()} />
      ) : q.data && q.data.length === 0 ? (
        <EmptyState title="No scripts yet">
          Save a script for a job you do often, such as clearing old temporary
          files or restarting a service.
        </EmptyState>
      ) : (
        <ul className="card divide-y divide-slate-100">
          {q.data?.map((s) => (
            <li
              key={s.id}
              className="flex flex-wrap items-start justify-between gap-3 p-4"
            >
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{s.name}</span>
                  <span className="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-700">
                    {SCRIPT_SHELL_LABEL[s.shell]}
                  </span>
                  <span className="text-xs text-slate-500">
                    version {s.version}
                  </span>
                  {s.approved ? (
                    <span className="rounded bg-emerald-100 px-1.5 py-0.5 text-xs text-emerald-900">
                      approved
                    </span>
                  ) : (
                    <span className="rounded bg-amber-100 px-1.5 py-0.5 text-xs text-amber-900">
                      needs approval
                    </span>
                  )}
                </div>
                {s.description && (
                  <div className="text-sm text-slate-700">{s.description}</div>
                )}
                <div className="text-xs text-slate-500">
                  Last changed by {s.author_email ?? "someone"}
                  {s.approved && s.approved_by_email
                    ? `; approved by ${s.approved_by_email}${s.approved_at ? ` on ${new Date(s.approved_at).toLocaleDateString()}` : ""}`
                    : ""}
                </div>
                <div
                  className="font-mono text-xs text-slate-400"
                  title="The fingerprint (SHA-256) of the text. Each machine checks it before running."
                >
                  {s.sha256.slice(0, 16)}
                </div>
              </div>
              <div className="flex flex-wrap gap-2">
                {!s.approved && (
                  <button
                    className="btn-primary"
                    disabled={!s.can_approve || approve.isPending}
                    title={
                      s.can_approve
                        ? undefined
                        : "Another admin has to approve this: you made the last change."
                    }
                    onClick={() => approve.mutate(s.id)}
                  >
                    Approve
                  </button>
                )}
                <button className="btn-secondary" onClick={() => setRun(s)}>
                  {s.approved ? "Run…" : "Preview…"}
                </button>
                <button
                  className="btn-secondary"
                  onClick={() => setForm({ editing: s })}
                >
                  Change
                </button>
                <button className="btn-secondary" onClick={() => setRemove(s)}>
                  Delete
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}
      {form && (
        <ScriptForm editing={form.editing} onClose={() => setForm(null)} />
      )}
      {run && <Run script={run} onClose={() => setRun(null)} />}
      {remove && (
        <Modal
          title="Delete this script?"
          onClose={() => {
            setRemove(null);
            del.reset();
          }}
        >
          <p className="text-sm text-slate-700">
            Delete <strong>{remove.name}</strong>? Nothing changes on any
            machine. Requests already made keep going.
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
              {del.isPending ? "Deleting…" : "Delete"}
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}
