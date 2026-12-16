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
import type {
  CatalogInput,
  CatalogItem,
  DeployInput,
  DeployResult,
} from "../lib/types";

const blank = (): CatalogInput => ({
  name: "",
  apt_name: null,
  dnf_name: null,
  winget_id: null,
  notes: null,
});

const clean = (v: string | null): string | null =>
  v && v.trim() ? v.trim() : null;

function ItemForm({
  initial,
  editing,
  onClose,
}: {
  initial: CatalogInput;
  editing: CatalogItem | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [f, setF] = useState<CatalogInput>(initial);
  const body = (): CatalogInput => ({
    name: f.name.trim(),
    apt_name: clean(f.apt_name),
    dnf_name: clean(f.dnf_name),
    winget_id: clean(f.winget_id),
    notes: clean(f.notes),
  });
  const ok =
    f.name.trim() !== "" &&
    (clean(f.apt_name) || clean(f.dnf_name) || clean(f.winget_id));
  const save = useMutation({
    mutationFn: () =>
      editing
        ? api.updateCatalogItem(editing.id, body())
        : api.addCatalogItem(body()),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["catalog"] });
      onClose();
    },
  });
  const field = (
    id: string,
    label: string,
    key: "apt_name" | "dnf_name" | "winget_id",
    hint: string,
  ) => (
    <div>
      <label htmlFor={id} className="label">
        {label}
      </label>
      <input
        id={id}
        className="input font-mono"
        maxLength={100}
        placeholder={hint}
        value={f[key] ?? ""}
        onChange={(e) => setF({ ...f, [key]: e.target.value })}
      />
    </div>
  );
  return (
    <Modal
      title={editing ? "Change this program" : "Add a program"}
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
          <label htmlFor="cat-name" className="label">
            Name
          </label>
          <input
            id="cat-name"
            className="input"
            maxLength={60}
            placeholder="for example: Firefox"
            value={f.name}
            onChange={(e) => setF({ ...f, name: e.target.value })}
          />
        </div>
        <p className="text-xs text-slate-500">
          Give the exact package name for each kind of machine you want to send
          this program to. At least one is needed.
        </p>
        {field("cat-apt", "Debian / Ubuntu (apt)", "apt_name", "firefox-esr")}
        {field(
          "cat-dnf",
          "Red Hat / Rocky / Alma (dnf)",
          "dnf_name",
          "firefox",
        )}
        {field(
          "cat-winget",
          "Windows (winget id)",
          "winget_id",
          "Mozilla.Firefox",
        )}
        <div>
          <label htmlFor="cat-notes" className="label">
            Notes (optional)
          </label>
          <input
            id="cat-notes"
            className="input"
            maxLength={300}
            value={f.notes ?? ""}
            onChange={(e) => setF({ ...f, notes: e.target.value })}
          />
        </div>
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

function Deploy({
  item,
  action,
  onClose,
}: {
  item: CatalogItem;
  action: "install" | "remove";
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const groups = useGroups();
  const machines = useQuery({
    queryKey: ["machines-all"],
    queryFn: api.machines,
  });
  const [mode, setMode] = useState<"machines" | "group">("machines");
  const [picked, setPicked] = useState<string[]>([]);
  const [groupId, setGroupId] = useState("");
  const [preview, setPreview] = useState(false);
  const [reboot, setReboot] = useState(false);
  const [runNow, setRunNow] = useState(false);
  const [retry, setRetry] = useState(1);
  const [result, setResult] = useState<DeployResult | null>(null);
  const list = (machines.data?.items ?? []).filter(
    (m) => m.is_active && m.jobs_enabled,
  );
  const send = useMutation({
    mutationFn: () => {
      const body: DeployInput = {
        catalog_id: item.id,
        action,
        agent_ids: mode === "machines" ? picked : [],
        group_id: mode === "group" ? groupId : null,
        dry_run: preview,
        reboot: reboot && !preview ? "if_needed" : "never",
        ignore_window: runNow && !preview,
        max_attempts: retry,
      };
      return api.deploy(body);
    },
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
  const verb = action === "install" ? "Install" : "Remove";
  const waiting = result?.created.filter(
    (j) => j.status === "pending_approval",
  );
  return (
    <Modal title={`${verb} ${item.name}`} onClose={onClose}>
      {result ? (
        <div className="space-y-3 text-sm">
          <p>
            {result.created.length === 0
              ? "Nothing was requested."
              : `${result.created.length} ${result.created.length === 1 ? "request was" : "requests were"} made${preview ? " (previews run as soon as the machine asks)" : ""}.`}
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
              Each real request has to be approved on the{" "}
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
            {action === "install" ? (
              <>
                Installs <strong>{item.name}</strong> where it is not already
                installed (an installed copy is left alone, never upgraded). It
                may bring along the libraries it needs, and stops if that would
                remove or downgrade anything else.
              </>
            ) : (
              <>
                Removes <strong>{item.name}</strong> and nothing else. If
                removing it would also take other packages with it, that machine
                stops and nothing is changed. Settings and personal files are
                not deleted.
              </>
            )}
          </p>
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
                No machine has been set up to take requests from VRAS yet. Run{" "}
                <span className="font-mono">allow-jobs</span> on a machine first
                (see Help).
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
                        {m.os_version ?? m.os_type}
                      </span>
                    </label>
                  </li>
                ))}
              </ul>
            )
          ) : (
            <div>
              <label htmlFor="dep-group" className="label">
                Group
              </label>
              <select
                id="dep-group"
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
                Machines in the group that are not set up, have not reported
                lately or have no package name for them are skipped, and you are
                told why.
              </p>
            </div>
          )}
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={preview}
              onChange={(e) => setPreview(e.target.checked)}
            />
            Preview only (work out what would happen, change nothing)
          </label>
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={reboot && !preview}
              disabled={preview}
              onChange={(e) => setReboot(e.target.checked)}
            />
            Restart afterwards if it says it needs one (only machines whose
            owner allowed restarts)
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
                audit log. Previews are never held.
              </span>
            </span>
          </label>
          <div>
            <label htmlFor="dep-retry" className="label">
              If it fails for a temporary reason
            </label>
            <select
              id="dep-retry"
              className="input"
              value={retry}
              onChange={(e) => setRetry(Number(e.target.value))}
            >
              <option value={1}>Do not try again</option>
              <option value={2}>Try once more after 30 minutes</option>
              <option value={3}>Try up to twice more</option>
            </select>
          </div>
          {send.error && <ErrorBox error={send.error} />}
          <div className="flex justify-end gap-2">
            <button type="button" className="btn-secondary" onClick={onClose}>
              Back
            </button>
            <button className="btn-primary" disabled={!ready || send.isPending}>
              {send.isPending
                ? "Asking…"
                : preview
                  ? "Preview"
                  : `Ask to ${action}`}
            </button>
          </div>
        </form>
      )}
    </Modal>
  );
}

export function Catalog() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const isAdmin = atLeast(org?.role, "admin");
  const [form, setForm] = useState<{
    initial: CatalogInput;
    editing: CatalogItem | null;
  } | null>(null);
  const [remove, setRemove] = useState<CatalogItem | null>(null);
  const [deploy, setDeploy] = useState<{
    item: CatalogItem;
    action: "install" | "remove";
  } | null>(null);
  const q = useQuery({
    queryKey: ["catalog", org?.id],
    queryFn: api.catalog,
  });
  const del = useMutation({
    mutationFn: (id: string) => api.deleteCatalogItem(id),
    onSuccess: () => {
      setRemove(null);
      void qc.invalidateQueries({ queryKey: ["catalog"] });
    },
  });
  const edit = (i: CatalogItem) =>
    setForm({
      editing: i,
      initial: {
        name: i.name,
        apt_name: i.apt_name,
        dnf_name: i.dnf_name,
        winget_id: i.winget_id,
        notes: i.notes,
      },
    });
  return (
    <>
      <PageHeader
        title="Software catalog"
        subtitle="The programs your admins have approved for installing and removing. Only programs listed here can ever be sent to a machine."
      />
      <p className="mb-4 text-sm text-slate-600">
        Add a program with its exact package name for each kind of machine, then
        choose <strong>Install</strong> or <strong>Remove</strong> and pick
        machines or a whole group. Every request is checked, approved on the{" "}
        <Link to="/jobs" className="text-sky-700 hover:underline">
          Jobs page
        </Link>{" "}
        (by a second admin if you have two), signed, and follows your{" "}
        <Link to="/maintenance" className="text-sky-700 hover:underline">
          maintenance windows
        </Link>
        . Machines need agent 0.9.0 or newer. Removing never takes anything else
        with it.
      </p>
      {isAdmin && (
        <div className="mb-4">
          <button
            className="btn-primary"
            onClick={() => setForm({ initial: blank(), editing: null })}
          >
            Add a program
          </button>
        </div>
      )}
      {q.isLoading ? (
        <Spinner />
      ) : q.error ? (
        <ErrorBox error={q.error} onRetry={() => void q.refetch()} />
      ) : q.data && q.data.length === 0 ? (
        <EmptyState title="The catalog is empty">
          Add the programs you want to be able to install or remove, such as
          your browser or a remote-support tool.
        </EmptyState>
      ) : (
        <ul className="card divide-y divide-slate-100">
          {q.data?.map((i) => (
            <li
              key={i.id}
              className="flex flex-wrap items-start justify-between gap-3 p-4"
            >
              <div className="min-w-0">
                <div className="font-medium">{i.name}</div>
                <div className="font-mono text-xs text-slate-600">
                  {[
                    i.apt_name && `apt: ${i.apt_name}`,
                    i.dnf_name && `dnf: ${i.dnf_name}`,
                    i.winget_id && `winget: ${i.winget_id}`,
                  ]
                    .filter(Boolean)
                    .join("  ·  ")}
                </div>
                {i.notes && (
                  <div className="text-xs text-slate-500">{i.notes}</div>
                )}
              </div>
              {isAdmin && (
                <div className="flex flex-wrap gap-2">
                  <button
                    className="btn-primary"
                    onClick={() => setDeploy({ item: i, action: "install" })}
                  >
                    Install…
                  </button>
                  <button
                    className="btn-secondary"
                    onClick={() => setDeploy({ item: i, action: "remove" })}
                  >
                    Remove…
                  </button>
                  <button className="btn-secondary" onClick={() => edit(i)}>
                    Change
                  </button>
                  <button
                    className="btn-secondary"
                    onClick={() => setRemove(i)}
                  >
                    Delete
                  </button>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      {form && (
        <ItemForm
          initial={form.initial}
          editing={form.editing}
          onClose={() => setForm(null)}
        />
      )}
      {deploy && (
        <Deploy
          item={deploy.item}
          action={deploy.action}
          onClose={() => setDeploy(null)}
        />
      )}
      {remove && (
        <Modal
          title="Delete this program from the catalog?"
          onClose={() => {
            setRemove(null);
            del.reset();
          }}
        >
          <p className="text-sm text-slate-700">
            Delete <strong>{remove.name}</strong> from the catalog? Nothing is
            uninstalled from any machine. Requests already made keep going.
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
