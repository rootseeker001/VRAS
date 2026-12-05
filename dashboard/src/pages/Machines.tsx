import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import {
  EmptyState,
  ErrorBox,
  Modal,
  PageHeader,
  Spinner,
} from "../components/ui";
import { api } from "../lib/api";
import { AGENT_RELEASE_URL, API_URL } from "../lib/config";
import { copyText } from "../lib/clipboard";
import {
  atLeast,
  isStale,
  machineDetail,
  machineLabels,
  presentFamilies,
  timeAgo,
} from "../lib/format";
import {
  OS_FAMILIES,
  OS_FAMILY_LABELS,
  type Machine,
  type OsFamily,
} from "../lib/types";

export function Machines() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const showAdd = params.get("add") === "1";
  const [toDelete, setToDelete] = useState<Machine | null>(null);
  const [toRename, setToRename] = useState<Machine | null>(null);
  const [osFilter, setOsFilter] = useState<OsFamily | "">("");
  const isAdmin = atLeast(org?.role, "admin");

  const q = useQuery({
    queryKey: ["machines", org?.id],
    queryFn: api.machines,
    refetchInterval: 60_000,
  });
  const labels = machineLabels(q.data?.items ?? []);
  const osOptions = presentFamilies(q.data?.items ?? [], OS_FAMILIES);
  const shown = (q.data?.items ?? []).filter(
    (m) => !osFilter || m.os_families.includes(osFilter),
  );
  const del = useMutation({
    mutationFn: (id: string) => api.deleteMachine(id),
    onSuccess: () => {
      setToDelete(null);
      void qc.invalidateQueries();
    },
  });

  function closeAdd() {
    const next = new URLSearchParams(params);
    next.delete("add");
    setParams(next, { replace: true });
    void qc.invalidateQueries({ queryKey: ["machines"] });
  }

  return (
    <>
      <PageHeader
        title="Machines"
        subtitle="Each machine runs a small agent that reports its installed software once an hour."
        actions={
          isAdmin && (
            <button
              className="btn-primary"
              onClick={() => setParams({ add: "1" }, { replace: true })}
            >
              Add machine
            </button>
          )
        }
      />

      {q.isLoading ? (
        <Spinner />
      ) : q.error ? (
        <ErrorBox error={q.error} onRetry={() => void q.refetch()} />
      ) : q.data && q.data.items.length === 0 ? (
        <EmptyState title="No machines yet">
          {isAdmin
            ? "Click “Add machine” to get an install command."
            : "Ask an organization admin to add the first machine."}
        </EmptyState>
      ) : (
        q.data && (
          <>
            {osOptions.length > 1 && (
              <div className="mb-3 flex items-center gap-2">
                <label htmlFor="m-os" className="label !mb-0">
                  Operating system
                </label>
                <select
                  id="m-os"
                  className="input !w-auto"
                  value={osFilter}
                  onChange={(e) => setOsFilter(e.target.value as OsFamily | "")}
                >
                  <option value="">All systems</option>
                  {osOptions.map((f) => (
                    <option key={f} value={f}>
                      {OS_FAMILY_LABELS[f]}
                    </option>
                  ))}
                </select>
                <span className="text-sm text-slate-500">
                  {shown.length} of {q.data.items.length} machines
                </span>
              </div>
            )}
            <div className="card overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Hostname</th>
                    <th className="px-3 py-2">OS</th>
                    <th className="px-3 py-2">IP</th>
                    <th className="px-3 py-2">Last report</th>
                    <th className="px-3 py-2 text-right">Critical</th>
                    <th className="px-3 py-2 text-right">High</th>
                    <th className="px-3 py-2 text-right">Medium</th>
                    <th className="px-3 py-2 text-right">Low</th>
                    {isAdmin && <th className="px-3 py-2" />}
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {shown.map((m) => {
                    const stale = isStale(m.last_seen_at);
                    return (
                      <tr key={m.agent_id} className="hover:bg-slate-50">
                        <td className="px-3 py-2 font-medium">
                          <Link
                            className="text-sky-700 hover:underline"
                            to={`/risks?agent_id=${m.agent_id}`}
                          >
                            {labels.get(m.agent_id) ?? m.hostname}
                          </Link>
                          {m.display_name && (
                            <div className="text-xs font-normal text-slate-500">
                              hostname: {m.hostname}
                            </div>
                          )}
                          <div className="text-xs font-normal text-slate-400">
                            id #{m.agent_id.slice(0, 4)}
                          </div>
                        </td>
                        <td className="px-3 py-2">
                          {m.os_type}
                          {m.os_version && (
                            <span className="text-slate-500">
                              {" "}
                              {m.os_version}
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2 font-mono text-xs">
                          {m.ip_address ?? "–"}
                        </td>
                        <td className="px-3 py-2">
                          <span
                            className={
                              stale ? "text-amber-800" : "text-emerald-800"
                            }
                          >
                            ●{" "}
                          </span>
                          {timeAgo(m.last_seen_at)}
                          {m.stale ? (
                            <span className="ml-1 text-xs font-medium text-red-700">
                              (not reporting; results may be out of date)
                            </span>
                          ) : (
                            stale && (
                              <span className="ml-1 text-xs text-amber-800">
                                (no recent report)
                              </span>
                            )
                          )}
                        </td>
                        <td className="px-3 py-2 text-right tabular-nums font-semibold text-red-700">
                          {m.risk_summary.critical}
                        </td>
                        <td className="px-3 py-2 text-right tabular-nums text-orange-700">
                          {m.risk_summary.high}
                        </td>
                        <td className="px-3 py-2 text-right tabular-nums text-amber-700">
                          {m.risk_summary.medium}
                        </td>
                        <td className="px-3 py-2 text-right tabular-nums text-slate-600">
                          {m.risk_summary.low}
                        </td>
                        {isAdmin && (
                          <td className="space-x-3 whitespace-nowrap px-3 py-2 text-right">
                            <button
                              className="text-xs text-sky-700 hover:underline"
                              onClick={() => setToRename(m)}
                            >
                              Rename
                            </button>
                            <button
                              className="text-xs text-red-700 hover:underline"
                              onClick={() => setToDelete(m)}
                            >
                              Remove
                            </button>
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </>
        )
      )}

      {showAdd && <AddMachine onClose={closeAdd} />}

      {toRename && (
        <RenameMachine machine={toRename} onClose={() => setToRename(null)} />
      )}
      {toDelete && (
        <Modal
          title={`Remove ${toDelete.hostname}?`}
          onClose={() => setToDelete(null)}
        >
          <p className="text-sm text-slate-700">
            This permanently deletes the machine, its software list and all of
            its findings. The agent on the machine will stop being accepted.
            This cannot be undone.
          </p>
          {del.error && (
            <div className="mt-3">
              <ErrorBox error={del.error} />
            </div>
          )}
          <div className="mt-5 flex justify-end gap-2">
            <button className="btn-secondary" onClick={() => setToDelete(null)}>
              Cancel
            </button>
            <button
              className="btn-danger"
              disabled={del.isPending}
              onClick={() => del.mutate(toDelete.agent_id)}
            >
              {del.isPending ? "Removing…" : "Remove machine"}
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}

function CopyBlock({ label, text }: { label: string; text: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const box = useRef<HTMLDivElement>(null);
  const pre = useRef<HTMLPreElement>(null);

  async function copy() {
    const ok = await copyText(text, box.current);
    if (!ok && pre.current) {
      // Last resort: select the text so Ctrl+C / long-press works.
      const range = document.createRange();
      range.selectNodeContents(pre.current);
      const sel = window.getSelection();
      sel?.removeAllRanges();
      sel?.addRange(range);
    }
    setState(ok ? "copied" : "failed");
    setTimeout(() => setState("idle"), ok ? 1500 : 6000);
  }

  return (
    <div ref={box}>
      <div className="mb-1 flex items-center justify-between">
        <span className="text-sm font-medium text-slate-700">{label}</span>
        <button
          type="button"
          className="text-xs font-medium text-sky-700 hover:underline"
          onClick={() => void copy()}
        >
          {state === "copied" ? "Copied ✓" : "Copy"}
        </button>
      </div>
      <pre
        ref={pre}
        className="select-all overflow-x-auto whitespace-pre-wrap break-all rounded-md bg-slate-900 p-3 text-xs leading-relaxed text-slate-100"
      >
        {text}
      </pre>
      {state === "failed" && (
        <p role="status" className="mt-1 text-xs text-amber-800">
          Your browser blocked copying. The text is selected: press Ctrl+C
          (Cmd+C on Mac).
        </p>
      )}
    </div>
  );
}

function AddMachine({ onClose }: { onClose: () => void }) {
  const [os, setOs] = useState<"linux" | "windows">("linux");
  const gen = useMutation({ mutationFn: api.createOrgToken });
  const token = gen.data?.org_token;
  const expires = gen.data
    ? new Date(gen.data.expires_at).toLocaleString()
    : "";

  const linux = `sudo VRAS_SERVER=${API_URL} \\\n     VRAS_ORG_TOKEN=${token ?? "…"} \\\n     bash ./agent/linux/install.sh ./vras-agent`;
  const windows = `Invoke-WebRequest -UseBasicParsing ${AGENT_RELEASE_URL}/install.ps1 -OutFile install.ps1\npowershell -NoProfile -ExecutionPolicy Bypass -File .\\install.ps1 -Server ${API_URL} -OrgToken ${token ?? "…"}`;

  return (
    <Modal title="Add a machine" onClose={onClose}>
      {!token ? (
        <>
          <p className="text-sm text-slate-700">
            This creates a one-time token for a single machine. The token is
            shown once, works once, and expires after 24 hours.
          </p>
          {gen.error && (
            <div className="mt-3">
              <ErrorBox error={gen.error} />
            </div>
          )}
          <div className="mt-5 flex justify-end gap-2">
            <button className="btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button
              className="btn-primary"
              disabled={gen.isPending}
              onClick={() => gen.mutate()}
            >
              {gen.isPending ? "Creating…" : "Create token"}
            </button>
          </div>
        </>
      ) : (
        <div className="space-y-4">
          <div
            role="tablist"
            aria-label="Operating system"
            className="flex gap-1 rounded-md bg-slate-100 p-1 text-sm"
          >
            {(["linux", "windows"] as const).map((o) => (
              <button
                key={o}
                role="tab"
                aria-selected={os === o}
                className={`flex-1 rounded px-3 py-1.5 font-medium ${os === o ? "bg-white shadow-sm" : "text-slate-600"}`}
                onClick={() => setOs(o)}
              >
                {o === "linux" ? "Linux" : "Windows (Administrator PowerShell)"}
              </button>
            ))}
          </div>
          <CopyBlock
            label="Run on the machine"
            text={os === "linux" ? linux : windows}
          />
          {token && <CopyBlock label="Token only" text={token} />}
          <p className="text-xs text-slate-600">
            Token expires {expires}. Treat it like a password: anyone who has it
            can enroll a machine into your organization until it is used. The
            machine appears here after it first reports.
          </p>
          <div className="flex justify-end">
            <button className="btn-primary" onClick={onClose}>
              Done
            </button>
          </div>
        </div>
      )}
    </Modal>
  );
}

function RenameMachine({
  machine,
  onClose,
}: {
  machine: Machine;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState(machine.display_name ?? "");
  const save = useMutation({
    mutationFn: () => api.renameMachine(machine.agent_id, name.trim() || null),
    onSuccess: () => {
      void qc.invalidateQueries();
      onClose();
    },
  });
  return (
    <Modal title="Rename machine" onClose={onClose}>
      <p className="text-sm text-slate-700">
        Reported hostname: <span className="font-mono">{machine.hostname}</span>
        <br />
        <span className="text-slate-500">{machineDetail(machine, true)}</span>
      </p>
      <form
        className="mt-4"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <label htmlFor="machine-name" className="label">
          Your name for this machine
        </label>
        <input
          id="machine-name"
          className="input"
          autoFocus
          maxLength={60}
          placeholder={machine.hostname}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <p className="mt-1 text-xs text-slate-500">
          Shown in the dashboard instead of the hostname. Leave empty to use the
          hostname.
        </p>
        {save.error && (
          <div className="mt-3">
            <ErrorBox error={save.error} />
          </div>
        )}
        <div className="mt-5 flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button
            type="submit"
            className="btn-primary"
            disabled={save.isPending}
          >
            {save.isPending ? "Saving…" : "Save"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
