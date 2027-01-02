import {
  useMutation,
  useQuery,
  useQueryClient,
  type UseQueryResult,
} from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { Link } from "../lib/router";
import { useAuth } from "../auth/AuthProvider";
import { CopyBlock } from "../components/CopyBlock";
import { GroupSelect, useGroupParam } from "../components/GroupSelect";
import { JobBadge } from "../components/JobBadge";
import {
  EmptyState,
  ErrorBox,
  HeartbeatDot,
  Modal,
  OsIcon,
  PageHeader,
  Pill,
  Spinner,
} from "../components/ui";
import { api } from "../lib/api";
import { AGENT_RELEASE_URL, API_URL } from "../lib/config";
import {
  atLeast,
  formatGb,
  formatRam,
  formatUptime,
  isStale,
  lifecycleBadge,
  machineDetail,
  machineLabels,
  presentFamilies,
  timeAgo,
  updatesText,
} from "../lib/format";
import {
  OS_FAMILIES,
  OS_FAMILY_LABELS,
  JOB_ACTIVE,
  type Job,
  type JobKind,
  type Machine,
  type MachineUpdates,
  type OsFamily,
  type PendingUpdate,
} from "../lib/types";

export function Machines() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const showAdd = params.get("add") === "1";
  const [toDelete, setToDelete] = useState<Machine | null>(null);
  const [toRename, setToRename] = useState<Machine | null>(null);
  const [details, setDetails] = useState<Machine | null>(null);
  const [osFilter, setOsFilter] = useState<OsFamily | "">("");
  const [group, setGroup] = useGroupParam();
  const isAdmin = atLeast(org?.role, "admin");

  const q = useQuery({
    queryKey: ["machines", org?.id],
    queryFn: api.machines,
    refetchInterval: 60_000,
  });
  const labels = machineLabels(q.data?.items ?? []);
  const osOptions = presentFamilies(q.data?.items ?? [], OS_FAMILIES);
  const shown = (q.data?.items ?? [])
    .filter((m) => !osFilter || m.os_families.includes(osFilter))
    .filter((m) => !group || m.groups.some((g) => g.id === group));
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
            <div className="mb-3 flex flex-wrap items-end gap-3">
              <GroupSelect id="m-group" value={group} onChange={setGroup} />
              {(osOptions.length > 1 || group) && (
                <span className="pb-2 text-sm text-slate-500">
                  {shown.length} of {q.data.items.length} machines
                </span>
              )}
            </div>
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
              </div>
            )}
            <div className="card overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Hostname</th>
                    <th className="px-3 py-2">OS</th>
                    <th className="px-3 py-2">Updates</th>
                    <th className="px-3 py-2">IP</th>
                    <th className="px-3 py-2">Last report</th>
                    <th className="px-3 py-2 text-right">Critical</th>
                    <th className="px-3 py-2 text-right">High</th>
                    <th className="px-3 py-2 text-right">Medium</th>
                    <th className="px-3 py-2 text-right">Low</th>
                    <th className="px-3 py-2" />
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {shown.map((m) => {
                    const stale = isStale(m.last_seen_at);
                    return (
                      <tr key={m.agent_id} className="hover:bg-slate-50">
                        <td className="px-3 py-2 font-medium">
                          <div className="flex items-center gap-2">
                            <OsIcon os={m.os_type} />
                            <Link
                              className="text-sky-700 hover:underline"
                              to={`/risks?agent_id=${m.agent_id}`}
                            >
                              {labels.get(m.agent_id) ?? m.hostname}
                            </Link>
                          </div>
                          {m.display_name && (
                            <div className="text-xs font-normal text-slate-500">
                              hostname: {m.hostname}
                            </div>
                          )}
                          <div className="text-xs font-normal text-slate-400">
                            id #{m.agent_id.slice(0, 4)}
                          </div>
                          {m.groups.length > 0 && (
                            <div className="mt-1 flex flex-wrap gap-1">
                              {m.groups.map((g) => (
                                <Pill key={g.id} tone="slate">
                                  {g.name}
                                </Pill>
                              ))}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2">
                          {m.os_type}
                          {m.os_version && (
                            <span className="text-slate-500">
                              {" "}
                              {m.os_version}
                            </span>
                          )}
                          {lifecycleBadge(m.lifecycle) && (
                            <div className="mt-1">
                              <Pill
                                tone={
                                  m.lifecycle?.status === "ended"
                                    ? "red"
                                    : "amber"
                                }
                                dot
                                title={`${m.lifecycle?.name} is past, or close to, the vendor's end of security updates`}
                              >
                                {lifecycleBadge(m.lifecycle)}
                              </Pill>
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2 text-xs">
                          {m.updates && m.updates.total === 0 ? (
                            <Pill tone="emerald" dot>
                              {updatesText(m.updates)}
                            </Pill>
                          ) : m.updates && m.updates.security > 0 ? (
                            <Pill tone="red">{updatesText(m.updates)}</Pill>
                          ) : m.updates && m.updates.total > 0 ? (
                            <Pill tone="amber">{updatesText(m.updates)}</Pill>
                          ) : (
                            <span className="text-slate-600">
                              {updatesText(m.updates)}
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2 font-mono text-xs tabular-nums">
                          {m.ip_address ?? "–"}
                        </td>
                        <td className="px-3 py-2 tabular-nums">
                          <span className="mr-2 inline-flex align-middle">
                            <HeartbeatDot
                              state={
                                m.stale ? "offline" : stale ? "stale" : "online"
                              }
                              label={
                                m.stale
                                  ? "Not reporting"
                                  : stale
                                    ? "No recent report"
                                    : "Reporting"
                              }
                            />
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
                        <td className="space-x-3 whitespace-nowrap px-3 py-2 text-right">
                          <button
                            className="text-xs text-sky-700 hover:underline"
                            aria-label={`Details for ${labels.get(m.agent_id) ?? m.hostname}`}
                            onClick={() => setDetails(m)}
                          >
                            Details
                          </button>
                          {isAdmin && (
                            <>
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
                            </>
                          )}
                        </td>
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

      {details && (
        <MachineDetails
          machine={details}
          name={labels.get(details.agent_id) ?? details.hostname}
          onClose={() => setDetails(null)}
        />
      )}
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

function AddMachine({ onClose }: { onClose: () => void }) {
  const [os, setOs] = useState<"linux" | "windows" | "macos">("linux");
  const gen = useMutation({ mutationFn: api.createOrgToken });
  const token = gen.data?.org_token;
  const expires = gen.data
    ? new Date(gen.data.expires_at).toLocaleString()
    : "";

  const linux = `sudo VRAS_SERVER=${API_URL} \\\n     VRAS_ORG_TOKEN=${token ?? "…"} \\\n     bash ./agent/linux/install.sh ./vras-agent`;
  const windows = `Invoke-WebRequest -UseBasicParsing ${AGENT_RELEASE_URL}/install.ps1 -OutFile install.ps1\npowershell -NoProfile -ExecutionPolicy Bypass -File .\\install.ps1 -Server ${API_URL} -OrgToken ${token ?? "…"}`;

  const macos = `curl -fsSL ${AGENT_RELEASE_URL}/install-macos.sh -o install-macos.sh\nsudo VRAS_SERVER=${API_URL} \\\n     VRAS_ORG_TOKEN=${token ?? "…"} \\\n     bash ./install-macos.sh`;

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
            {(["linux", "windows", "macos"] as const).map((o) => (
              <button
                key={o}
                role="tab"
                aria-selected={os === o}
                className={`flex-1 rounded px-3 py-1.5 font-medium ${os === o ? "bg-white shadow-sm" : "text-slate-600"}`}
                onClick={() => setOs(o)}
              >
                {o === "linux"
                  ? "Linux"
                  : o === "windows"
                    ? "Windows (Administrator PowerShell)"
                    : "Mac (Terminal)"}
              </button>
            ))}
          </div>
          <CopyBlock
            label="Run on the machine"
            text={os === "linux" ? linux : os === "windows" ? windows : macos}
          />
          {os === "macos" && (
            <p className="text-xs text-slate-600">
              Works on Apple silicon and Intel Macs (it picks the right one and
              checks the download&apos;s SHA-256). The agent is not signed with
              an Apple certificate, so run it with this installer rather than
              opening a browser download. It only reads: Homebrew packages,
              apps, hardware and waiting updates unless you switch on
              &quot;Update now&quot; (add <code>--allow-jobs</code> to the
              installer, or run{" "}
              <code>sudo /usr/local/bin/vras-agent allow-jobs</code> later).
            </p>
          )}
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

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex gap-3 py-1.5 text-sm">
      <dt className="w-36 shrink-0 text-slate-500">{label}</dt>
      <dd className="min-w-0 break-words text-slate-900">{children}</dd>
    </div>
  );
}

const SHOWN_UPDATES = 25;

const MAX_PICKED = 20;

function WaitingUpdates({
  query,
  machine,
  isAdmin,
}: {
  query: UseQueryResult<MachineUpdates | null>;
  machine: Machine;
  isAdmin: boolean;
}) {
  const { org } = useAuth();
  const qc = useQueryClient();
  const [all, setAll] = useState(false);
  const [find, setFind] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [confirm, setConfirm] = useState(false);
  const [sent, setSent] = useState<Job | null>(null);
  const [restart, setRestart] = useState(false);
  const [attempts, setAttempts] = useState(1);
  const [runNow, setRunNow] = useState(false);
  const isLinux = machine.os_type === "linux";
  const isWindows = machine.os_type === "windows";
  const isMac = machine.os_type === "macos";
  const canJobs = isLinux || isWindows || isMac;
  const jobs = useQuery({
    queryKey: ["jobs", org?.id, machine.agent_id],
    queryFn: () => api.jobs(machine.agent_id),
    enabled: isAdmin && canJobs,
    refetchInterval: 30_000,
  });
  const win = useQuery({
    queryKey: ["maintenance", org?.id, "machine", machine.agent_id],
    queryFn: () => api.maintenanceMachine(machine.agent_id),
    enabled: isAdmin && machine.jobs_enabled && canJobs,
    retry: false,
  });
  const held = win.data?.restricted === true && !win.data.open_now;
  const latest = jobs.data?.items[0];
  const active = latest && JOB_ACTIVE.includes(latest.status) ? latest : null;
  const ask = useMutation({
    mutationFn: (dry: boolean) =>
      api.createJob(
        machine.agent_id,
        picked,
        dry,
        pickedKind ?? "upgrade_packages",
        dry
          ? {}
          : {
              ...(restart && machine.reboot_enabled
                ? { reboot: "if_needed" as const }
                : {}),
              ...(attempts > 1 ? { max_attempts: attempts } : {}),
              ...(runNow && held ? { ignore_window: true } : {}),
            },
      ),
    onSuccess: (job) => {
      setConfirm(false);
      setRestart(false);
      setAttempts(1);
      setRunNow(false);
      setSent(job);
      setPicked([]);
      void qc.invalidateQueries({ queryKey: ["jobs"] });
    },
  });
  if (query.isLoading) return null;
  if (query.error) {
    return (
      <div className="mt-4">
        <ErrorBox error={query.error} onRetry={() => void query.refetch()} />
      </div>
    );
  }
  const u = query.data;
  if (!u) {
    return (
      <section className="mt-4 border-t border-slate-100 pt-3">
        <h3 className="text-sm font-semibold">Waiting updates</h3>
        <p className="mt-1 text-sm text-slate-600">
          Not reported. Waiting updates come from agent version 0.4.0 or newer
          on Debian, Ubuntu and Red Hat family Linux machines, from 0.5.0 or
          newer on Windows, and from 0.11.0 or newer on Macs.
        </p>
      </section>
    );
  }
  const term = find.trim().toLowerCase();
  // Searching looks through every listed update, not only the first few that are shown.
  const items = term
    ? u.items.filter((i) =>
        `${i.name} ${i.title ?? ""}`.toLowerCase().includes(term),
      )
    : all
      ? u.items
      : u.items.slice(0, SHOWN_UPDATES);
  const windows = u.manager === "wua";
  const mac = u.manager === "softwareupdate";
  // Linux: every item is a package. Windows: a KB number is a Windows update, repo "winget" is an app. Mac: repo
  // "brew" is a Homebrew package, repo "softwareupdate" an Apple update. One request can hold only one of the
  // two kinds, because they are installed by different tools.
  const kindOf = (i: PendingUpdate): JobKind | null =>
    mac
      ? i.repo === "brew"
        ? "brew_upgrade"
        : i.repo === "softwareupdate"
          ? "install_apple_updates"
          : null
      : !windows
        ? "upgrade_packages"
        : i.repo === "winget"
          ? "winget_upgrade"
          : /^KB\d{4,9}$/.test(i.name)
            ? "install_windows_updates"
            : null;
  const kindByName = new Map(u.items.map((i) => [i.name, kindOf(i)]));
  const pickedKinds = new Set(picked.map((n) => kindByName.get(n)));
  const pickedKind =
    picked.length > 0 && pickedKinds.size === 1
      ? ([...pickedKinds][0] ?? null)
      : null;
  const mixed = pickedKinds.size > 1;
  const canAsk =
    isAdmin &&
    canJobs &&
    machine.jobs_enabled &&
    windows === isWindows &&
    mac === isMac;
  const toggle = (name: string) =>
    setPicked((p) =>
      p.includes(name) ? p.filter((x) => x !== name) : [...p, name],
    );
  // "Select all shown" takes the listed updates of one kind (the kind already picked, else the first one listed),
  // because a request holds only one kind, and never more than the request limit.
  const selectable = items.filter((i) => kindOf(i) !== null);
  const wantKind = pickedKind ?? (selectable[0] ? kindOf(selectable[0]) : null);
  const selectAll = () =>
    setPicked((p) => {
      const add = selectable
        .filter((i) => kindOf(i) === wantKind && !p.includes(i.name))
        .map((i) => i.name);
      return [...p, ...add].slice(0, MAX_PICKED);
    });
  return (
    <section className="mt-4 border-t border-slate-100 pt-3">
      <h3 className="text-sm font-semibold">Waiting updates</h3>
      <p className="mt-1 text-sm text-slate-600">
        {u.total === 0
          ? "Nothing is waiting."
          : `${u.total} waiting${u.security_known ? `, ${u.security_total} of them security updates` : " (this system cannot say which are security updates)"}.`}{" "}
        <span className="text-slate-500">
          {windows
            ? `Checked ${timeAgo(u.checked_at)} with Windows Update (about every 6 hours; drivers and Defender definition updates are not listed).`
            : mac
              ? `Checked ${timeAgo(u.checked_at)} with Apple Software Update and Homebrew (about every 6 hours). Apple does not say which updates are security fixes, and Homebrew's list is only as fresh as its last "brew update".`
              : `Checked ${timeAgo(u.checked_at)} with ${u.manager}, from the package lists the machine already has.`}
        </span>
      </p>
      {u.items.length > 8 && (
        <input
          type="search"
          className="mt-2 w-full rounded border border-slate-300 px-2 py-1 text-sm"
          placeholder={`Find among ${u.items.length} updates (name or title)`}
          aria-label="Find an update"
          value={find}
          onChange={(e) => setFind(e.target.value)}
        />
      )}
      {canAsk && !active && selectable.length > 1 && (
        <div className="mt-2 flex flex-wrap items-center gap-3 text-xs">
          <button
            className="text-sky-700 hover:underline"
            onClick={selectAll}
            disabled={wantKind === null}
          >
            Select all {term ? "found" : "shown"} (up to {MAX_PICKED})
          </button>
          {picked.length > 0 && (
            <button
              className="text-sky-700 hover:underline"
              onClick={() => setPicked([])}
            >
              Clear selection ({picked.length})
            </button>
          )}
        </div>
      )}
      {term && items.length === 0 && (
        <p className="mt-2 text-xs text-slate-500">
          No update matches “{find.trim()}”.
        </p>
      )}
      {items.length > 0 && (
        <ul className="mt-2 max-h-80 divide-y divide-slate-100 overflow-y-auto text-sm">
          {items.map((i) => (
            <li key={`${i.name}/${i.arch ?? ""}`} className="py-1.5">
              {canAsk && !active && kindOf(i) !== null && (
                <input
                  type="checkbox"
                  className="mr-2 align-middle"
                  aria-label={`Select ${i.name}`}
                  checked={picked.includes(i.name)}
                  disabled={
                    !picked.includes(i.name) && picked.length >= MAX_PICKED
                  }
                  onChange={() => toggle(i.name)}
                />
              )}
              <span className="font-medium">
                {(windows || mac) && i.title ? i.title : i.name}
              </span>
              {i.security && (
                <span className="ml-2 rounded bg-red-100 px-1.5 py-0.5 text-xs font-medium text-red-800">
                  security
                </span>
              )}
              {i.severity && (
                <span className="ml-2 rounded bg-amber-100 px-1.5 py-0.5 text-xs font-medium text-amber-900">
                  Microsoft: {i.severity}
                </span>
              )}
              {i.reboot_required && (
                <span className="ml-2 rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-700">
                  restart needed
                </span>
              )}
              {windows && i.repo === "winget" ? (
                <div className="text-xs text-slate-600">
                  <span className="font-mono">{i.name}</span> ·{" "}
                  {i.installed_version ? `${i.installed_version} → ` : "to "}
                  <span className="font-mono">{i.available_version}</span> · app
                  upgrade (winget)
                </div>
              ) : mac && i.repo === "brew" ? (
                <div className="text-xs text-slate-600">
                  {i.installed_version ? `${i.installed_version} → ` : "to "}
                  <span className="font-mono">{i.available_version}</span> ·
                  Homebrew
                </div>
              ) : mac ? (
                <div className="text-xs text-slate-600">
                  <span className="font-mono">{i.available_version}</span> ·
                  Apple Software Update
                </div>
              ) : windows ? (
                <div className="text-xs text-slate-600">
                  {i.title && i.name !== i.title && (
                    <span className="font-mono">{i.name}</span>
                  )}
                  {i.cve_ids && i.cve_ids.length > 0 && (
                    <>
                      {i.title && i.name !== i.title ? " · " : ""}
                      Microsoft lists {i.cve_ids.length}{" "}
                      {i.cve_ids.length === 1 ? "CVE" : "CVEs"}:{" "}
                      {i.cve_ids.slice(0, 3).join(", ")}
                      {i.cve_ids.length > 3 &&
                        ` and ${i.cve_ids.length - 3} more`}
                    </>
                  )}
                </div>
              ) : (
                <div className="text-xs text-slate-600">
                  {i.installed_version ? `${i.installed_version} → ` : "to "}
                  <span className="font-mono">{i.available_version}</span>
                </div>
              )}
              {i.clears.length > 0 && (
                <div className="text-xs text-emerald-800">
                  Clears {i.clears.length} open{" "}
                  {i.clears.length === 1 ? "finding" : "findings"}:{" "}
                  {i.clears
                    .slice(0, 3)
                    .map((c) => `${c.cve_id} (${c.severity})`)
                    .join(", ")}
                  {i.clears.length > 3 && ` and ${i.clears.length - 3} more`}
                </div>
              )}
              {i.related > 0 && (
                <div className="text-xs text-slate-500">
                  {i.related} other open{" "}
                  {i.related === 1 ? "finding" : "findings"} on this package may
                  also be fixed.
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      {!term && !all && u.items.length > SHOWN_UPDATES && (
        <button
          className="mt-2 text-xs text-sky-700 hover:underline"
          onClick={() => setAll(true)}
        >
          Show all {u.items.length}
        </button>
      )}
      {u.truncated && (
        <p className="mt-2 text-xs text-slate-500">
          Only the first {u.items.length} of {u.total} are listed.
        </p>
      )}
      {isAdmin && canJobs && windows === isWindows && mac === isMac && (
        <div className="mt-3 rounded-md bg-slate-50 p-3 text-sm">
          <h4 className="font-semibold">Update now</h4>
          {!machine.jobs_enabled ? (
            <p className="mt-1 text-slate-600">
              This machine has not been set up to take updates from VRAS. To
              allow it, run{" "}
              <code className="rounded bg-white px-1 font-mono text-xs">
                {isWindows
                  ? ".\\install.ps1 -AllowJobs"
                  : isMac
                    ? "sudo /usr/local/bin/vras-agent allow-jobs"
                    : "sudo vras-agent allow-jobs"}
              </code>{" "}
              on it
              {isWindows ? " as administrator" : ""} (agent 0.6.0 or newer on
              Linux, 0.7.0 on Windows, 0.12.0 on Macs). It is off unless you do.
            </p>
          ) : active ? (
            <p className="mt-1 text-slate-700">
              An update request is in progress:{" "}
              <JobBadge status={active.status} />{" "}
              <Link to="/jobs" className="text-sky-700 hover:underline">
                See it on the Jobs page
              </Link>
              .
            </p>
          ) : (
            <>
              <p className="mt-1 text-slate-600">
                {isMac
                  ? "Tick Homebrew packages or Apple updates, not both in one request, then ask. Use Preview only first: it shows what would change and changes nothing. Apple updates that need no restart (Safari, Command Line Tools) are reliable; macOS system updates are best effort and often need an administrator's password, which a background job does not have."
                  : isWindows
                    ? "Tick Windows updates (KB numbers) or apps to upgrade with winget, not both in one request, then ask. It only installs what you tick and skips an update that needs someone to answer a question or accept a licence."
                    : "Tick the updates to install, then ask. It only upgrades what you tick (plus what those need), and stops without changing anything if the update would install or remove other packages, such as a new kernel."}{" "}
                It restarts the machine only if you ask for that when you save
                the request and the machine&rsquo;s owner allowed it.
              </p>
              {win.data?.restricted && (
                <p
                  role="note"
                  className={`mt-2 rounded px-2 py-1 text-xs ${win.data.open_now ? "bg-emerald-50 text-emerald-900" : "bg-amber-50 text-amber-900"}`}
                >
                  {win.data.open_now
                    ? `A maintenance window is open now${win.data.closes_at ? ` until ${new Date(win.data.closes_at).toLocaleTimeString()}` : ""}.`
                    : `Maintenance window: approved updates wait until it opens${win.data.opens_at ? ` (${new Date(win.data.opens_at).toLocaleString()})` : ""}.`}{" "}
                  {win.data.windows.join("; ")}
                </p>
              )}
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <button
                  className="btn-primary"
                  disabled={picked.length === 0 || mixed || ask.isPending}
                  onClick={() => {
                    setSent(null);
                    setConfirm(true);
                  }}
                >
                  Update selected now
                  {picked.length > 0 && ` (${picked.length})`}
                </button>
                <button
                  className="btn-secondary"
                  disabled={picked.length === 0 || mixed || ask.isPending}
                  onClick={() => {
                    setSent(null);
                    ask.mutate(true);
                  }}
                >
                  Preview only
                </button>
                {mixed && (
                  <span role="alert" className="text-xs text-amber-800">
                    {isMac
                      ? "Homebrew packages and Apple updates are installed by different tools: tick one kind per request."
                      : "Windows updates and apps are installed by different tools: tick one kind per request."}
                  </span>
                )}
                {picked.length >= MAX_PICKED && (
                  <span className="text-xs text-slate-500">
                    At most {MAX_PICKED} at a time.
                  </span>
                )}
              </div>
            </>
          )}
          {sent && (
            <p role="status" className="mt-2 text-emerald-800">
              {sent.dry_run
                ? "Preview requested. The machine will simulate the update within about 5 minutes; the result appears on the Jobs page."
                : sent.can_approve
                  ? "Request saved. Approve it on the Jobs page to send it."
                  : "Request saved. Another admin has to approve it on the Jobs page."}{" "}
              <Link to="/jobs" className="text-sky-700 hover:underline">
                Open Jobs
              </Link>
            </p>
          )}
          {ask.error && !confirm && (
            <div className="mt-2">
              <ErrorBox error={ask.error} />
            </div>
          )}
        </div>
      )}
      {confirm && (
        <Modal
          title={
            pickedKind === "install_windows_updates"
              ? "Install these Windows updates now?"
              : pickedKind === "install_apple_updates"
                ? "Install these Apple updates now?"
                : pickedKind === "winget_upgrade"
                  ? "Upgrade these apps now?"
                  : pickedKind === "brew_upgrade"
                    ? "Upgrade these Homebrew packages now?"
                    : "Update these packages now?"
          }
          onClose={() => {
            setConfirm(false);
            ask.reset();
          }}
        >
          <p className="text-sm text-slate-700">
            <strong>{machine.display_name ?? machine.hostname}</strong> will be
            asked to{" "}
            {pickedKind === "install_windows_updates" ||
            pickedKind === "install_apple_updates"
              ? "install"
              : "upgrade"}
            :
          </p>
          <p className="mt-1 font-mono text-xs">{picked.join(" ")}</p>
          <p className="mt-2 text-sm text-slate-700">
            This only saves a request. An admin must approve it on the Jobs page
            (someone other than you, if your organization has more than one
            admin) before anything reaches the machine.
          </p>
          <div className="mt-3 space-y-2 rounded bg-slate-50 p-3 text-sm">
            {machine.reboot_enabled ? (
              <label className="flex items-start gap-2">
                <input
                  type="checkbox"
                  className="mt-1"
                  checked={restart}
                  onChange={(e) => setRestart(e.target.checked)}
                />
                <span>
                  Restart afterwards if the update needs it
                  <span className="block text-xs text-slate-500">
                    Ten minutes&rsquo; warning on screen first. No restart
                    happens if none is needed.
                  </span>
                </span>
              </label>
            ) : (
              <p className="text-xs text-slate-500">
                This machine will not restart. To let VRAS restart it after
                updates, run{" "}
                <code className="font-mono">
                  {isWindows
                    ? ".\\install.ps1 -AllowJobs -AllowReboot"
                    : isMac
                      ? "sudo /usr/local/bin/vras-agent allow-jobs --allow-reboot"
                      : "sudo vras-agent allow-jobs --allow-reboot"}
                </code>{" "}
                on it.
              </p>
            )}
            <div>
              <label htmlFor="job-attempts" className="mr-2">
                If it fails for a temporary reason (busy package manager, no
                network), try
              </label>
              <select
                id="job-attempts"
                className="input inline-block w-auto"
                value={attempts}
                onChange={(e) => setAttempts(Number(e.target.value))}
              >
                <option value={1}>once only</option>
                <option value={2}>up to 2 times</option>
                <option value={3}>up to 3 times</option>
              </select>
              <span className="ml-1 text-xs text-slate-500">
                (30 minutes apart)
              </span>
            </div>
            {held && (
              <label className="flex items-start gap-2">
                <input
                  type="checkbox"
                  className="mt-1"
                  checked={runNow}
                  onChange={(e) => setRunNow(e.target.checked)}
                />
                <span>
                  Run now even outside the maintenance window
                  <span className="block text-xs text-slate-500">
                    The window is closed. Without this the update waits for it.
                    Your choice is recorded in the audit log.
                  </span>
                </span>
              </label>
            )}
          </div>
          {ask.error && (
            <div className="mt-3">
              <ErrorBox error={ask.error} />
            </div>
          )}
          <div className="mt-5 flex justify-end gap-2">
            <button className="btn-secondary" onClick={() => setConfirm(false)}>
              Back
            </button>
            <button
              className="btn-primary"
              disabled={ask.isPending}
              onClick={() => ask.mutate(false)}
            >
              {ask.isPending ? "Saving…" : "Save the request"}
            </button>
          </div>
        </Modal>
      )}
    </section>
  );
}

function MachineDetails({
  machine,
  name,
  onClose,
}: {
  machine: Machine;
  name: string;
  onClose: () => void;
}) {
  const q = useQuery({
    queryKey: ["machine-hardware", machine.agent_id],
    queryFn: () => api.machineHardware(machine.agent_id),
  });
  const hw = q.data;
  const life = machine.lifecycle;
  const upd = useQuery({
    queryKey: ["machine-updates", machine.agent_id],
    queryFn: () => api.machineUpdates(machine.agent_id),
  });
  const { org } = useAuth();
  const isAdmin = atLeast(org?.role, "admin");
  const none = <span className="text-slate-400">not reported</span>;
  return (
    <Modal title={name} onClose={onClose}>
      {q.isLoading ? (
        <Spinner />
      ) : q.error ? (
        <ErrorBox error={q.error} onRetry={() => void q.refetch()} />
      ) : (
        <dl className="divide-y divide-slate-100">
          <Row label="Operating system">
            {hw?.os_name ?? machine.os_version ?? none}
            {hw?.os_edition && (
              <span className="text-slate-500"> ({hw.os_edition})</span>
            )}
          </Row>
          {hw?.os_build && <Row label="Build">{hw.os_build}</Row>}
          <Row label="Vendor support">
            {life ? (
              <>
                {life.name}:{" "}
                {life.status === "supported" &&
                  (life.ends_on
                    ? `security updates until ${life.ends_on}`
                    : "supported")}
                {life.status === "ending_soon" &&
                  `support ends ${life.ends_on ?? "soon"}`}
                {life.status === "ended" &&
                  (life.ends_on
                    ? `ended ${life.ends_on}: no more security updates`
                    : "ended: no more security updates")}
              </>
            ) : (
              <span className="text-slate-500">
                not known for this operating system
              </span>
            )}
          </Row>
          {hw ? (
            <>
              <Row label="Manufacturer">{hw.manufacturer ?? none}</Row>
              <Row label="Model">{hw.model ?? none}</Row>
              <Row label="Serial number">{hw.serial_number ?? none}</Row>
              <Row label="Processor">
                {hw.cpu_model ?? none}
                {hw.cpu_cores !== null && (
                  <span className="text-slate-500">
                    {" "}
                    · {hw.cpu_cores} {hw.cpu_cores === 1 ? "core" : "cores"}
                  </span>
                )}
              </Row>
              <Row label="Memory">
                {hw.ram_mb !== null ? formatRam(hw.ram_mb) : none}
              </Row>
              <Row label="Disks">
                {hw.disks && hw.disks.length > 0 ? (
                  <ul>
                    {hw.disks.map((d) => (
                      <li key={d.name}>
                        <span className="font-mono text-xs">{d.name}</span>:{" "}
                        {formatGb(d.free_gb)} free of {formatGb(d.total_gb)}
                      </li>
                    ))}
                  </ul>
                ) : (
                  none
                )}
              </Row>
              <Row label="MAC addresses">
                {hw.mac_addresses && hw.mac_addresses.length > 0 ? (
                  <span className="font-mono text-xs">
                    {hw.mac_addresses.join(", ")}
                  </span>
                ) : (
                  none
                )}
              </Row>
              <Row label="Running for">{formatUptime(hw.uptime_seconds)}</Row>
              <Row label="Restart needed">
                {hw.reboot_required === null ? (
                  <span className="text-slate-500">cannot tell</span>
                ) : hw.reboot_required ? (
                  <span className="font-medium text-amber-800">
                    Yes: updates are waiting for a restart
                  </span>
                ) : (
                  "No"
                )}
              </Row>
              <Row label="Details from">{timeAgo(hw.updated_at)}</Row>
            </>
          ) : (
            <p className="py-3 text-sm text-slate-600">
              No hardware details yet. They arrive with the next report from
              agent version 0.3.0 or newer; machines running an older agent show
              only their operating system.
            </p>
          )}
        </dl>
      )}
      <WaitingUpdates query={upd} machine={machine} isAdmin={isAdmin} />
      <div className="mt-5 flex justify-end">
        <button className="btn-primary" onClick={onClose}>
          Close
        </button>
      </div>
    </Modal>
  );
}
