import {
  keepPreviousData,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { Fragment, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Link } from "../lib/router";
import { useAuth } from "../auth/AuthProvider";
import {
  GroupSelect,
  useGroupParam,
  useGroups,
} from "../components/GroupSelect";
import {
  EmptyState,
  ErrorBox,
  PageHeader,
  SeverityBadge,
  Spinner,
  StatCard,
} from "../components/ui";
import { api } from "../lib/api";
import { atLeast, saveBlob, timeAgo } from "../lib/format";
import type {
  AdvisorySeverity,
  PackageEcosystem,
  PackageItem,
  PackageOrigin,
  PackageStatus,
  PackagesFilters,
} from "../lib/types";

const PAGE_SIZE = 50;

const STATUS_LABELS: Record<PackageStatus, string> = {
  vulnerable: "With advisories",
  clean: "Checked, no advisories",
  unchecked: "Not checked yet",
  all: "All packages",
};

const ORIGIN_LABELS: Record<PackageOrigin, string> = {
  all: "Installed and project files",
  installed: "Installed on the machine",
  project: "Project folders only",
};

const ECOSYSTEMS: { value: PackageEcosystem; label: string }[] = [
  { value: "PyPI", label: "Python (PyPI)" },
  { value: "npm", label: "JavaScript (npm)" },
  { value: "Go", label: "Go" },
  { value: "Maven", label: "Java (Maven)" },
  { value: "crates.io", label: "Rust (crates.io)" },
];

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

function AdvisoryBadge({ severity }: { severity: AdvisorySeverity }) {
  if (severity === "UNKNOWN")
    return (
      <span
        className="inline-block rounded bg-slate-100 px-2 py-0.5 text-xs font-semibold text-slate-600 ring-1 ring-inset ring-slate-300"
        title="The advisory does not say how serious it is"
      >
        UNRATED
      </span>
    );
  return <SeverityBadge severity={severity} />;
}

function Exploited() {
  return (
    <span
      className="ml-2 inline-block rounded bg-red-700 px-1.5 py-0.5 text-xs font-semibold text-white"
      title="At least one advisory has a CVE on CISA's list of vulnerabilities attackers are using now"
    >
      Exploited
    </span>
  );
}

function Details({ item }: { item: PackageItem }) {
  return (
    <div className="space-y-3 text-sm">
      <ul className="space-y-2">
        {item.advisories.map((a) => (
          <li key={a.id} className="flex flex-wrap items-start gap-2">
            <AdvisoryBadge severity={a.severity} />
            <div className="min-w-0 flex-1">
              <a
                className="font-mono text-xs text-sky-700 hover:underline"
                href={a.url}
                target="_blank"
                rel="noopener noreferrer"
              >
                {a.id}
              </a>
              {a.aliases.length > 0 && (
                <span className="ml-2 font-mono text-xs text-slate-500">
                  {a.aliases.join(", ")}
                </span>
              )}
              {a.known_exploited && <Exploited />}
              <p className="text-slate-700">{a.summary || "No summary."}</p>
              <p className="text-xs text-slate-500">
                {a.fixed_version
                  ? `Fixed in ${a.fixed_version}.`
                  : "No fixed version is listed."}
              </p>
            </div>
          </li>
        ))}
      </ul>
      {item.projects.length > 0 && (
        <div className="text-slate-600">
          <p>Found in project files:</p>
          <ul className="ml-4 list-disc font-mono text-xs">
            {item.projects.map((p) => (
              <li key={`${p.agent_id}${p.folder}`}>
                {p.hostname}
                {p.folder ? `: ${p.folder}` : ""}
              </li>
            ))}
          </ul>
        </div>
      )}
      {item.machines.length > 0 && (
        <p className="text-slate-600">
          On:{" "}
          {item.machines.map((m, i) => (
            <Fragment key={m.agent_id}>
              {i > 0 && ", "}
              {item.origins.includes("installed") ? (
                <Link
                  className="text-sky-700 hover:underline"
                  to={`/software?agent_id=${m.agent_id}&source=${item.ecosystem === "npm" ? "npm" : "pip"}`}
                >
                  {m.hostname}
                </Link>
              ) : (
                m.hostname
              )}
            </Fragment>
          ))}
          {item.machine_count > item.machines.length &&
            ` and ${item.machine_count - item.machines.length} more`}
        </p>
      )}
    </div>
  );
}

export function Packages() {
  const { org } = useAuth();
  const queryClient = useQueryClient();
  const canExport = atLeast(org?.role, "analyst");
  const isAdmin = atLeast(org?.role, "admin");
  const [params, setParams] = useSearchParams();
  const status = (params.get("status") ?? "vulnerable") as PackageStatus;
  const agentId = params.get("agent_id") ?? "";
  const origin = (params.get("origin") ?? "all") as PackageOrigin;
  const ecosystem = (params.get("ecosystem") ?? "") as PackageEcosystem | "";
  const [group, setGroup] = useGroupParam();
  const hasGroups = (useGroups().data?.length ?? 0) > 0;
  const page = Math.max(1, Number(params.get("page") ?? 1) || 1);
  const [searchInput, setSearchInput] = useState(params.get("search") ?? "");
  const search = useDebounced(searchInput.trim(), 350);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [note, setNote] = useState("");
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState("");

  function setParam(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== "page") next.delete("page");
    setParams(next, { replace: true });
  }

  useEffect(() => {
    if ((params.get("search") ?? "") !== search) {
      const next = new URLSearchParams(params);
      if (search) next.set("search", search);
      else next.delete("search");
      next.delete("page");
      setParams(next, { replace: true });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search]);

  const filters: PackagesFilters = {
    status,
    origin,
    ecosystem,
    search: params.get("search") ?? "",
    agent_id: agentId,
    group_id: group,
    page,
    page_size: PAGE_SIZE,
  };
  const list = useQuery({
    queryKey: ["packages", org?.id, filters],
    queryFn: () => api.packages(filters),
    placeholderData: keepPreviousData,
  });
  const machines = useQuery({
    queryKey: ["machines", org?.id],
    queryFn: api.machines,
  });
  const machineOptions = (machines.data?.items ?? []).filter(
    (m) => !group || m.groups.some((g) => g.id === group),
  );

  const check = useMutation({
    mutationFn: api.checkPackages,
    onSuccess: (r) => {
      setNote(
        r.asked === 0
          ? "Everything has already been checked."
          : `Asked about ${r.asked} package version${r.asked === 1 ? "" : "s"}: ${r.recorded} answered${r.skipped ? `, ${r.skipped} left for the next try` : ""}.${r.more_to_check ? " More are waiting; press Check now again." : ""}`,
      );
      void queryClient.invalidateQueries({ queryKey: ["packages"] });
    },
  });

  async function downloadSbom() {
    setExporting(true);
    setExportError("");
    try {
      const { blob, filename } = await api.sbom(
        agentId || undefined,
        group || undefined,
      );
      saveBlob(blob, filename);
    } catch (e) {
      setExportError(e instanceof Error ? e.message : "Download failed.");
    } finally {
      setExporting(false);
    }
  }

  const data = list.data;
  const s = data?.summary;
  const totalPages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1;
  const key = (i: PackageItem) =>
    `${i.ecosystem}\u0000${i.name}\u0000${i.version}`;
  const scopeLabel = agentId
    ? "this machine"
    : group
      ? "this group"
      : "everything";

  return (
    <>
      <PageHeader
        title="Packages"
        subtitle="Libraries on your machines (Python and npm packages installed there, plus the libraries named in project folders an owner chose to share), checked against OSV.dev advisories for the exact version. Kept apart from Risks so library advisories never bury the operating-system updates that matter most."
        actions={
          <>
            {isAdmin && (
              <button
                className="btn-secondary"
                onClick={() => check.mutate()}
                disabled={check.isPending}
              >
                {check.isPending ? "Checking…" : "Check now"}
              </button>
            )}
            {canExport && (
              <button
                className="btn-secondary"
                onClick={() => void downloadSbom()}
                disabled={exporting}
                title={`A CycloneDX software bill of materials for ${scopeLabel}, listing every package, including libraries from project folders`}
              >
                {exporting ? "Preparing…" : "Download SBOM"}
              </button>
            )}
          </>
        }
      />
      {note && (
        <p role="status" className="mb-3 text-sm text-slate-700">
          {note}
        </p>
      )}
      {check.error && (
        <div className="mb-3">
          <ErrorBox error={check.error} />
        </div>
      )}
      {exportError && (
        <p role="alert" className="mb-3 text-sm text-red-700">
          {exportError}
        </p>
      )}

      {s && (
        <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <StatCard
            label="Packages"
            value={s.packages}
            hint="distinct versions"
          />
          <StatCard
            label="With advisories"
            value={s.vulnerable}
            tone={s.vulnerable > 0 ? "HIGH" : undefined}
            hint={`${s.advisories} advisor${s.advisories === 1 ? "y" : "ies"} on ${s.machines_affected} machine${s.machines_affected === 1 ? "" : "s"}`}
          />
          <StatCard
            label="Exploited"
            value={s.exploited}
            tone={s.exploited > 0 ? "CRITICAL" : undefined}
            hint="on CISA's list"
          />
          <StatCard
            label="Not checked yet"
            value={s.unchecked}
            hint={
              s.unchecked > 0
                ? "Checked daily, or press Check now"
                : "All checked"
            }
          />
          <StatCard
            label="Last checked"
            value={s.last_checked_at ? timeAgo(s.last_checked_at) : "never"}
          />
        </div>
      )}

      {s && s.project_truncated > 0 && (
        <p role="status" className="mb-3 text-sm text-amber-800">
          {s.project_truncated === 1
            ? "One machine has more libraries in its project folders than the agent sends"
            : `${s.project_truncated} machines have more libraries in their project folders than the agent sends`}
          , so some are not listed. Choose narrower folders with{" "}
          <code>vras-agent scan-paths</code>.
        </p>
      )}

      <div
        className={`card mb-4 grid gap-3 p-3 sm:grid-cols-2 ${hasGroups ? "lg:grid-cols-6" : "lg:grid-cols-5"}`}
      >
        <div>
          <label htmlFor="p-search" className="label">
            Search
          </label>
          <input
            id="p-search"
            className="input"
            placeholder="package, version, folder or advisory"
            maxLength={100}
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
          />
        </div>
        <div>
          <label htmlFor="p-status" className="label">
            Show
          </label>
          <select
            id="p-status"
            className="input"
            value={status}
            onChange={(e) =>
              setParam(
                "status",
                e.target.value === "vulnerable" ? "" : e.target.value,
              )
            }
          >
            {(Object.keys(STATUS_LABELS) as PackageStatus[]).map((k) => (
              <option key={k} value={k}>
                {STATUS_LABELS[k]}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="p-origin" className="label">
            Found
          </label>
          <select
            id="p-origin"
            className="input"
            value={origin}
            onChange={(e) =>
              setParam("origin", e.target.value === "all" ? "" : e.target.value)
            }
          >
            {(Object.keys(ORIGIN_LABELS) as PackageOrigin[]).map((k) => (
              <option key={k} value={k}>
                {ORIGIN_LABELS[k]}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="p-eco" className="label">
            Language
          </label>
          <select
            id="p-eco"
            className="input"
            value={ecosystem}
            onChange={(e) => setParam("ecosystem", e.target.value)}
          >
            <option value="">All languages</option>
            {ECOSYSTEMS.map((e) => (
              <option key={e.value} value={e.value}>
                {e.label}
              </option>
            ))}
          </select>
        </div>
        <GroupSelect id="p-group" value={group} onChange={setGroup} />
        <div>
          <label htmlFor="p-machine" className="label">
            Machine
          </label>
          <select
            id="p-machine"
            className="input"
            value={agentId}
            onChange={(e) => setParam("agent_id", e.target.value)}
          >
            <option value="">All machines</option>
            {machineOptions.map((m) => (
              <option key={m.agent_id} value={m.agent_id}>
                {m.display_name ?? m.hostname}
              </option>
            ))}
          </select>
        </div>
      </div>

      {list.isLoading ? (
        <Spinner />
      ) : list.error ? (
        <ErrorBox error={list.error} onRetry={() => void list.refetch()} />
      ) : data && data.items.length === 0 ? (
        s && s.packages === 0 ? (
          <EmptyState title="No packages reported yet">
            The agent lists the Python and npm packages installed on each
            machine. To also check a project's own libraries, the machine's
            owner can run <code>vras-agent scan-paths add FOLDER</code>. They
            appear here after the machine's next report.
          </EmptyState>
        ) : status === "vulnerable" && s && s.unchecked === 0 && !search ? (
          <EmptyState title="No advisories found">
            Every package version was checked and none has a known advisory.
            Choose "All packages" to see the list.
          </EmptyState>
        ) : (
          <EmptyState title="No packages match these filters">
            Try clearing a filter.
          </EmptyState>
        )
      ) : (
        data && (
          <div
            className={`card overflow-hidden ${list.isFetching ? "opacity-70" : ""}`}
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Package</th>
                    <th className="px-3 py-2">Version</th>
                    <th className="px-3 py-2">Worst advisory</th>
                    <th className="px-3 py-2 text-right">Advisories</th>
                    <th className="px-3 py-2 text-right">Machines</th>
                    <th className="px-3 py-2">Upgrade to</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {data.items.map((i) => (
                    <Fragment key={key(i)}>
                      <tr
                        className={`${i.advisories.length || i.projects.length ? "cursor-pointer hover:bg-slate-50" : ""}`}
                        onClick={() =>
                          (i.advisories.length || i.projects.length) &&
                          setExpanded(expanded === key(i) ? null : key(i))
                        }
                      >
                        <td className="px-3 py-2">
                          {i.advisories.length || i.projects.length ? (
                            <button
                              className="text-left text-sky-700 hover:underline"
                              aria-expanded={expanded === key(i)}
                              aria-label={`Advisories for ${i.name} ${i.version}`}
                            >
                              {i.name}
                            </button>
                          ) : (
                            i.name
                          )}
                          <span className="ml-2 text-xs text-slate-400">
                            {i.ecosystem}
                          </span>
                          {i.origins.includes("project") && (
                            <span
                              className="ml-2 rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-600"
                              title="Named in a dependency file of a project folder the machine's owner chose"
                            >
                              project
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2 font-mono text-xs">
                          {i.version}
                        </td>
                        <td className="px-3 py-2">
                          {i.top_severity ? (
                            <>
                              <AdvisoryBadge severity={i.top_severity} />
                              {i.known_exploited && <Exploited />}
                            </>
                          ) : (
                            <span className="text-xs text-slate-500">
                              {i.checked ? "None" : "Not checked yet"}
                            </span>
                          )}
                        </td>
                        <td className="px-3 py-2 text-right tabular-nums">
                          {i.advisories.length || "—"}
                        </td>
                        <td className="px-3 py-2 text-right tabular-nums">
                          {i.machine_count}
                        </td>
                        <td className="px-3 py-2 font-mono text-xs">
                          {i.fix_version ?? (
                            <span className="text-slate-400">
                              {i.advisories.length ? "no single fix" : "—"}
                            </span>
                          )}
                        </td>
                      </tr>
                      {expanded === key(i) && (
                        <tr className="bg-slate-50">
                          <td colSpan={6} className="px-4 py-3">
                            <Details item={i} />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="flex items-center justify-between border-t border-slate-200 px-3 py-2 text-sm">
              <span className="text-slate-600">
                {data.total.toLocaleString()} package version
                {data.total === 1 ? "" : "s"}
              </span>
              <div className="flex items-center gap-2">
                <button
                  className="btn-secondary"
                  disabled={page <= 1}
                  onClick={() => setParam("page", String(page - 1))}
                >
                  Previous
                </button>
                <span className="tabular-nums text-slate-600">
                  {page} / {totalPages}
                </span>
                <button
                  className="btn-secondary"
                  disabled={page >= totalPages}
                  onClick={() => setParam("page", String(page + 1))}
                >
                  Next
                </button>
              </div>
            </div>
          </div>
        )
      )}
    </>
  );
}
