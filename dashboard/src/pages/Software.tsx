import { keepPreviousData, useQuery } from "@tanstack/react-query";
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
} from "../components/ui";
import { api } from "../lib/api";
import {
  atLeast,
  downloadCsv,
  machineDetail,
  machineLabels,
  presentFamilies,
} from "../lib/format";
import {
  INSTALL_SOURCES,
  INSTALL_SOURCE_LABELS,
  OS_FAMILIES,
  OS_FAMILY_LABELS,
  type InstallSource,
  type OsFamily,
  type SoftwareFilters,
  type SoftwareItem,
} from "../lib/types";

const PAGE_SIZE = 50;

function useDebounced<T>(value: T, ms: number): T {
  const [v, setV] = useState(value);
  useEffect(() => {
    const t = setTimeout(() => setV(value), ms);
    return () => clearTimeout(t);
  }, [value, ms]);
  return v;
}

function Machines({ item, group }: { item: SoftwareItem; group: string }) {
  const { org } = useAuth();
  const q = useQuery({
    queryKey: [
      "software-machines",
      org?.id,
      item.name,
      item.version,
      item.install_source,
      group,
    ],
    queryFn: () =>
      api.softwareMachines(item.name, item.version, item.install_source, group),
  });
  if (q.isLoading) return <Spinner />;
  if (q.error)
    return <ErrorBox error={q.error} onRetry={() => void q.refetch()} />;
  return (
    <ul className="grid gap-1 text-sm sm:grid-cols-2 lg:grid-cols-3">
      {q.data!.machines.map((m) => (
        <li key={m.agent_id}>
          <Link
            className="text-sky-700 hover:underline"
            to={`/risks?agent_id=${m.agent_id}`}
          >
            {m.hostname}
          </Link>
          {m.open_findings > 0 && (
            <span className="ml-2 text-xs text-slate-500">
              {m.open_findings} open finding{m.open_findings === 1 ? "" : "s"}
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}

export function Software() {
  const { org } = useAuth();
  const [params, setParams] = useSearchParams();
  const os = (params.get("os") ?? "") as OsFamily | "";
  const source = (params.get("source") ?? "") as InstallSource | "";
  const agentId = params.get("agent_id") ?? "";
  const [group, setGroup] = useGroupParam();
  const hasGroups = (useGroups().data?.length ?? 0) > 0;
  const page = Math.max(1, Number(params.get("page") ?? 1) || 1);
  const [searchInput, setSearchInput] = useState(params.get("search") ?? "");
  const search = useDebounced(searchInput.trim(), 350);
  const [expanded, setExpanded] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportNote, setExportNote] = useState("");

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

  const filters: SoftwareFilters = {
    search: params.get("search") ?? "",
    os,
    install_source: source,
    agent_id: agentId,
    group_id: group,
    page,
    page_size: PAGE_SIZE,
  };
  const list = useQuery({
    queryKey: ["software", org?.id, filters],
    queryFn: () => api.software(filters),
    placeholderData: keepPreviousData,
  });
  const machines = useQuery({
    queryKey: ["machines", org?.id],
    queryFn: api.machines,
  });
  const allMachines = machines.data?.items ?? [];
  const labels = machineLabels(allMachines);
  const osOptions = presentFamilies(allMachines, OS_FAMILIES);
  const machineOptions = allMachines
    .filter((m) => !os || m.os_families.includes(os))
    .filter((m) => !group || m.groups.some((g) => g.id === group));

  async function exportCsv() {
    setExporting(true);
    setExportNote("");
    try {
      const res = await api.softwareExport(filters);
      downloadCsv(
        `vras-software-${new Date().toISOString().slice(0, 10)}.csv`,
        [
          [
            "machine",
            "os",
            "software",
            "version",
            "vendor",
            "source",
            "source_package",
          ],
          ...res.items.map((r) => [
            r.hostname,
            r.os_type,
            r.name,
            r.version,
            r.vendor ?? "",
            INSTALL_SOURCE_LABELS[r.install_source],
            r.source_package ?? "",
          ]),
        ],
      );
      if (res.truncated)
        setExportNote(
          `The file holds the first ${res.items.length.toLocaleString()} rows. Narrow the filters to get the rest.`,
        );
    } finally {
      setExporting(false);
    }
  }

  const data = list.data;
  const totalPages = data ? Math.max(1, Math.ceil(data.total / PAGE_SIZE)) : 1;
  const key = (i: SoftwareItem) =>
    `${i.install_source}\u0000${i.name}\u0000${i.version}`;

  return (
    <>
      <PageHeader
        title="Software"
        subtitle="Everything installed on your machines. Search for a program or a version to see where it is."
        actions={
          atLeast(org?.role, "analyst") ? (
            <button
              className="btn-secondary"
              onClick={() => void exportCsv()}
              disabled={exporting || !data || data.total === 0}
            >
              {exporting ? "Exporting…" : "Export CSV"}
            </button>
          ) : undefined
        }
      />
      {exportNote && (
        <p role="status" className="mb-3 text-sm text-amber-800">
          {exportNote}
        </p>
      )}

      <div
        className={`card mb-4 grid gap-3 p-3 sm:grid-cols-2 ${hasGroups ? "lg:grid-cols-5" : "lg:grid-cols-4"}`}
      >
        <div>
          <label htmlFor="s-search" className="label">
            Search
          </label>
          <input
            id="s-search"
            className="input"
            placeholder="for example: openssl 3.0.2"
            maxLength={100}
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
          />
        </div>
        <div>
          <label htmlFor="s-os" className="label">
            Operating system
          </label>
          <select
            id="s-os"
            className="input"
            value={os}
            onChange={(e) => {
              const next = new URLSearchParams(params);
              if (e.target.value) next.set("os", e.target.value);
              else next.delete("os");
              next.delete("agent_id");
              next.delete("page");
              setParams(next, { replace: true });
            }}
          >
            <option value="">All systems</option>
            {osOptions.map((f) => (
              <option key={f} value={f}>
                {OS_FAMILY_LABELS[f]}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="s-source" className="label">
            Kind
          </label>
          <select
            id="s-source"
            className="input"
            value={source}
            onChange={(e) => setParam("source", e.target.value)}
          >
            <option value="">All kinds</option>
            {INSTALL_SOURCES.map((s) => (
              <option key={s} value={s}>
                {INSTALL_SOURCE_LABELS[s]}
              </option>
            ))}
          </select>
        </div>
        <GroupSelect id="s-group" value={group} onChange={setGroup} />
        <div>
          <label htmlFor="s-machine" className="label">
            Machine
          </label>
          <select
            id="s-machine"
            className="input"
            value={agentId}
            onChange={(e) => setParam("agent_id", e.target.value)}
          >
            <option value="">All machines</option>
            {machineOptions.map((m) => (
              <option key={m.agent_id} value={m.agent_id}>
                {labels.get(m.agent_id) ?? m.hostname} — {machineDetail(m)}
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
        <EmptyState title="No software matches these filters">
          Try clearing a filter. A machine's software appears after its first
          report.
        </EmptyState>
      ) : (
        data && (
          <div
            className={`card overflow-hidden ${list.isFetching ? "opacity-70" : ""}`}
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="px-3 py-2">Software</th>
                    <th className="px-3 py-2">Version</th>
                    <th className="px-3 py-2">Kind</th>
                    <th className="px-3 py-2 text-right">Machines</th>
                    <th className="px-3 py-2">Open findings</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {data.items.map((i) => (
                    <Fragment key={key(i)}>
                      <tr
                        className="cursor-pointer hover:bg-slate-50"
                        onClick={() =>
                          setExpanded(expanded === key(i) ? null : key(i))
                        }
                      >
                        <td className="px-3 py-2">
                          <button
                            className="text-left text-sky-700 hover:underline"
                            aria-expanded={expanded === key(i)}
                            aria-label={`Machines with ${i.name} ${i.version}`}
                          >
                            {i.name}
                          </button>
                          {i.vendor && (
                            <div className="text-xs text-slate-500">
                              {i.vendor}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2 font-mono text-xs">
                          {i.version}
                        </td>
                        <td className="px-3 py-2 text-xs text-slate-600">
                          {INSTALL_SOURCE_LABELS[i.install_source]}
                        </td>
                        <td className="px-3 py-2 text-right tabular-nums">
                          {i.machine_count}
                        </td>
                        <td
                          className="px-3 py-2"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {i.open_findings > 0 && i.worst_severity ? (
                            <span className="flex items-center gap-2">
                              <SeverityBadge severity={i.worst_severity} />
                              <Link
                                className="text-sky-700 hover:underline"
                                to={`/risks?search=${encodeURIComponent(i.name)}`}
                              >
                                {i.open_findings}
                              </Link>
                            </span>
                          ) : (
                            <span className="text-slate-400">—</span>
                          )}
                        </td>
                      </tr>
                      {expanded === key(i) && (
                        <tr className="bg-slate-50">
                          <td colSpan={5} className="px-4 py-3">
                            <Machines item={i} group={group} />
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
                {data.total.toLocaleString()} program version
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
