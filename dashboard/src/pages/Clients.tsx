import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link, Navigate, useNavigate } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "../components/ui";
import { api } from "../lib/api";
import { atLeast, saveBlob, timeAgo } from "../lib/format";

/** The MSP all-clients page: every client organization of this partner, worst first. */
export function Clients() {
  const { me, selectOrg } = useAuth();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [search, setSearch] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const q = useQuery({
    queryKey: ["partner"],
    queryFn: api.partner,
    enabled: Boolean(me?.partner),
    retry: false,
  });
  const create = useMutation({
    mutationFn: (n: string) => api.createPartnerClient(n),
    onSuccess: () => {
      setName("");
      setError(null);
      void qc.invalidateQueries({ queryKey: ["partner"] });
      void qc.invalidateQueries({ queryKey: ["me"] });
    },
    onError: (e) => setError(e instanceof Error ? e.message : "Failed"),
  });

  if (me && !me.partner) return <Navigate to="/" replace />;
  if (q.isLoading) return <Spinner />;
  if (q.error || !q.data)
    return <ErrorBox error={q.error} onRetry={() => void q.refetch()} />;

  const { partner, clients } = q.data;
  const isAdmin = atLeast(partner.role, "admin");
  const term = search.trim().toLowerCase();
  const shown = clients.filter(
    (c) => !term || c.name.toLowerCase().includes(term),
  );
  const pct =
    partner.machine_pool > 0
      ? Math.min(100, (partner.machines_used / partner.machine_pool) * 100)
      : partner.machines_used > 0
        ? 100
        : 0;
  const full = partner.machines_used >= partner.machine_pool;
  const totals = clients.reduce(
    (t, c) => ({
      critical: t.critical + c.open_critical,
      high: t.high + c.open_high,
    }),
    { critical: 0, high: 0 },
  );

  const open = (id: string) => {
    selectOrg(id);
    navigate("/");
  };
  const exportCsv = async () => {
    try {
      const { blob, filename } = await api.partnerClientsCsv();
      saveBlob(blob, filename);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Export failed");
    }
  };

  return (
    <div>
      <PageHeader
        title="Clients"
        subtitle={`${partner.name} · ${clients.length} client${clients.length === 1 ? "" : "s"}`}
        actions={
          <>
            <button
              className="btn-secondary"
              onClick={() => void exportCsv()}
              disabled={clients.length === 0}
            >
              Download CSV
            </button>
            <Link to="/partner" className="btn-secondary">
              Partner settings
            </Link>
          </>
        }
      />

      <section className="card mb-4 p-4" aria-label="Machine pool">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-base font-semibold">Shared machine pool</h2>
          <p className="text-sm">
            <b>{partner.machines_used}</b> of <b>{partner.machine_pool}</b>{" "}
            machines used
          </p>
        </div>
        <div
          className="mt-2 h-2 overflow-hidden rounded bg-slate-200"
          role="progressbar"
          aria-label="Pool used"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={Math.round(pct)}
        >
          <div
            className={full ? "h-2 bg-red-600" : "h-2 bg-sky-600"}
            style={{ width: `${pct}%` }}
          />
        </div>
        <p className="mt-2 text-xs text-slate-500">
          Every client draws from this pool.{" "}
          {full
            ? "The pool is full: new machines cannot enrol until the VRAS owner raises it. "
            : ""}
          Ask the VRAS owner to change the size.
        </p>
      </section>

      <div className="mb-3 grid grid-cols-2 gap-3 sm:max-w-md">
        <div className="card p-3">
          <div className="text-xs uppercase text-slate-500">Open critical</div>
          <div className="text-2xl font-semibold text-red-700">
            {totals.critical}
          </div>
        </div>
        <div className="card p-3">
          <div className="text-xs uppercase text-slate-500">Open high</div>
          <div className="text-2xl font-semibold text-orange-700">
            {totals.high}
          </div>
        </div>
      </div>

      {error && (
        <p
          role="alert"
          className="mb-3 rounded bg-red-50 p-2 text-sm text-red-800"
        >
          {error}
        </p>
      )}

      {isAdmin && (
        <form
          className="card mb-4 flex flex-wrap items-end gap-3 p-4"
          onSubmit={(e) => {
            e.preventDefault();
            if (name.trim()) create.mutate(name.trim());
          }}
        >
          <div className="min-w-56 flex-1">
            <label htmlFor="client-name" className="label">
              New client
            </label>
            <input
              id="client-name"
              className="input"
              maxLength={80}
              placeholder="Client company name"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <button
            className="btn-primary"
            disabled={!name.trim() || create.isPending}
          >
            Add client
          </button>
        </form>
      )}

      {clients.length === 0 ? (
        <EmptyState title="No clients yet">
          {isAdmin
            ? "Add your first client above. You reach every client with your partner role, and can invite the client's own people from its Settings."
            : "A partner admin can add clients."}
        </EmptyState>
      ) : (
        <>
          {clients.length > 8 && (
            <div className="mb-3 flex items-center gap-3">
              <label htmlFor="client-search" className="label mb-0">
                Search
              </label>
              <input
                id="client-search"
                className="input max-w-xs"
                placeholder="Client name"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
          )}
          <div className="card overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 text-xs uppercase text-slate-500">
                <tr>
                  <th className="px-3 py-2">Client</th>
                  <th className="px-3 py-2 text-right">Machines</th>
                  <th className="px-3 py-2 text-right">Critical</th>
                  <th className="px-3 py-2 text-right">High</th>
                  <th className="px-3 py-2 text-right">Open</th>
                  <th className="px-3 py-2">Last seen</th>
                  <th className="px-3 py-2" />
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {shown.map((c) => (
                  <tr key={c.id}>
                    <td className="px-3 py-2 font-medium">
                      {c.name}
                      {c.suspended && (
                        <span className="ml-2 rounded bg-amber-100 px-1.5 py-0.5 text-xs text-amber-900">
                          suspended
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-right tabular-nums">
                      {c.machine_count}
                    </td>
                    <td className="px-3 py-2 text-right tabular-nums">
                      <span
                        className={
                          c.open_critical > 0
                            ? "font-semibold text-red-700"
                            : ""
                        }
                      >
                        {c.open_critical}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-right tabular-nums">
                      {c.open_high}
                    </td>
                    <td className="px-3 py-2 text-right tabular-nums">
                      {c.open_total}
                    </td>
                    <td className="px-3 py-2 text-slate-600">
                      {c.last_seen_at ? timeAgo(c.last_seen_at) : "never"}
                    </td>
                    <td className="px-3 py-2 text-right">
                      <button
                        className="btn-secondary py-1"
                        disabled={c.suspended}
                        onClick={() => open(c.id)}
                        aria-label={`Open ${c.name}`}
                      >
                        Open
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {shown.length === 0 && (
              <p className="p-4 text-sm text-slate-500">
                No client matches that search.
              </p>
            )}
          </div>
        </>
      )}
    </div>
  );
}
