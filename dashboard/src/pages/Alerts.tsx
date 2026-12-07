import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useAuth } from "../auth/AuthProvider";
import { TicketDestinations } from "../components/TicketDestinations";
import { Webhooks } from "../components/Webhooks";
import {
  EmptyState,
  ErrorBox,
  PageHeader,
  SeverityBadge,
  Spinner,
} from "../components/ui";
import { api } from "../lib/api";
import { atLeast, timeAgo } from "../lib/format";
import { SEVERITIES, type Severity } from "../lib/types";

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function Alerts() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const isAdmin = atLeast(org?.role, "admin");
  const rules = useQuery({
    queryKey: ["alert-rules", org?.id],
    queryFn: api.alertRules,
  });
  const events = useQuery({
    queryKey: ["alert-events", org?.id],
    queryFn: () => api.alertEvents(50),
  });

  const [name, setName] = useState("");
  const [sev, setSev] = useState<Severity>("CRITICAL");
  const [emails, setEmails] = useState("");
  const [formError, setFormError] = useState<string | null>(null);

  const create = useMutation({
    mutationFn: api.createAlertRule,
    onSuccess: () => {
      setName("");
      setEmails("");
      void qc.invalidateQueries({ queryKey: ["alert-rules"] });
    },
  });
  const del = useMutation({
    mutationFn: api.deleteAlertRule,
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["alert-rules"] }),
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    const list = emails
      .split(/[,\s;]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (list.length === 0)
      return setFormError("Enter at least one email address.");
    const bad = list.find((x) => !EMAIL_RE.test(x));
    if (bad) return setFormError(`“${bad}” is not a valid email address.`);
    setFormError(null);
    create.mutate({
      name: name.trim(),
      severity_threshold: sev,
      notify_email: list,
    });
  }

  return (
    <>
      <PageHeader
        title="Alerts"
        subtitle="Get an email, or a message in Slack, Teams or Discord, when something needs your attention."
      />

      {isAdmin && (
        <form
          onSubmit={submit}
          className="card mb-6 grid gap-3 p-4 md:grid-cols-[1fr_10rem_1.5fr_auto] md:items-end"
        >
          <div>
            <label htmlFor="r-name" className="label">
              Rule name
            </label>
            <input
              id="r-name"
              required
              maxLength={255}
              className="input"
              placeholder="Critical findings"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="r-sev" className="label">
              Severity at least
            </label>
            <select
              id="r-sev"
              className="input"
              value={sev}
              onChange={(e) => setSev(e.target.value as Severity)}
            >
              {SEVERITIES.slice()
                .reverse()
                .map((s) => (
                  <option key={s}>{s}</option>
                ))}
            </select>
          </div>
          <div>
            <label htmlFor="r-emails" className="label">
              Send to (comma separated)
            </label>
            <input
              id="r-emails"
              required
              className="input"
              placeholder="it@example.com, boss@example.com"
              value={emails}
              onChange={(e) => setEmails(e.target.value)}
            />
          </div>
          <button
            className="btn-primary"
            disabled={create.isPending || !name.trim()}
          >
            {create.isPending ? "Adding…" : "Add rule"}
          </button>
          {(formError || create.error) && (
            <p role="alert" className="text-sm text-red-800 md:col-span-4">
              {formError ?? (create.error as Error).message}
            </p>
          )}
        </form>
      )}

      <h2 className="mb-2 text-sm font-semibold text-slate-700">Rules</h2>
      {rules.isLoading ? (
        <Spinner />
      ) : rules.error ? (
        <ErrorBox error={rules.error} onRetry={() => void rules.refetch()} />
      ) : rules.data && rules.data.length === 0 ? (
        <EmptyState title="No alert rules">
          {isAdmin
            ? "Add a rule above to start receiving emails."
            : "An organization admin can add alert rules."}
        </EmptyState>
      ) : (
        <div className="card divide-y divide-slate-100">
          {rules.data?.map((r) => (
            <div
              key={r.id}
              className="flex flex-wrap items-center justify-between gap-2 p-3"
            >
              <div>
                <div className="flex items-center gap-2 font-medium">
                  {r.name} <SeverityBadge severity={r.severity_threshold} />
                  <span className="text-xs font-normal text-slate-500">
                    and above
                  </span>
                </div>
                <div className="text-xs text-slate-600">
                  {r.notify_email.join(", ")}
                </div>
              </div>
              {isAdmin && (
                <button
                  className="text-xs text-red-700 hover:underline disabled:opacity-50"
                  disabled={del.isPending}
                  onClick={() => {
                    if (window.confirm(`Delete the rule “${r.name}”?`))
                      del.mutate(r.id);
                  }}
                >
                  Delete
                </button>
              )}
            </div>
          ))}
        </div>
      )}

      <Webhooks />

      <TicketDestinations />

      <h2 className="mb-2 mt-8 text-sm font-semibold text-slate-700">
        Recent alerts
      </h2>
      {events.isLoading ? (
        <Spinner />
      ) : events.error ? (
        <ErrorBox error={events.error} onRetry={() => void events.refetch()} />
      ) : events.data && events.data.length === 0 ? (
        <p className="text-sm text-slate-500">No alerts have been sent yet.</p>
      ) : (
        <div className="card overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-3 py-2">When</th>
                <th className="px-3 py-2">CVE</th>
                <th className="px-3 py-2">Machine</th>
                <th className="px-3 py-2">Rule</th>
                <th className="px-3 py-2">Channel</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {events.data?.map((e) => (
                <tr key={e.id}>
                  <td className="px-3 py-2 whitespace-nowrap text-slate-600">
                    {timeAgo(e.sent_at)}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2 font-mono">
                    {e.cve_id}
                  </td>
                  <td className="px-3 py-2">{e.hostname ?? "–"}</td>
                  <td className="px-3 py-2">{e.rule_name}</td>
                  <td className="px-3 py-2">{e.channels.join(", ")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
