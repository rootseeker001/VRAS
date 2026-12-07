import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useAuth } from "../auth/AuthProvider";
import { api } from "../lib/api";
import { atLeast, timeAgo } from "../lib/format";
import {
  SEVERITIES,
  WEBHOOK_KINDS,
  WEBHOOK_KIND_LABELS,
  type Severity,
  type Webhook,
  type WebhookKind,
} from "../lib/types";
import { EmptyState, ErrorBox, Spinner } from "./ui";

const HELP: Record<WebhookKind, string> = {
  slack:
    "In Slack: create an app, turn on Incoming Webhooks, add one to a channel and copy its address (it starts with https://hooks.slack.com/).",
  teams:
    "In Teams: add the “Post to a channel when a webhook request is received” workflow to a channel and copy its address.",
  discord:
    "In Discord: channel settings, Integrations, Webhooks, New webhook, Copy webhook URL.",
  generic:
    "Any service that accepts a JSON POST (Zapier, n8n, your own server). It receives the fields source, event, organization, title, items and text.",
};

function conditions(w: Webhook): string {
  const parts: string[] = [];
  if (w.on_new_finding)
    parts.push(`new findings, ${w.severity_threshold} and above`);
  if (w.on_new_kev) parts.push("new findings CISA says are being exploited");
  if (w.on_machine_stale) parts.push("a machine stops reporting");
  if (w.on_exploit_watch)
    parts.push("an open vulnerability becomes more likely to be exploited");
  return parts.join("; ");
}

export function Webhooks() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const isAdmin = atLeast(org?.role, "admin");
  const list = useQuery({
    queryKey: ["webhooks", org?.id],
    queryFn: api.webhooks,
  });
  const refresh = () =>
    void qc.invalidateQueries({ queryKey: ["webhooks", org?.id] });

  const [name, setName] = useState("");
  const [kind, setKind] = useState<WebhookKind>("slack");
  const [url, setUrl] = useState("");
  const [onFinding, setOnFinding] = useState(true);
  const [sev, setSev] = useState<Severity>("CRITICAL");
  const [onKev, setOnKev] = useState(true);
  const [onStale, setOnStale] = useState(false);
  const [onWatch, setOnWatch] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<
    Record<string, { ok: boolean; detail: string }>
  >({});

  const create = useMutation({
    mutationFn: api.createWebhook,
    onSuccess: () => {
      setName("");
      setUrl("");
      refresh();
    },
  });
  const toggle = useMutation({
    mutationFn: (w: Webhook) => api.setWebhookActive(w.id, !w.is_active),
    onSuccess: refresh,
  });
  const del = useMutation({
    mutationFn: api.deleteWebhook,
    onSuccess: refresh,
  });
  const test = useMutation({
    mutationFn: (id: string) => api.testWebhook(id),
    onSuccess: (res, id) => {
      setTestResult((t) => ({ ...t, [id]: res }));
      refresh();
    },
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    if (!onFinding && !onKev && !onStale && !onWatch)
      return setFormError("Choose at least one thing to be told about.");
    setFormError(null);
    create.mutate({
      name: name.trim(),
      kind,
      url: url.trim(),
      on_new_finding: onFinding,
      severity_threshold: sev,
      on_new_kev: onKev,
      on_machine_stale: onStale,
      on_exploit_watch: onWatch,
    });
  }

  return (
    <section aria-labelledby="wh-h" className="mt-8">
      <h2 id="wh-h" className="mb-1 text-sm font-semibold text-slate-700">
        Chat and webhook alerts
      </h2>
      <p className="mb-3 text-sm text-slate-600">
        Send a message to Slack, Microsoft Teams, Discord or any web address
        that accepts JSON. These work on every plan and need no e-mail setup.
      </p>

      {isAdmin && (
        <form onSubmit={submit} className="card mb-4 grid gap-3 p-4">
          <div className="grid gap-3 md:grid-cols-[1fr_12rem]">
            <div>
              <label htmlFor="wh-name" className="label">
                Name
              </label>
              <input
                id="wh-name"
                required
                maxLength={60}
                className="input"
                placeholder="#security channel"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="wh-kind" className="label">
                Send to
              </label>
              <select
                id="wh-kind"
                className="input"
                value={kind}
                onChange={(e) => setKind(e.target.value as WebhookKind)}
              >
                {WEBHOOK_KINDS.map((k) => (
                  <option key={k} value={k}>
                    {WEBHOOK_KIND_LABELS[k]}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div>
            <label htmlFor="wh-url" className="label">
              Webhook address
            </label>
            <input
              id="wh-url"
              required
              type="url"
              autoComplete="off"
              maxLength={500}
              className="input font-mono text-xs"
              placeholder="https://"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
            <p className="mt-1 text-xs text-slate-500">
              {HELP[kind]} Treat the address like a password: anyone who has it
              can post to that channel. VRAS hides it after you save.
            </p>
          </div>
          <fieldset className="grid gap-2 text-sm">
            <legend className="label">Tell me when</legend>
            <label className="flex flex-wrap items-center gap-2">
              <input
                type="checkbox"
                checked={onFinding}
                onChange={(e) => setOnFinding(e.target.checked)}
              />
              a new finding appears, severity at least
              <select
                aria-label="Severity at least"
                className="input !w-auto"
                value={sev}
                disabled={!onFinding}
                onChange={(e) => setSev(e.target.value as Severity)}
              >
                {SEVERITIES.slice()
                  .reverse()
                  .map((s) => (
                    <option key={s}>{s}</option>
                  ))}
              </select>
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={onKev}
                onChange={(e) => setOnKev(e.target.checked)}
              />
              a new finding is on CISA’s “exploited in the wild” list (any
              severity)
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={onStale}
                onChange={(e) => setOnStale(e.target.checked)}
              />
              a machine has not reported for 2 days (checked once a day)
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={onWatch}
                onChange={(e) => setOnWatch(e.target.checked)}
              />
              a vulnerability you have open newly appears on CISA’s list or its
              exploit probability jumps (exploit watch, checked once a day)
            </label>
          </fieldset>
          <div className="flex items-center gap-3">
            <button
              className="btn-primary"
              disabled={create.isPending || !name.trim() || !url.trim()}
            >
              {create.isPending ? "Checking and saving…" : "Add webhook"}
            </button>
            {(formError || create.error) && (
              <p role="alert" className="text-sm text-red-800">
                {formError ?? (create.error as Error).message}
              </p>
            )}
          </div>
        </form>
      )}

      {list.isLoading ? (
        <Spinner />
      ) : list.error ? (
        <ErrorBox error={list.error} onRetry={() => void list.refetch()} />
      ) : list.data && list.data.length === 0 ? (
        <EmptyState title="No webhooks yet">
          {isAdmin
            ? "Add one above, then press “Send test” to see a message arrive."
            : "An organization admin can add webhooks."}
        </EmptyState>
      ) : (
        <div className="card divide-y divide-slate-100">
          {list.data?.map((w) => {
            const t = testResult[w.id];
            return (
              <div key={w.id} className="p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 font-medium">
                      {w.name}
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 text-xs font-normal text-slate-700">
                        {WEBHOOK_KIND_LABELS[w.kind]}
                      </span>
                      {!w.is_active && (
                        <span className="rounded bg-amber-100 px-1.5 py-0.5 text-xs font-normal text-amber-900">
                          Paused
                        </span>
                      )}
                    </div>
                    <div className="font-mono text-xs text-slate-500">
                      {w.url_masked}
                    </div>
                    <div className="mt-1 text-xs text-slate-600">
                      When: {conditions(w)}
                    </div>
                    <div className="mt-1 text-xs">
                      {w.last_error ? (
                        <span className="text-red-800">
                          Last attempt failed ({w.failures} in a row):{" "}
                          {w.last_error}
                        </span>
                      ) : w.last_ok_at ? (
                        <span className="text-emerald-800">
                          Last message delivered {timeAgo(w.last_ok_at)}
                        </span>
                      ) : (
                        <span className="text-slate-500">Nothing sent yet</span>
                      )}
                    </div>
                  </div>
                  {isAdmin && (
                    <div className="space-x-3 whitespace-nowrap">
                      <button
                        className="text-xs text-sky-700 hover:underline disabled:opacity-50"
                        disabled={test.isPending}
                        onClick={() => test.mutate(w.id)}
                      >
                        {test.isPending && test.variables === w.id
                          ? "Sending…"
                          : "Send test"}
                      </button>
                      <button
                        className="text-xs text-sky-700 hover:underline disabled:opacity-50"
                        disabled={toggle.isPending}
                        onClick={() => toggle.mutate(w)}
                      >
                        {w.is_active ? "Pause" : "Resume"}
                      </button>
                      <button
                        className="text-xs text-red-700 hover:underline disabled:opacity-50"
                        disabled={del.isPending}
                        onClick={() => {
                          if (window.confirm(`Delete the webhook “${w.name}”?`))
                            del.mutate(w.id);
                        }}
                      >
                        Delete
                      </button>
                    </div>
                  )}
                </div>
                {t && (
                  <p
                    role="status"
                    className={`mt-2 text-sm ${t.ok ? "text-emerald-800" : "text-red-800"}`}
                  >
                    {t.ok ? "Test message sent." : `Test failed: ${t.detail}`}
                  </p>
                )}
              </div>
            );
          })}
        </div>
      )}
      {(test.error || toggle.error || del.error) && (
        <div className="mt-3">
          <ErrorBox error={test.error ?? toggle.error ?? del.error} />
        </div>
      )}
    </section>
  );
}
