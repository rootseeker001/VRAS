import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useAuth } from "../auth/AuthProvider";
import { api } from "../lib/api";
import { API_URL } from "../lib/config";
import { timeAgo } from "../lib/format";
import {
  API_KEY_EXPIRY_CHOICES,
  type ApiKey,
  type ApiKeyCreated,
} from "../lib/types";
import { CopyBlock } from "./CopyBlock";
import { EmptyState, ErrorBox, Modal, Spinner } from "./ui";

const STATUS_STYLE: Record<ApiKey["status"], string> = {
  active: "bg-emerald-100 text-emerald-900",
  expired: "bg-amber-100 text-amber-900",
  revoked: "bg-slate-200 text-slate-700",
};

function day(iso: string | null): string {
  return iso ? new Date(iso).toLocaleDateString() : "–";
}

export function ApiKeys() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const list = useQuery({
    queryKey: ["api-keys", org?.id],
    queryFn: api.apiKeys,
  });
  const refresh = () =>
    void qc.invalidateQueries({ queryKey: ["api-keys", org?.id] });

  const [name, setName] = useState("");
  const [days, setDays] = useState<number | null>(90);
  const [created, setCreated] = useState<ApiKeyCreated | null>(null);
  const [toRevoke, setToRevoke] = useState<ApiKey | null>(null);

  const create = useMutation({
    mutationFn: () => api.createApiKey(name.trim(), days),
    onSuccess: (k) => {
      setCreated(k);
      setName("");
      refresh();
    },
  });
  const revoke = useMutation({
    mutationFn: (id: string) => api.revokeApiKey(id),
    onSuccess: () => {
      setToRevoke(null);
      refresh();
    },
  });

  function submit(e: FormEvent) {
    e.preventDefault();
    if (name.trim()) create.mutate();
  }

  return (
    <div className="space-y-5">
      <section className="card p-4">
        <h2 className="text-base font-semibold">Read-only API keys</h2>
        <p className="mt-1 text-sm text-slate-700">
          A key lets a script, a spreadsheet or another tool read your VRAS data
          without anyone&rsquo;s password. It can only read: machines, findings,
          software, actions, groups, deadlines and reports. It cannot change
          anything or see people, billing or settings. Treat it like a password.
        </p>
        <form onSubmit={submit} className="mt-3 flex flex-wrap items-end gap-3">
          <div>
            <label htmlFor="key-name" className="label">
              What is it for?
            </label>
            <input
              id="key-name"
              className="input"
              maxLength={60}
              placeholder="Monthly report script"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="key-expiry" className="label">
              Expires
            </label>
            <select
              id="key-expiry"
              className="input"
              value={days === null ? "never" : String(days)}
              onChange={(e) =>
                setDays(
                  e.target.value === "never" ? null : Number(e.target.value),
                )
              }
            >
              {API_KEY_EXPIRY_CHOICES.map((c) => (
                <option
                  key={c.label}
                  value={c.days === null ? "never" : c.days}
                >
                  {c.label}
                </option>
              ))}
            </select>
          </div>
          <button
            className="btn-primary"
            disabled={create.isPending || !name.trim()}
          >
            {create.isPending ? "Creating…" : "Create key"}
          </button>
        </form>
        {create.error && (
          <div className="mt-3">
            <ErrorBox error={create.error} />
          </div>
        )}
      </section>

      {list.isLoading ? (
        <Spinner />
      ) : list.error ? (
        <ErrorBox error={list.error} onRetry={() => void list.refetch()} />
      ) : list.data && list.data.length === 0 ? (
        <EmptyState title="No API keys yet">
          Create one above when you want a script or tool to read your data.
        </EmptyState>
      ) : (
        list.data && (
          <section className="card overflow-x-auto" aria-label="API keys">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
                <tr>
                  <th className="px-3 py-2">Name</th>
                  <th className="px-3 py-2">Key</th>
                  <th className="px-3 py-2">Status</th>
                  <th className="px-3 py-2">Created</th>
                  <th className="px-3 py-2">Last used</th>
                  <th className="px-3 py-2">Expires</th>
                  <th className="px-3 py-2" />
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {list.data.map((k) => (
                  <tr key={k.id}>
                    <td className="px-3 py-2 font-medium">{k.name}</td>
                    <td className="px-3 py-2 font-mono text-xs">
                      {k.key_prefix}…
                    </td>
                    <td className="px-3 py-2">
                      <span
                        className={`rounded px-1.5 py-0.5 text-xs font-medium ${STATUS_STYLE[k.status]}`}
                      >
                        {k.status}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-xs text-slate-600">
                      {day(k.created_at)}
                      {k.created_by_email && <div>{k.created_by_email}</div>}
                    </td>
                    <td className="px-3 py-2 text-xs text-slate-600">
                      {k.last_used_at ? timeAgo(k.last_used_at) : "never"}
                    </td>
                    <td className="px-3 py-2 text-xs text-slate-600">
                      {day(k.expires_at)}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {k.status !== "revoked" && (
                        <button
                          className="text-xs text-red-700 hover:underline"
                          aria-label={`Revoke ${k.name}`}
                          onClick={() => setToRevoke(k)}
                        >
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        )
      )}

      {created && (
        <Modal title="Your new API key" onClose={() => setCreated(null)}>
          <p className="text-sm text-slate-700">
            Copy it now. For your safety VRAS keeps only a fingerprint, so this
            is the <b>only time</b> it is shown. If you lose it, revoke it and
            create a new one.
          </p>
          <div className="mt-3 space-y-3">
            <CopyBlock label={`Key: ${created.name}`} text={created.key} />
            <CopyBlock
              label="Try it (any terminal)"
              text={`curl -H "Authorization: Bearer ${created.key}" \\\n  ${API_URL}/machines`}
            />
          </div>
          <p className="mt-3 text-xs text-slate-600">
            Send it as <code>Authorization: Bearer …</code>. Never put it in a
            web page or a public repository. The full list of calls is in the
            API reference (<code>docs/api.yaml</code>).
          </p>
          <div className="mt-5 flex justify-end">
            <button className="btn-primary" onClick={() => setCreated(null)}>
              I have copied it
            </button>
          </div>
        </Modal>
      )}

      {toRevoke && (
        <Modal
          title={`Revoke “${toRevoke.name}”?`}
          onClose={() => setToRevoke(null)}
        >
          <p className="text-sm text-slate-700">
            Anything using this key stops working immediately. This cannot be
            undone; you can create a new key at any time.
          </p>
          {revoke.error && (
            <div className="mt-3">
              <ErrorBox error={revoke.error} />
            </div>
          )}
          <div className="mt-5 flex justify-end gap-2">
            <button className="btn-secondary" onClick={() => setToRevoke(null)}>
              Cancel
            </button>
            <button
              className="btn-danger"
              disabled={revoke.isPending}
              onClick={() => revoke.mutate(toRevoke.id)}
            >
              {revoke.isPending ? "Revoking…" : "Revoke key"}
            </button>
          </div>
        </Modal>
      )}
    </div>
  );
}
