import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useAuth } from "../auth/AuthProvider";
import { api } from "../lib/api";
import { atLeast, timeAgo } from "../lib/format";
import {
  TICKET_KINDS,
  TICKET_KIND_LABELS,
  type TicketDestinationInput,
  type TicketKind,
} from "../lib/types";
import { EmptyState, ErrorBox, Spinner } from "./ui";

const HELP: Record<TicketKind, string> = {
  github_link:
    "Nothing is stored except the repository name. A click on an Actions card opens GitHub’s New issue page with the title and text filled in; you press Submit in your own GitHub session.",
  webhook:
    "VRAS sends the ticket as JSON (fields title, body, severity, package, machines, cve_ids, fix_command and more) to this address. In Jira, use Automation, “Incoming webhook” as the trigger, then “Create issue”. Zapier and n8n work too. Treat the address like a password.",
  github_api:
    "VRAS creates the issue for you. Make a fine-grained personal access token at github.com, Settings, Developer settings, limited to this one repository with Issues: Read and write. The token is stored encrypted and never shown again.",
  jira_api:
    "VRAS creates the issue for you in Jira Cloud. Make an API token at id.atlassian.com, Security, API tokens. Use the e-mail of the account that owns it. Tickets appear to come from that account. The token is stored encrypted and never shown again.",
};

export function TicketDestinations() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const isAdmin = atLeast(org?.role, "admin");
  const list = useQuery({
    queryKey: ["ticket-destinations", org?.id],
    queryFn: api.ticketDestinations,
  });
  const refresh = () =>
    void qc.invalidateQueries({ queryKey: ["ticket-destinations", org?.id] });

  const [name, setName] = useState("");
  const [kind, setKind] = useState<TicketKind>("github_link");
  const [repo, setRepo] = useState("");
  const [url, setUrl] = useState("");
  const [site, setSite] = useState("");
  const [project, setProject] = useState("");
  const [issueType, setIssueType] = useState("Task");
  const [email, setEmail] = useState("");
  const [token, setToken] = useState("");

  const create = useMutation({
    mutationFn: api.createTicketDestination,
    onSuccess: () => {
      setName("");
      setRepo("");
      setUrl("");
      setSite("");
      setProject("");
      setEmail("");
      setToken("");
      refresh();
    },
  });
  const del = useMutation({
    mutationFn: api.deleteTicketDestination,
    onSuccess: refresh,
  });

  const tokensAvailable = list.data?.tokens_available ?? true;
  const needsToken = kind === "github_api" || kind === "jira_api";
  const usesRepo = kind === "github_link" || kind === "github_api";
  const blocked = needsToken && !tokensAvailable;

  function submit(e: FormEvent) {
    e.preventDefault();
    const body: TicketDestinationInput = { name: name.trim(), kind };
    if (usesRepo) body.repo = repo.trim();
    if (kind === "webhook") body.url = url.trim();
    if (kind === "jira_api") {
      body.site = site.trim();
      body.project_key = project.trim();
      body.issue_type = issueType.trim() || "Task";
      body.email = email.trim();
    }
    if (needsToken) body.token = token.trim();
    create.mutate(body);
  }

  const ready =
    name.trim() &&
    (!usesRepo || repo.trim()) &&
    (kind !== "webhook" || url.trim()) &&
    (kind !== "jira_api" || (site.trim() && project.trim() && email.trim())) &&
    (!needsToken || token.trim());

  return (
    <section aria-labelledby="td-h" className="mt-8">
      <h2 id="td-h" className="mb-1 text-sm font-semibold text-slate-700">
        Ticket destinations
      </h2>
      <p className="mb-3 text-sm text-slate-600">
        Where “Create ticket” on the Actions page sends an update: a GitHub
        repository, a Jira project or any ticket webhook. Copying the text and
        e-mailing it always work without setup.
      </p>

      {isAdmin && (
        <form onSubmit={submit} className="card mb-4 grid gap-3 p-4">
          <div className="grid gap-3 md:grid-cols-[1fr_1fr]">
            <div>
              <label htmlFor="td-name" className="label">
                Name
              </label>
              <input
                id="td-name"
                required
                maxLength={60}
                className="input"
                placeholder="Security board"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="td-kind" className="label">
                Type
              </label>
              <select
                id="td-kind"
                className="input"
                value={kind}
                onChange={(e) => setKind(e.target.value as TicketKind)}
              >
                {TICKET_KINDS.map((k) => (
                  <option key={k} value={k}>
                    {TICKET_KIND_LABELS[k]}
                  </option>
                ))}
              </select>
            </div>
          </div>
          {usesRepo && (
            <div>
              <label htmlFor="td-repo" className="label">
                GitHub repository
              </label>
              <input
                id="td-repo"
                required
                maxLength={140}
                className="input"
                placeholder="owner/name"
                value={repo}
                onChange={(e) => setRepo(e.target.value)}
              />
            </div>
          )}
          {kind === "webhook" && (
            <div>
              <label htmlFor="td-url" className="label">
                Webhook address
              </label>
              <input
                id="td-url"
                required
                type="url"
                autoComplete="off"
                maxLength={500}
                className="input font-mono text-xs"
                placeholder="https://"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
              />
            </div>
          )}
          {kind === "jira_api" && (
            <div className="grid gap-3 md:grid-cols-3">
              <div className="md:col-span-3">
                <label htmlFor="td-site" className="label">
                  Jira address
                </label>
                <input
                  id="td-site"
                  required
                  maxLength={200}
                  className="input"
                  placeholder="your-team.atlassian.net"
                  value={site}
                  onChange={(e) => setSite(e.target.value)}
                />
              </div>
              <div>
                <label htmlFor="td-project" className="label">
                  Project key
                </label>
                <input
                  id="td-project"
                  required
                  maxLength={20}
                  className="input"
                  placeholder="SEC"
                  value={project}
                  onChange={(e) => setProject(e.target.value)}
                />
              </div>
              <div>
                <label htmlFor="td-type" className="label">
                  Issue type
                </label>
                <input
                  id="td-type"
                  maxLength={40}
                  className="input"
                  value={issueType}
                  onChange={(e) => setIssueType(e.target.value)}
                />
              </div>
              <div>
                <label htmlFor="td-email" className="label">
                  Account e-mail
                </label>
                <input
                  id="td-email"
                  required
                  type="email"
                  maxLength={254}
                  className="input"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </div>
            </div>
          )}
          {needsToken && (
            <div>
              <label htmlFor="td-token" className="label">
                {kind === "jira_api" ? "Jira API token" : "GitHub token"}
              </label>
              <input
                id="td-token"
                required
                type="password"
                autoComplete="new-password"
                maxLength={500}
                className="input font-mono text-xs"
                value={token}
                onChange={(e) => setToken(e.target.value)}
              />
            </div>
          )}
          <p className="text-xs text-slate-500">{HELP[kind]}</p>
          {blocked && (
            <p role="status" className="text-sm text-amber-800">
              This server has no SECRETS_KEY yet, so it cannot keep tokens. The
              owner of VRAS can switch this on (see the runbook). The other
              types work now.
            </p>
          )}
          <div className="flex items-center gap-3">
            <button
              className="btn-primary"
              disabled={create.isPending || !ready || blocked}
            >
              {create.isPending
                ? needsToken
                  ? "Checking the token and saving…"
                  : "Saving…"
                : "Add destination"}
            </button>
            {create.error && (
              <p role="alert" className="text-sm text-red-800">
                {(create.error as Error).message}
              </p>
            )}
          </div>
        </form>
      )}

      {list.isLoading ? (
        <Spinner />
      ) : list.error ? (
        <ErrorBox error={list.error} onRetry={() => void list.refetch()} />
      ) : list.data && list.data.destinations.length === 0 ? (
        <EmptyState title="No ticket destinations yet">
          {isAdmin
            ? "Add one above to get a “Send to …” button on every Actions card."
            : "An organization admin can add ticket destinations."}
        </EmptyState>
      ) : (
        <div className="card divide-y divide-slate-100">
          {list.data?.destinations.map((d) => (
            <div
              key={d.id}
              className="flex flex-wrap items-center justify-between gap-2 p-3"
            >
              <div>
                <div className="flex flex-wrap items-center gap-2 font-medium">
                  {d.name}
                  <span className="rounded bg-slate-100 px-1.5 py-0.5 text-xs font-normal text-slate-700">
                    {TICKET_KIND_LABELS[d.kind].split(" (")[0].split(":")[0]}
                  </span>
                </div>
                <div className="font-mono text-xs text-slate-500">
                  {d.target_label}
                </div>
                <div className="mt-1 text-xs">
                  {d.last_error ? (
                    <span className="text-red-800">
                      Last attempt failed: {d.last_error}
                    </span>
                  ) : d.last_ok_at ? (
                    <span className="text-emerald-800">
                      Last ticket sent {timeAgo(d.last_ok_at)}
                    </span>
                  ) : (
                    <span className="text-slate-500">Nothing sent yet</span>
                  )}
                </div>
              </div>
              {isAdmin && (
                <button
                  className="text-xs text-red-700 hover:underline disabled:opacity-50"
                  disabled={del.isPending}
                  onClick={() => {
                    if (
                      window.confirm(
                        `Delete the ticket destination “${d.name}”? Its saved token is removed too.`,
                      )
                    )
                      del.mutate(d.id);
                  }}
                >
                  Delete
                </button>
              )}
            </div>
          ))}
        </div>
      )}
      {del.error && (
        <div className="mt-3">
          <ErrorBox error={del.error} />
        </div>
      )}
    </section>
  );
}
