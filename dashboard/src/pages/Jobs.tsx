import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { JobBadge } from "../components/JobBadge";
import {
  EmptyState,
  ErrorBox,
  Modal,
  PageHeader,
  Spinner,
} from "../components/ui";
import { api } from "../lib/api";
import { atLeast, timeAgo } from "../lib/format";
import {
  JOB_ACTIVE,
  JOB_KIND_LABEL,
  isNoRetryKind,
  type Job,
} from "../lib/types";

type Action = { kind: "approve" | "reject" | "cancel" | "stop"; job: Job };

const ACTION_TEXT: Record<Action["kind"], { title: string; button: string }> = {
  approve: { title: "Approve this update", button: "Approve and send" },
  reject: { title: "Reject this request", button: "Reject" },
  cancel: { title: "Cancel this request", button: "Cancel the request" },
  stop: { title: "Stop waiting for this request", button: "Stop waiting" },
};

function JobDetails({ job }: { job: Job }) {
  const r = job.result;
  return (
    <div className="mt-2 space-y-2 rounded bg-slate-50 p-3 text-xs text-slate-700">
      <div>
        Asked by {job.requested_by_email ?? "someone"} {timeAgo(job.created_at)}
        {job.approved_by_email &&
          ` · approved by ${job.approved_by_email} ${timeAgo(job.approved_at)}`}
        {job.expires_at &&
          job.status === "approved" &&
          ` · the machine has until ${new Date(job.expires_at).toLocaleString()} to pick it up`}
      </div>
      {job.policy_name && (
        <p>
          Made by the update policy <strong>{job.policy_name}</strong>
          {job.ring ? `, ring ${job.ring}` : ""}
          {job.approved_by_email?.startsWith("policy: ")
            ? ", approved automatically."
            : "."}
        </p>
      )}
      {job.waiting_for_window && (
        <p className="text-amber-800">
          Waiting for this machine&rsquo;s maintenance window
          {job.window_opens_at &&
            `, which opens ${new Date(job.window_opens_at).toLocaleString()}`}
          .
        </p>
      )}
      {job.ignore_window && (
        <p>An admin chose to run this outside the maintenance window.</p>
      )}
      {job.reboot === "if_needed" && (
        <p>
          Asked to restart the machine afterwards if the update needs it (after
          a 10 minute warning).
        </p>
      )}
      {job.max_attempts > 1 && (
        <p>
          Attempt {job.attempt} of {job.max_attempts}; a temporary failure is
          tried again 30 minutes later.
        </p>
      )}
      {r ? (
        <>
          <p className="font-medium text-slate-900">{r.summary}</p>
          {(r.packages?.length ?? 0) > 0 && (
            <ul className="space-y-0.5">
              {r.packages.map((p) => (
                <li key={p.name}>
                  <span className="font-mono">{p.name}</span>:{" "}
                  {p.before ?? "not installed"}
                  {p.after && p.after !== p.before ? ` → ${p.after}` : ""}
                  {job.kind === "remove_software" && p.before && !p.after
                    ? " → removed"
                    : ""}
                  {p.after && p.after === p.before && " (unchanged)"}
                </li>
              ))}
            </ul>
          )}
          {r.reboot_required === true && (
            <p className="font-medium text-amber-800">
              {job.reboot === "if_needed"
                ? "The machine needed a restart; see the summary above for whether one was scheduled."
                : "The machine now needs a restart. You did not ask VRAS to restart it."}
            </p>
          )}
          {r.output && (
            <details>
              <summary className="cursor-pointer text-sky-700">
                Show the output (last part)
              </summary>
              <pre className="mt-1 max-h-64 overflow-auto whitespace-pre-wrap rounded bg-white p-2 font-mono">
                {r.output}
              </pre>
            </details>
          )}
        </>
      ) : (
        <p>No result yet.</p>
      )}
    </div>
  );
}

export function Jobs() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const isAdmin = atLeast(org?.role, "admin");
  const [action, setAction] = useState<Action | null>(null);
  const [open, setOpen] = useState<string | null>(null);

  const q = useQuery({
    queryKey: ["jobs", org?.id],
    queryFn: () => api.jobs(),
    enabled: isAdmin,
    // While something is moving, look often; otherwise only occasionally.
    refetchInterval: (query) =>
      query.state.data?.items.some((j) => JOB_ACTIVE.includes(j.status))
        ? 10_000
        : 60_000,
  });
  const again = useMutation({
    mutationFn: (j: Job) =>
      api.createJob(j.agent_id, j.packages, j.dry_run, j.kind, {
        reboot: j.reboot,
        max_attempts: j.max_attempts,
        ignore_window: j.ignore_window,
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["jobs"] }),
  });
  const batch = useMutation({
    mutationFn: (id: string) => api.approveBatch(id),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["jobs"] }),
  });
  const act = useMutation({
    mutationFn: ({ kind, job }: Action) =>
      kind === "approve"
        ? api.approveJob(job.id)
        : kind === "reject"
          ? api.rejectJob(job.id)
          : api.cancelJob(job.id), // "cancel" and "stop" use the same call: the server decides which one applies
    onSuccess: () => {
      setAction(null);
      void qc.invalidateQueries({ queryKey: ["jobs"] });
    },
  });

  if (!isAdmin) {
    return (
      <>
        <PageHeader title="Jobs" />
        <EmptyState title="Only admins can see this page" />
      </>
    );
  }
  const items = q.data?.items ?? [];
  return (
    <>
      <PageHeader
        title="Jobs"
        subtitle="Update requests for your machines: who asked, who approved, and what happened."
      />
      {q.data && !q.data.jobs_configured && (
        <div
          role="note"
          className="mb-4 rounded-md border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900"
        >
          Update-now is not switched on for this VRAS server yet: it needs a
          signing key (see the Runbook, &ldquo;Update-now jobs&rdquo;).
        </div>
      )}
      <p className="mb-4 text-sm text-slate-600">
        To ask for an update, open{" "}
        <Link to="/machines" className="text-sky-700 hover:underline">
          Machines
        </Link>
        , choose <strong>Details</strong> on a Linux or Windows machine that has
        been set up for it, tick the updates and press{" "}
        <strong>Update selected now</strong>. Each request must be approved
        here; with more than one admin, someone other than the person who asked
        has to approve it. Machines only run approved requests and only touch
        the updates named. They restart only when the request asked for it and
        the machine&rsquo;s owner allowed it. If{" "}
        <Link to="/maintenance" className="text-sky-700 hover:underline">
          maintenance windows
        </Link>{" "}
        apply, approved requests wait for one to open.
      </p>
      {q.isLoading ? (
        <Spinner />
      ) : q.error ? (
        <ErrorBox error={q.error} onRetry={() => void q.refetch()} />
      ) : items.length === 0 ? (
        <EmptyState title="No update requests yet" />
      ) : (
        <>
          {again.error && (
            <div className="mb-3">
              <ErrorBox error={again.error} />
            </div>
          )}
          {batch.error && (
            <div className="mb-3">
              <ErrorBox error={batch.error} />
            </div>
          )}
          {batch.isSuccess && (
            <p role="status" className="mb-3 text-sm text-emerald-800">
              Approved {batch.data.approved}
              {batch.data.skipped > 0 &&
                `; ${batch.data.skipped} left (waiting for another admin, or no longer waiting)`}
              .
            </p>
          )}
          <ul className="card divide-y divide-slate-100">
            {items.map((j) => (
              <li key={j.id} className="p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">{j.hostname}</span>
                      <JobBadge status={j.status} />
                      <span className="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-700">
                        {JOB_KIND_LABEL[j.kind]}
                      </span>
                      {j.dry_run && (
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-700">
                          preview only
                        </span>
                      )}
                      {j.script_name && (
                        <span className="rounded bg-sky-100 px-1.5 py-0.5 text-xs text-sky-900">
                          {j.script_name}
                        </span>
                      )}
                      {j.catalog_item && (
                        <span className="rounded bg-sky-100 px-1.5 py-0.5 text-xs text-sky-900">
                          {j.catalog_item}
                        </span>
                      )}
                      {j.batch_id && (
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-700">
                          {
                            items.filter((x) => x.batch_id === j.batch_id)
                              .length
                          }{" "}
                          machines in this request
                        </span>
                      )}
                      {j.policy_name && (
                        <span className="rounded bg-sky-100 px-1.5 py-0.5 text-xs text-sky-900">
                          policy: {j.policy_name}
                        </span>
                      )}
                      {j.waiting_for_window && (
                        <span className="rounded bg-amber-100 px-1.5 py-0.5 text-xs text-amber-900">
                          waiting for the maintenance window
                        </span>
                      )}
                      {j.reboot === "if_needed" && (
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-700">
                          restarts if needed
                        </span>
                      )}
                      {j.max_attempts > 1 && (
                        <span className="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-700">
                          attempt {j.attempt} of {j.max_attempts}
                        </span>
                      )}
                    </div>
                    <div className="mt-0.5 font-mono text-xs text-slate-600">
                      {j.packages.join(" ")}
                    </div>
                    <button
                      className="mt-1 text-xs text-sky-700 hover:underline"
                      onClick={() => setOpen(open === j.id ? null : j.id)}
                    >
                      {open === j.id ? "Hide details" : "Details"}
                    </button>
                  </div>
                  <div className="flex gap-2">
                    {j.status === "pending_approval" &&
                      (j.can_approve ? (
                        <button
                          className="btn-primary"
                          onClick={() => setAction({ kind: "approve", job: j })}
                        >
                          Approve
                        </button>
                      ) : (
                        <span className="self-center text-xs text-slate-500">
                          Another admin has to approve
                        </span>
                      ))}
                    {j.status === "pending_approval" &&
                      j.can_approve &&
                      j.batch_id &&
                      items.filter(
                        (x) =>
                          x.batch_id === j.batch_id &&
                          x.status === "pending_approval",
                      ).length > 1 && (
                        <button
                          className="btn-secondary"
                          disabled={batch.isPending}
                          onClick={() => batch.mutate(j.batch_id as string)}
                        >
                          Approve all in this request
                        </button>
                      )}
                    {j.status === "pending_approval" && (
                      <button
                        className="btn-secondary"
                        onClick={() => setAction({ kind: "reject", job: j })}
                      >
                        Reject
                      </button>
                    )}
                    {(j.status === "failed" || j.status === "expired") &&
                      !isNoRetryKind(j.kind) && (
                        <button
                          className="btn-secondary"
                          disabled={again.isPending}
                          onClick={() => again.mutate(j)}
                        >
                          Try again
                        </button>
                      )}
                    {j.can_stop_waiting && (
                      <button
                        className="btn-secondary"
                        onClick={() => setAction({ kind: "stop", job: j })}
                      >
                        Stop waiting
                      </button>
                    )}
                    {(j.status === "pending_approval" ||
                      j.status === "approved") && (
                      <button
                        className="btn-secondary"
                        onClick={() => setAction({ kind: "cancel", job: j })}
                      >
                        Cancel
                      </button>
                    )}
                  </div>
                </div>
                {open === j.id && <JobDetails job={j} />}
              </li>
            ))}
          </ul>
        </>
      )}
      {action && (
        <Modal
          title={ACTION_TEXT[action.kind].title}
          onClose={() => {
            setAction(null);
            act.reset();
          }}
        >
          <p className="text-sm text-slate-700">
            {action.kind === "approve" ? (
              <>
                <strong>{action.job.hostname}</strong> will{" "}
                {action.job.dry_run
                  ? "work out (and change nothing)"
                  : action.job.kind === "install_windows_updates" ||
                      action.job.kind === "install_apple_updates" ||
                      action.job.kind === "install_software"
                    ? "install"
                    : action.job.kind === "remove_software"
                      ? "remove"
                      : "upgrade"}{" "}
                <span className="font-mono">
                  {action.job.packages.join(" ")}
                </span>{" "}
                {action.job.waiting_for_window
                  ? "when this machine's maintenance window opens"
                  : "within about 5 minutes"}
                .{" "}
                {action.job.reboot === "if_needed"
                  ? "If the update says a restart is needed, the machine restarts after a 10 minute warning (if its owner allowed that). "
                  : "It will not restart. "}
                {action.job.kind === "upgrade_packages"
                  ? "It stops without changing anything if the update would install or remove other packages."
                  : action.job.kind === "install_windows_updates"
                    ? "It skips any update that needs someone to answer a question or accept a licence."
                    : action.job.kind === "install_apple_updates"
                      ? "It installs only the Apple updates you named, one at a time, and never restarts the Mac itself. macOS system updates may need an administrator's password and can fail on Apple silicon."
                      : action.job.kind === "brew_upgrade"
                        ? "It upgrades only the Homebrew packages you named (formulae and casks), leaves old versions in place, and stops if the plan is too large."
                        : action.job.kind === "install_software"
                          ? "A copy that is already installed is left alone. It stops if installing would remove or downgrade anything else, and accepts winget's package agreement on Windows."
                          : action.job.kind === "remove_software"
                            ? "It removes only this program. If that would also remove any other package, it stops and changes nothing."
                            : "It only upgrades apps that are already installed, and accepts winget's package agreements for them."}
                {action.job.requested_by_email && (
                  <> Requested by {action.job.requested_by_email}.</>
                )}
              </>
            ) : action.kind === "stop" ? (
              <>
                <strong>{action.job.hostname}</strong> has been running{" "}
                <span className="font-mono">
                  {action.job.packages.join(" ")}
                </span>{" "}
                for longer than the agent&rsquo;s own time limit and has not
                reported back. Stopping the wait marks it failed so the machine
                is free for a new request. It does not stop anything on the
                machine; check it before trying again.
              </>
            ) : (
              <>
                {action.kind === "reject" ? "Reject" : "Cancel"} the request for{" "}
                <strong>{action.job.hostname}</strong> (
                <span className="font-mono">
                  {action.job.packages.join(" ")}
                </span>
                )?
              </>
            )}
          </p>
          {act.error && (
            <div className="mt-3">
              <ErrorBox error={act.error} />
            </div>
          )}
          <div className="mt-5 flex justify-end gap-2">
            <button className="btn-secondary" onClick={() => setAction(null)}>
              Back
            </button>
            <button
              className="btn-primary"
              disabled={act.isPending}
              onClick={() => act.mutate(action)}
            >
              {act.isPending ? "Working…" : ACTION_TEXT[action.kind].button}
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}
