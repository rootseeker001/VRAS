import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useAuth } from "../auth/AuthProvider";
import { GroupSelect } from "../components/GroupSelect";
import {
  EmptyState,
  ErrorBox,
  Modal,
  PageHeader,
  Spinner,
} from "../components/ui";
import { api } from "../lib/api";
import {
  atLeast,
  saveBlob,
  scheduleText,
  timeAgo,
  WEEKDAYS,
} from "../lib/format";
import {
  REPORT_TYPES,
  REPORT_TYPE_LABELS,
  type ReportFrequency,
  type ReportType,
  type SavedReport,
  type SavedReportInput,
} from "../lib/types";

const PERIODS = [30, 90, 180, 365];

const BLANK: SavedReportInput = {
  name: "",
  report_type: "vulnerabilities",
  group_id: null,
  period_days: 90,
  frequency: "weekly",
  weekday: 0,
  day_of_month: null,
  recipients: [],
  is_active: true,
};

function PeriodSelect({
  id,
  value,
  onChange,
}: {
  id: string;
  value: number;
  onChange: (n: number) => void;
}) {
  return (
    <div>
      <label htmlFor={id} className="label">
        Period
      </label>
      <select
        id={id}
        className="input"
        value={value}
        onChange={(e) => onChange(Number(e.target.value))}
      >
        {PERIODS.map((d) => (
          <option key={d} value={d}>
            Last {d} days
          </option>
        ))}
      </select>
    </div>
  );
}

function DownloadNow() {
  const [type, setType] = useState<ReportType>("vulnerabilities");
  const [group, setGroup] = useState("");
  const [days, setDays] = useState(90);
  const get = useMutation({
    mutationFn: () => api.downloadReport(type, days, group || undefined),
    onSuccess: ({ blob, filename }) => saveBlob(blob, filename),
  });
  return (
    <section className="card mb-6 p-4" aria-label="Download a report">
      <h2 className="text-base font-semibold">Download a report now</h2>
      <div className="mt-3 flex flex-wrap items-end gap-3">
        <div>
          <label htmlFor="dl-type" className="label">
            Report
          </label>
          <select
            id="dl-type"
            className="input"
            value={type}
            onChange={(e) => setType(e.target.value as ReportType)}
          >
            {REPORT_TYPES.map((t) => (
              <option key={t} value={t}>
                {REPORT_TYPE_LABELS[t]}
              </option>
            ))}
          </select>
        </div>
        <GroupSelect id="dl-group" value={group} onChange={setGroup} />
        {type === "remediation" && (
          <PeriodSelect id="dl-days" value={days} onChange={setDays} />
        )}
        <button
          className="btn-primary"
          disabled={get.isPending}
          onClick={() => get.mutate()}
        >
          {get.isPending ? "Preparing…" : "Download CSV"}
        </button>
      </div>
      {get.error && (
        <p role="alert" className="mt-2 text-sm text-red-800">
          {get.error.message}
        </p>
      )}
      <p className="mt-2 text-xs text-slate-500">
        Files hold up to 20,000 rows and open in Excel or Google Sheets. For a
        one-page summary to print or save as PDF, use the Report page.
      </p>
    </section>
  );
}

function ReportForm({
  initial,
  onDone,
}: {
  initial: SavedReport | null;
  onDone: () => void;
}) {
  const qc = useQueryClient();
  const [v, setV] = useState<SavedReportInput>(
    initial
      ? {
          name: initial.name,
          report_type: initial.report_type,
          group_id: initial.group_id,
          period_days: initial.period_days,
          frequency: initial.frequency,
          weekday: initial.weekday,
          day_of_month: initial.day_of_month,
          recipients: initial.recipients,
          is_active: initial.is_active,
        }
      : BLANK,
  );
  const [error, setError] = useState("");
  const members = useQuery({ queryKey: ["members"], queryFn: api.members });
  const people = (members.data ?? []).filter((m) => m.email);
  const save = useMutation({
    mutationFn: (b: SavedReportInput) =>
      initial ? api.updateSavedReport(initial.id, b) : api.createSavedReport(b),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["saved-reports"] });
      onDone();
    },
    onError: (e: Error) => setError(e.message),
  });

  function setFrequency(f: ReportFrequency) {
    setV({
      ...v,
      frequency: f,
      weekday: f === "weekly" ? (v.weekday ?? 0) : null,
      day_of_month: f === "monthly" ? (v.day_of_month ?? 1) : null,
    });
  }
  function toggle(email: string) {
    setV({
      ...v,
      recipients: v.recipients.includes(email)
        ? v.recipients.filter((e) => e !== email)
        : [...v.recipients, email],
    });
  }
  function submit(e: FormEvent) {
    e.preventDefault();
    if (!v.name.trim()) return setError("Give the report a name.");
    if (v.frequency !== "none" && v.recipients.length === 0)
      return setError("Choose at least one person to send it to.");
    setError("");
    save.mutate({ ...v, name: v.name.trim() });
  }

  return (
    <form noValidate onSubmit={submit} className="space-y-3">
      <div>
        <label htmlFor="sr-name" className="label">
          Name
        </label>
        <input
          id="sr-name"
          className="input w-full"
          maxLength={80}
          value={v.name}
          onChange={(e) => setV({ ...v, name: e.target.value })}
        />
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="sr-type" className="label">
            Report
          </label>
          <select
            id="sr-type"
            className="input w-full"
            value={v.report_type}
            onChange={(e) =>
              setV({ ...v, report_type: e.target.value as ReportType })
            }
          >
            {REPORT_TYPES.map((t) => (
              <option key={t} value={t}>
                {REPORT_TYPE_LABELS[t]}
              </option>
            ))}
          </select>
        </div>
        <GroupSelect
          id="sr-group"
          value={v.group_id ?? ""}
          onChange={(g) => setV({ ...v, group_id: g || null })}
        />
        {v.report_type === "remediation" && (
          <PeriodSelect
            id="sr-days"
            value={v.period_days}
            onChange={(n) => setV({ ...v, period_days: n })}
          />
        )}
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="sr-freq" className="label">
            E-mail it
          </label>
          <select
            id="sr-freq"
            className="input w-full"
            value={v.frequency}
            onChange={(e) => setFrequency(e.target.value as ReportFrequency)}
          >
            <option value="none">Never (just keep it saved)</option>
            <option value="daily">Every day</option>
            <option value="weekly">Every week</option>
            <option value="monthly">Every month</option>
          </select>
        </div>
        {v.frequency === "weekly" && (
          <div>
            <label htmlFor="sr-weekday" className="label">
              On
            </label>
            <select
              id="sr-weekday"
              className="input w-full"
              value={v.weekday ?? 0}
              onChange={(e) => setV({ ...v, weekday: Number(e.target.value) })}
            >
              {WEEKDAYS.map((d, i) => (
                <option key={d} value={i}>
                  {d}
                </option>
              ))}
            </select>
          </div>
        )}
        {v.frequency === "monthly" && (
          <div>
            <label htmlFor="sr-dom" className="label">
              Day of the month
            </label>
            <select
              id="sr-dom"
              className="input w-full"
              value={v.day_of_month ?? 1}
              onChange={(e) =>
                setV({ ...v, day_of_month: Number(e.target.value) })
              }
            >
              {Array.from({ length: 28 }, (_, i) => i + 1).map((d) => (
                <option key={d} value={d}>
                  {d}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>
      {v.frequency !== "none" && (
        <p className="text-xs text-slate-500">
          Sent in the morning, UTC (09:30 in Pakistan), with the file attached.
        </p>
      )}
      <fieldset>
        <legend className="label">Send to</legend>
        {members.isLoading && <Spinner label="Loading people…" />}
        <div className="mt-1 space-y-1">
          {people.map((m) => (
            <label key={m.user_id} className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={v.recipients.includes(m.email as string)}
                onChange={() => toggle(m.email as string)}
              />
              {m.email}
            </label>
          ))}
        </div>
        <p className="mt-1 text-xs text-slate-500">
          Only people in your organization. Invite others under Settings, Team.
        </p>
      </fieldset>
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={v.is_active}
          onChange={(e) => setV({ ...v, is_active: e.target.checked })}
        />
        Active (untick to pause the e-mails)
      </label>
      {error && (
        <p role="alert" className="text-sm text-red-800">
          {error}
        </p>
      )}
      <div className="flex gap-2">
        <button className="btn-primary" disabled={save.isPending}>
          {initial ? "Save changes" : "Save report"}
        </button>
        <button type="button" className="btn-secondary" onClick={onDone}>
          Cancel
        </button>
      </div>
    </form>
  );
}

function ReportCard({
  r,
  isAdmin,
  canDownload,
  onEdit,
  onDelete,
}: {
  r: SavedReport;
  isAdmin: boolean;
  canDownload: boolean;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null);
  const get = useMutation({
    mutationFn: () => api.downloadSavedReport(r.id),
    onSuccess: ({ blob, filename }) => saveBlob(blob, filename),
  });
  const qc = useQueryClient();
  const send = useMutation({
    mutationFn: () => api.sendSavedReport(r.id),
    onSuccess: (res) => {
      setNote({ ok: res.ok, text: res.detail });
    },
    onError: (e: Error) => setNote({ ok: false, text: e.message }),
    onSettled: () => void qc.invalidateQueries({ queryKey: ["saved-reports"] }),
  });
  return (
    <li className="card p-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 className="font-medium">
            {r.name}
            {!r.is_active && r.frequency !== "none" && (
              <span className="ml-2 rounded bg-slate-200 px-1.5 py-0.5 text-xs text-slate-700">
                paused
              </span>
            )}
          </h3>
          <p className="text-sm text-slate-600">
            {REPORT_TYPE_LABELS[r.report_type]}
            {r.group_name ? ` · group: ${r.group_name}` : " · all machines"}
            {r.report_type === "remediation"
              ? ` · last ${r.period_days} days`
              : ""}
          </p>
          <p className="mt-1 text-sm">
            {scheduleText(r)}
            {r.recipients.length > 0 && (
              <span className="text-slate-600">
                {" "}
                to {r.recipients.join(", ")}
              </span>
            )}
          </p>
          {r.last_sent_on && !r.last_error && (
            <p className="text-xs text-slate-500">
              Last sent {r.last_sent_on}.
            </p>
          )}
          {r.last_error && (
            <p className="text-xs text-red-800">
              Last attempt failed
              {r.last_attempt_at ? ` ${timeAgo(r.last_attempt_at)}` : ""}:{" "}
              {r.last_error}
            </p>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          {canDownload && (
            <button
              className="btn-secondary"
              disabled={get.isPending}
              onClick={() => get.mutate()}
            >
              Download
            </button>
          )}
          {isAdmin && r.recipients.length > 0 && (
            <button
              className="btn-secondary"
              disabled={send.isPending}
              onClick={() => send.mutate()}
            >
              {send.isPending ? "Sending…" : "Send now"}
            </button>
          )}
          {isAdmin && (
            <>
              <button className="btn-secondary" onClick={onEdit}>
                Edit
              </button>
              <button className="btn-danger" onClick={onDelete}>
                Delete
              </button>
            </>
          )}
        </div>
      </div>
      {get.error && (
        <p role="alert" className="mt-2 text-sm text-red-800">
          {get.error.message}
        </p>
      )}
      {note && (
        <p
          role="status"
          className={`mt-2 text-sm ${note.ok ? "text-green-800" : "text-red-800"}`}
        >
          {note.text}
        </p>
      )}
    </li>
  );
}

export function SavedReports() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const isAdmin = atLeast(org?.role, "admin");
  const list = useQuery({
    queryKey: ["saved-reports", org?.id],
    queryFn: api.savedReports,
  });
  const [editing, setEditing] = useState<SavedReport | "new" | null>(null);
  const [removing, setRemoving] = useState<SavedReport | null>(null);
  const del = useMutation({
    mutationFn: (id: string) => api.deleteSavedReport(id),
    onSuccess: () => {
      setRemoving(null);
      void qc.invalidateQueries({ queryKey: ["saved-reports"] });
    },
  });

  return (
    <>
      <PageHeader
        title="Saved reports"
        subtitle="Download a report as a spreadsheet, or have VRAS e-mail it to your team every day, week or month."
        actions={
          isAdmin ? (
            <button className="btn-primary" onClick={() => setEditing("new")}>
              New saved report
            </button>
          ) : undefined
        }
      />
      {atLeast(org?.role, "analyst") && <DownloadNow />}
      <h2 className="mb-2 text-base font-semibold">Your saved reports</h2>
      {list.isLoading && <Spinner />}
      {list.error && (
        <ErrorBox error={list.error} onRetry={() => void list.refetch()} />
      )}
      {list.data && list.data.length === 0 && (
        <EmptyState title="No saved reports yet">
          {isAdmin
            ? "Press New saved report to choose what goes in it and who gets it."
            : "An admin can save reports here for the team."}
        </EmptyState>
      )}
      <ul className="space-y-3">
        {list.data?.map((r) => (
          <ReportCard
            key={r.id}
            r={r}
            isAdmin={isAdmin}
            canDownload={atLeast(org?.role, "analyst")}
            onEdit={() => setEditing(r)}
            onDelete={() => setRemoving(r)}
          />
        ))}
      </ul>
      {editing && (
        <Modal
          title={editing === "new" ? "New saved report" : "Edit saved report"}
          onClose={() => setEditing(null)}
        >
          <ReportForm
            initial={editing === "new" ? null : editing}
            onDone={() => setEditing(null)}
          />
        </Modal>
      )}
      {removing && (
        <Modal title="Delete saved report" onClose={() => setRemoving(null)}>
          <p className="text-sm">
            Delete <b>{removing.name}</b>? Its e-mails stop. Reports already
            sent stay in people&apos;s inboxes.
          </p>
          {del.error && (
            <p role="alert" className="mt-2 text-sm text-red-800">
              {del.error.message}
            </p>
          )}
          <div className="mt-4 flex gap-2">
            <button
              className="btn-danger"
              disabled={del.isPending}
              onClick={() => del.mutate(removing.id)}
            >
              Delete
            </button>
            <button className="btn-secondary" onClick={() => setRemoving(null)}>
              Cancel
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}
