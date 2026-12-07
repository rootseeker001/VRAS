import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useAuth } from "../auth/AuthProvider";
import { useGroups } from "../components/GroupSelect";
import {
  EmptyState,
  ErrorBox,
  Modal,
  PageHeader,
  Spinner,
} from "../components/ui";
import { api } from "../lib/api";
import { atLeast } from "../lib/format";
import {
  WEEKDAYS,
  type MaintenanceWindow,
  type MaintenanceWindowInput,
} from "../lib/types";

const DURATIONS = [
  { minutes: 30, label: "30 minutes" },
  { minutes: 60, label: "1 hour" },
  { minutes: 120, label: "2 hours" },
  { minutes: 180, label: "3 hours" },
  { minutes: 240, label: "4 hours" },
  { minutes: 360, label: "6 hours" },
  { minutes: 480, label: "8 hours" },
  { minutes: 720, label: "12 hours" },
  { minutes: 1440, label: "All day" },
];

function browserZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

function blank(): MaintenanceWindowInput {
  return {
    name: "",
    group_id: null,
    days: [6],
    start_time: "02:00",
    duration_minutes: 120,
    timezone: browserZone(),
    is_active: true,
  };
}

function WindowForm({
  initial,
  editing,
  onClose,
}: {
  initial: MaintenanceWindowInput;
  editing: MaintenanceWindow | null;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const groups = useGroups();
  const [f, setF] = useState<MaintenanceWindowInput>(initial);
  const save = useMutation({
    mutationFn: () =>
      editing
        ? api.updateMaintenanceWindow(editing.id, f)
        : api.createMaintenanceWindow(f),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["maintenance"] });
      onClose();
    },
  });
  const toggleDay = (d: number) =>
    setF((p) => ({
      ...p,
      days: p.days.includes(d)
        ? p.days.filter((x) => x !== d)
        : [...p.days, d].sort(),
    }));
  const ok = f.name.trim() !== "" && f.days.length > 0;
  const durations = DURATIONS.some((d) => d.minutes === f.duration_minutes)
    ? DURATIONS
    : [
        ...DURATIONS,
        { minutes: f.duration_minutes, label: `${f.duration_minutes} minutes` },
      ].sort((a, b) => a.minutes - b.minutes);
  return (
    <Modal
      title={editing ? "Change maintenance window" : "New maintenance window"}
      onClose={onClose}
    >
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          if (ok) save.mutate();
        }}
      >
        <div>
          <label htmlFor="mw-name" className="label">
            Name
          </label>
          <input
            id="mw-name"
            className="input"
            maxLength={60}
            placeholder="for example: Sunday night patching"
            value={f.name}
            onChange={(e) => setF({ ...f, name: e.target.value })}
          />
        </div>
        <fieldset>
          <legend className="label">Days</legend>
          <div className="flex flex-wrap gap-3 text-sm">
            {WEEKDAYS.map((name, d) => (
              <label key={name} className="flex items-center gap-1">
                <input
                  type="checkbox"
                  checked={f.days.includes(d)}
                  onChange={() => toggleDay(d)}
                />
                {name}
              </label>
            ))}
          </div>
        </fieldset>
        <div className="flex flex-wrap gap-3">
          <div>
            <label htmlFor="mw-start" className="label">
              Starts at
            </label>
            <input
              id="mw-start"
              type="time"
              className="input"
              value={f.start_time}
              onChange={(e) => setF({ ...f, start_time: e.target.value })}
            />
          </div>
          <div>
            <label htmlFor="mw-length" className="label">
              Stays open for
            </label>
            <select
              id="mw-length"
              className="input"
              value={f.duration_minutes}
              onChange={(e) =>
                setF({ ...f, duration_minutes: Number(e.target.value) })
              }
            >
              {durations.map((d) => (
                <option key={d.minutes} value={d.minutes}>
                  {d.label}
                </option>
              ))}
            </select>
          </div>
        </div>
        <div>
          <label htmlFor="mw-zone" className="label">
            Time zone
          </label>
          <input
            id="mw-zone"
            className="input"
            maxLength={64}
            value={f.timezone}
            onChange={(e) => setF({ ...f, timezone: e.target.value })}
          />
          <p className="mt-1 text-xs text-slate-500">
            A name such as Asia/Karachi or Europe/London. The start time is the
            clock time in that place, so it follows daylight saving.
          </p>
        </div>
        <div>
          <label htmlFor="mw-group" className="label">
            Applies to
          </label>
          <select
            id="mw-group"
            className="input"
            value={f.group_id ?? ""}
            onChange={(e) => setF({ ...f, group_id: e.target.value || null })}
          >
            <option value="">Every machine</option>
            {groups.data?.map((g) => (
              <option key={g.id} value={g.id}>
                Group: {g.name}
              </option>
            ))}
          </select>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={f.is_active}
            onChange={(e) => setF({ ...f, is_active: e.target.checked })}
          />
          In use (untick to keep it but ignore it)
        </label>
        {save.error && <ErrorBox error={save.error} />}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>
            Back
          </button>
          <button className="btn-primary" disabled={!ok || save.isPending}>
            {save.isPending ? "Saving…" : "Save"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

export function Maintenance() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const isAdmin = atLeast(org?.role, "admin");
  const [form, setForm] = useState<{
    initial: MaintenanceWindowInput;
    editing: MaintenanceWindow | null;
  } | null>(null);
  const [remove, setRemove] = useState<MaintenanceWindow | null>(null);
  const q = useQuery({
    queryKey: ["maintenance", org?.id],
    queryFn: api.maintenanceWindows,
  });
  const del = useMutation({
    mutationFn: (id: string) => api.deleteMaintenanceWindow(id),
    onSuccess: () => {
      setRemove(null);
      void qc.invalidateQueries({ queryKey: ["maintenance"] });
    },
  });
  const edit = (w: MaintenanceWindow) =>
    setForm({
      editing: w,
      initial: {
        name: w.name,
        group_id: w.group_id,
        days: w.days,
        start_time: w.start_time.slice(0, 5),
        duration_minutes: w.duration_minutes,
        timezone: w.timezone,
        is_active: w.is_active,
      },
    });
  return (
    <>
      <PageHeader
        title="Maintenance windows"
        subtitle="Choose when approved updates may run. A machine that falls under a window only gets real update requests while the window is open."
      />
      <p className="mb-4 text-sm text-slate-600">
        A window can cover every machine or one group. A machine under several
        windows can run in any of them. A request approved while the window is
        closed waits for the next one; an admin can still choose{" "}
        <strong>Run now even outside the window</strong> on a request, and that
        is recorded in the audit log. Previews are never held back. Machines
        need agent 0.8.0 or newer to follow windows.
      </p>
      {isAdmin && (
        <div className="mb-4">
          <button
            className="btn-primary"
            onClick={() => setForm({ initial: blank(), editing: null })}
          >
            New window
          </button>
        </div>
      )}
      {q.isLoading ? (
        <Spinner />
      ) : q.error ? (
        <ErrorBox error={q.error} onRetry={() => void q.refetch()} />
      ) : q.data && q.data.length === 0 ? (
        <EmptyState title="No maintenance windows">
          Without one, approved updates run as soon as the machine asks for them
          (about every 5 minutes).
        </EmptyState>
      ) : (
        <ul className="card divide-y divide-slate-100">
          {q.data?.map((w) => (
            <li
              key={w.id}
              className="flex flex-wrap items-start justify-between gap-3 p-4"
            >
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">{w.name}</span>
                  {!w.is_active && (
                    <span className="rounded bg-slate-100 px-1.5 py-0.5 text-xs text-slate-700">
                      not in use
                    </span>
                  )}
                </div>
                <div className="text-sm text-slate-700">{w.summary}</div>
                <div className="text-xs text-slate-500">
                  {w.group_name ? `Group ${w.group_name}` : "Every machine"} ·{" "}
                  {w.machine_count}{" "}
                  {w.machine_count === 1 ? "machine" : "machines"}
                  {w.next_start &&
                    ` · next opens ${new Date(w.next_start).toLocaleString()}`}
                </div>
              </div>
              {isAdmin && (
                <div className="flex gap-2">
                  <button className="btn-secondary" onClick={() => edit(w)}>
                    Change
                  </button>
                  <button
                    className="btn-secondary"
                    onClick={() => setRemove(w)}
                  >
                    Delete
                  </button>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      {form && (
        <WindowForm
          initial={form.initial}
          editing={form.editing}
          onClose={() => setForm(null)}
        />
      )}
      {remove && (
        <Modal
          title="Delete this window?"
          onClose={() => {
            setRemove(null);
            del.reset();
          }}
        >
          <p className="text-sm text-slate-700">
            Delete <strong>{remove.name}</strong> ({remove.summary})? Machines
            it covered will run approved updates as soon as they ask, unless
            another window applies. Requests already waiting keep the deadline
            they were signed with.
          </p>
          {del.error && (
            <div className="mt-3">
              <ErrorBox error={del.error} />
            </div>
          )}
          <div className="mt-5 flex justify-end gap-2">
            <button className="btn-secondary" onClick={() => setRemove(null)}>
              Back
            </button>
            <button
              className="btn-primary"
              disabled={del.isPending}
              onClick={() => del.mutate(remove.id)}
            >
              {del.isPending ? "Deleting…" : "Delete window"}
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}
