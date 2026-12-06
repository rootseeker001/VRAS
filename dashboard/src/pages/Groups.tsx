import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { Link } from "react-router-dom";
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
import { atLeast, machineDetail, machineLabels } from "../lib/format";
import type { Group, Machine } from "../lib/types";

export function Groups() {
  const { org } = useAuth();
  const qc = useQueryClient();
  const isAdmin = atLeast(org?.role, "admin");
  const groups = useGroups();
  const machines = useQuery({
    queryKey: ["machines", org?.id],
    queryFn: api.machines,
  });
  const [name, setName] = useState("");
  const [rename, setRename] = useState<Group | null>(null);
  const [members, setMembers] = useState<Group | null>(null);
  const [remove, setRemove] = useState<Group | null>(null);

  // Groups appear on machine rows and in every filter, so refresh everything that shows them.
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ["groups"] });
    void qc.invalidateQueries({ queryKey: ["machines"] });
  };
  const create = useMutation({
    mutationFn: () => api.createGroup(name.trim()),
    onSuccess: () => {
      setName("");
      refresh();
    },
  });
  const del = useMutation({
    mutationFn: (id: string) => api.deleteGroup(id),
    onSuccess: () => {
      setRemove(null);
      refresh();
    },
  });

  return (
    <>
      <PageHeader
        title="Groups"
        subtitle="Put machines into named groups (Production, Finance laptops, Test lab). A machine can be in several. Then filter Overview, Risks, Actions, Machines, Software and Report by group."
      />

      {isAdmin && (
        <form
          className="card mb-4 flex flex-wrap items-end gap-3 p-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (name.trim()) create.mutate();
          }}
        >
          <div className="min-w-[14rem] flex-1">
            <label htmlFor="g-new" className="label">
              New group
            </label>
            <input
              id="g-new"
              className="input"
              maxLength={40}
              placeholder="for example: Production"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <button
            className="btn-primary"
            disabled={create.isPending || !name.trim()}
          >
            {create.isPending ? "Creating…" : "Create group"}
          </button>
          {create.error && (
            <div className="w-full">
              <ErrorBox error={create.error} />
            </div>
          )}
        </form>
      )}

      {groups.isLoading ? (
        <Spinner />
      ) : groups.error ? (
        <ErrorBox error={groups.error} onRetry={() => void groups.refetch()} />
      ) : groups.data && groups.data.length === 0 ? (
        <EmptyState title="No groups yet">
          {isAdmin
            ? "Type a name above and press “Create group”, then choose which machines belong to it."
            : "Ask an organization admin to create groups."}
        </EmptyState>
      ) : (
        <div className="card overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-slate-200 bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-3 py-2">Group</th>
                <th className="px-3 py-2 text-right">Machines</th>
                <th className="px-3 py-2">See</th>
                {isAdmin && <th className="px-3 py-2" />}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {groups.data?.map((g) => (
                <tr key={g.id} className="hover:bg-slate-50">
                  <td className="px-3 py-2 font-medium">{g.name}</td>
                  <td className="px-3 py-2 text-right tabular-nums">
                    {g.machine_count}
                  </td>
                  <td className="space-x-3 whitespace-nowrap px-3 py-2">
                    <Link
                      className="text-sky-700 hover:underline"
                      to={`/machines?group=${g.id}`}
                    >
                      Machines
                    </Link>
                    <Link
                      className="text-sky-700 hover:underline"
                      to={`/risks?group=${g.id}`}
                    >
                      Risks
                    </Link>
                    <Link
                      className="text-sky-700 hover:underline"
                      to={`/actions?group=${g.id}`}
                    >
                      Actions
                    </Link>
                  </td>
                  {isAdmin && (
                    <td className="space-x-3 whitespace-nowrap px-3 py-2 text-right">
                      <button
                        className="text-xs text-sky-700 hover:underline"
                        onClick={() => setMembers(g)}
                      >
                        Choose machines
                      </button>
                      <button
                        className="text-xs text-sky-700 hover:underline"
                        onClick={() => setRename(g)}
                      >
                        Rename
                      </button>
                      <button
                        className="text-xs text-red-700 hover:underline"
                        onClick={() => setRemove(g)}
                      >
                        Delete
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {rename && (
        <RenameGroup
          group={rename}
          onClose={() => setRename(null)}
          onDone={refresh}
        />
      )}
      {members && machines.data && (
        <ChooseMachines
          group={members}
          machines={machines.data.items}
          onClose={() => setMembers(null)}
          onDone={refresh}
        />
      )}
      {remove && (
        <Modal
          title={`Delete “${remove.name}”?`}
          onClose={() => setRemove(null)}
        >
          <p className="text-sm text-slate-700">
            This removes the group only. Its {remove.machine_count} machine
            {remove.machine_count === 1 ? "" : "s"} and their findings stay
            exactly as they are.
          </p>
          {del.error && (
            <div className="mt-3">
              <ErrorBox error={del.error} />
            </div>
          )}
          <div className="mt-5 flex justify-end gap-2">
            <button className="btn-secondary" onClick={() => setRemove(null)}>
              Cancel
            </button>
            <button
              className="btn-danger"
              disabled={del.isPending}
              onClick={() => del.mutate(remove.id)}
            >
              {del.isPending ? "Deleting…" : "Delete group"}
            </button>
          </div>
        </Modal>
      )}
    </>
  );
}

function RenameGroup({
  group,
  onClose,
  onDone,
}: {
  group: Group;
  onClose: () => void;
  onDone: () => void;
}) {
  const [name, setName] = useState(group.name);
  const save = useMutation({
    mutationFn: () => api.renameGroup(group.id, name.trim()),
    onSuccess: () => {
      onDone();
      onClose();
    },
  });
  return (
    <Modal title="Rename group" onClose={onClose}>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          if (name.trim()) save.mutate();
        }}
      >
        <label htmlFor="g-name" className="label">
          Group name
        </label>
        <input
          id="g-name"
          className="input"
          autoFocus
          maxLength={40}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        {save.error && (
          <div className="mt-3">
            <ErrorBox error={save.error} />
          </div>
        )}
        <div className="mt-5 flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button
            type="submit"
            className="btn-primary"
            disabled={save.isPending || !name.trim()}
          >
            {save.isPending ? "Saving…" : "Save"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function ChooseMachines({
  group,
  machines,
  onClose,
  onDone,
}: {
  group: Group;
  machines: Machine[];
  onClose: () => void;
  onDone: () => void;
}) {
  const labels = machineLabels(machines);
  const [picked, setPicked] = useState<Set<string>>(
    () =>
      new Set(
        machines
          .filter((m) => m.groups.some((g) => g.id === group.id))
          .map((m) => m.agent_id),
      ),
  );
  const [filter, setFilter] = useState("");
  const needle = filter.trim().toLowerCase();
  const visible = machines.filter(
    (m) =>
      !needle ||
      (labels.get(m.agent_id) ?? m.hostname).toLowerCase().includes(needle) ||
      m.hostname.toLowerCase().includes(needle),
  );
  const save = useMutation({
    mutationFn: () => api.setGroupMachines(group.id, [...picked]),
    onSuccess: () => {
      onDone();
      onClose();
    },
  });
  function toggle(id: string) {
    const next = new Set(picked);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setPicked(next);
  }
  function setAllVisible(on: boolean) {
    const next = new Set(picked);
    for (const m of visible) {
      if (on) next.add(m.agent_id);
      else next.delete(m.agent_id);
    }
    setPicked(next);
  }

  return (
    <Modal title={`Machines in “${group.name}”`} onClose={onClose}>
      {machines.length === 0 ? (
        <p className="text-sm text-slate-700">
          There are no machines yet. Add a machine first.
        </p>
      ) : (
        <>
          <label htmlFor="g-find" className="label">
            Find a machine
          </label>
          <input
            id="g-find"
            className="input"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
          <div className="mb-2 mt-2 flex items-center gap-3 text-xs">
            <button
              type="button"
              className="text-sky-700 hover:underline"
              onClick={() => setAllVisible(true)}
            >
              Select all shown
            </button>
            <button
              type="button"
              className="text-sky-700 hover:underline"
              onClick={() => setAllVisible(false)}
            >
              Clear all shown
            </button>
            <span className="ml-auto text-slate-500">
              {picked.size} selected
            </span>
          </div>
          <ul className="max-h-72 divide-y divide-slate-100 overflow-y-auto rounded border border-slate-200">
            {visible.map((m) => (
              <li key={m.agent_id}>
                <label className="flex cursor-pointer items-center gap-3 px-3 py-2 text-sm hover:bg-slate-50">
                  <input
                    type="checkbox"
                    checked={picked.has(m.agent_id)}
                    onChange={() => toggle(m.agent_id)}
                  />
                  <span className="font-medium">
                    {labels.get(m.agent_id) ?? m.hostname}
                  </span>
                  <span className="text-xs text-slate-500">
                    {machineDetail(m)}
                  </span>
                </label>
              </li>
            ))}
            {visible.length === 0 && (
              <li className="px-3 py-3 text-sm text-slate-500">
                No machine matches.
              </li>
            )}
          </ul>
        </>
      )}
      {save.error && (
        <div className="mt-3">
          <ErrorBox error={save.error} />
        </div>
      )}
      <div className="mt-5 flex justify-end gap-2">
        <button className="btn-secondary" onClick={onClose}>
          Cancel
        </button>
        <button
          className="btn-primary"
          disabled={save.isPending}
          onClick={() => save.mutate()}
        >
          {save.isPending ? "Saving…" : "Save"}
        </button>
      </div>
    </Modal>
  );
}
