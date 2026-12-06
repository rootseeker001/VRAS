import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { useSearchParams } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { api } from "../lib/api";

/** The chosen group lives in the URL (?group=ID), so a filtered page can be bookmarked or shared. */
export function useGroupParam(): [string, (id: string) => void] {
  const [params, setParams] = useSearchParams();
  const id = params.get("group") ?? "";
  function set(value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set("group", value);
    else next.delete("group");
    next.delete("page");
    next.delete("agent_id"); // a machine picked earlier may not be in the new group
    setParams(next, { replace: true });
  }
  return [id, set];
}

export function useGroups() {
  const { org } = useAuth();
  return useQuery({
    queryKey: ["groups", org?.id],
    queryFn: api.groups,
    retry: false,
  });
}

/** A "Group" drop-down. Renders nothing until the organization has at least one group. */
export function GroupSelect({
  id = "f-group",
  value,
  onChange,
}: {
  id?: string;
  value: string;
  onChange: (id: string) => void;
}) {
  const groups = useGroups();
  const list = groups.data ?? [];
  // A deleted group left in the address bar would only produce an error: drop it.
  useEffect(() => {
    if (value && groups.data && !groups.data.some((g) => g.id === value))
      onChange("");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value, groups.data]);
  if (list.length === 0) return null;
  return (
    <div>
      <label htmlFor={id} className="label">
        Group
      </label>
      <select
        id={id}
        className="input"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      >
        <option value="">All machines</option>
        {list.map((g) => (
          <option key={g.id} value={g.id}>
            {g.name} ({g.machine_count})
          </option>
        ))}
      </select>
    </div>
  );
}
