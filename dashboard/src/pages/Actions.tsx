import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { ActionCard } from "../components/ActionCard";
import { GroupSelect, useGroupParam } from "../components/GroupSelect";
import { EmptyState, ErrorBox, PageHeader, Spinner } from "../components/ui";
import { api } from "../lib/api";

export function Actions() {
  const { org } = useAuth();
  const [group, setGroup] = useGroupParam();
  const q = useQuery({
    queryKey: ["actions", org?.id, group],
    queryFn: () => api.actions(undefined, group),
    placeholderData: keepPreviousData,
    refetchInterval: 60_000,
  });

  if (q.isLoading) return <Spinner />;
  if (q.error)
    return <ErrorBox error={q.error} onRetry={() => void q.refetch()} />;
  const d = q.data!;

  return (
    <>
      <PageHeader
        title="Actions"
        subtitle="Your updates in the order to do them: CISA deadlines first, then the biggest risk."
      />
      <div className="mb-4 max-w-xs">
        <GroupSelect id="a-group" value={group} onChange={setGroup} />
      </div>
      {d.open_findings === 0 ? (
        <EmptyState title="Nothing to fix right now">
          There are no open findings. New ones show up here after a machine
          reports.
          <div className="mt-4">
            <Link className="btn-primary" to="/machines">
              See machines
            </Link>
          </div>
        </EmptyState>
      ) : (
        <>
          {d.actions.length > 0 && (
            <p
              role="status"
              className="mb-4 rounded bg-emerald-50 p-3 text-sm text-emerald-900"
            >
              Doing the first {d.top_actions_count} action
              {d.top_actions_count === 1 ? "" : "s"} removes about{" "}
              {Math.round(d.top_actions_pct)}% of your open risk.
            </p>
          )}
          {d.actions.length > 0 ? (
            <ol className="space-y-4">
              {d.actions.map((a) => (
                <ActionCard
                  key={a.key}
                  action={a}
                  groupId={group || undefined}
                />
              ))}
            </ol>
          ) : (
            <EmptyState title="No updates are available yet">
              Your open findings have no released fix at the moment. They are
              listed below.
            </EmptyState>
          )}
          {d.no_fix.length > 0 && (
            <section className="mt-8" aria-labelledby="nofix-h">
              <h2
                id="nofix-h"
                className="text-sm font-semibold uppercase tracking-wide text-slate-600"
              >
                No fix released yet
              </h2>
              <p className="mb-3 mt-1 text-sm text-slate-600">
                Nothing to install for these today. Check them again after the
                next update, or reduce exposure (remove the package or limit who
                can reach it).
              </p>
              <ol className="space-y-4">
                {d.no_fix.map((a) => (
                  <ActionCard
                    key={a.key}
                    action={a}
                    groupId={group || undefined}
                  />
                ))}
              </ol>
            </section>
          )}
        </>
      )}
    </>
  );
}
