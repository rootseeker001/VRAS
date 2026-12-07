import { useQuery } from "@tanstack/react-query";
import { useAuth } from "../auth/AuthProvider";
import { api } from "../lib/api";
import type { Guide } from "../lib/types";
import { CopyBlock } from "./CopyBlock";
import { ErrorBox, Spinner } from "./ui";

const RISK_STYLE: Record<Guide["risk"], string> = {
  low: "bg-emerald-50 text-emerald-900",
  medium: "bg-amber-50 text-amber-900",
  high: "bg-red-50 text-red-900",
};

function Bullets({ title, items }: { title: string; items: string[] }) {
  if (items.length === 0) return null;
  return (
    <section>
      <h4 className="text-sm font-semibold text-slate-800">{title}</h4>
      <ul className="mt-1 list-disc space-y-1 pl-5 text-sm text-slate-700">
        {items.map((t) => (
          <li key={t}>{t}</li>
        ))}
      </ul>
    </section>
  );
}

function Steps({
  title,
  items,
  numbered,
}: {
  title: string;
  items: Guide["steps"];
  numbered?: boolean;
}) {
  if (items.length === 0) return null;
  const List = numbered ? "ol" : "ul";
  return (
    <section>
      <h4 className="text-sm font-semibold text-slate-800">{title}</h4>
      <List
        className={`mt-1 space-y-2 pl-5 text-sm text-slate-700 ${numbered ? "list-decimal" : "list-disc"}`}
      >
        {items.map((s) => (
          <li key={s.text + (s.command ?? "")}>
            {s.text}
            {s.command && (
              <div className="mt-1">
                <CopyBlock label="Command" text={s.command} />
              </div>
            )}
          </li>
        ))}
      </List>
    </section>
  );
}

/** "How to do this safely" for one Actions card: what to do, what could break, how to check, how to go back. */
export function GuidePanel({
  actionKey,
  groupId,
}: {
  actionKey: string;
  groupId?: string;
}) {
  const { org } = useAuth();
  const q = useQuery({
    queryKey: ["action-guide", org?.id, actionKey, groupId],
    queryFn: () => api.actionGuide(actionKey, groupId),
    staleTime: 60_000,
  });
  if (q.isLoading) return <Spinner />;
  if (q.error)
    return <ErrorBox error={q.error} onRetry={() => void q.refetch()} />;
  const g = q.data!;
  return (
    <div
      className="mt-3 space-y-4 rounded-md border border-slate-200 bg-white p-3"
      role="region"
      aria-label="How to do this safely"
    >
      <p className={`rounded p-2 text-sm font-medium ${RISK_STYLE[g.risk]}`}>
        {g.headline}
        {g.family && (
          <span className="ml-2 font-normal opacity-80">({g.family})</span>
        )}
      </p>
      <Bullets title="Before you start" items={g.before} />
      <Steps title="What to do" items={g.steps} numbered />
      <Bullets title="What could break" items={g.could_break} />
      <Steps title="Check that it worked" items={g.verify} />
      <Bullets title="If it goes wrong" items={g.rollback} />
      <Bullets title="Good to know" items={g.notes} />
      <p className="text-xs text-slate-500">
        This guidance comes from VRAS’s own rules about this kind of package. It
        does not know your setup: if the machine matters to your business, read
        the vendor’s notes first and try one machine before the rest.
      </p>
    </div>
  );
}
