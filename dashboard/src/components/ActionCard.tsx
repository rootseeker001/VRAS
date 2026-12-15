import { useState } from "react";
import { Link } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import type { Action } from "../lib/types";
import { atLeast, dueLabel } from "../lib/format";
import { CopyBlock } from "./CopyBlock";
import { GuidePanel } from "./GuidePanel";
import { TicketMenu } from "./TicketMenu";
import { SeverityBadge } from "./ui";

export function actionTitle(a: Action): string {
  return a.target_version
    ? `Update ${a.package_name} ${a.installed_version} → ${a.target_version}+`
    : `${a.package_name} ${a.installed_version}: no fix released yet`;
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

export function ActionCard({
  action: a,
  groupId,
}: {
  action: Action;
  groupId?: string;
}) {
  const { org } = useAuth();
  const canTicket = atLeast(org?.role, "analyst");
  const [ticket, setTicket] = useState(false);
  const [guide, setGuide] = useState(false);
  const due = a.kev_due ? dueLabel(a.kev_due) : null;
  const hidden = a.machine_count - a.machines.length;
  return (
    <li className="card p-4" aria-label={actionTitle(a)}>
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-base font-semibold text-slate-900">
          {actionTitle(a)}
        </h3>
        <SeverityBadge severity={a.worst_severity} />
        {a.kev_count > 0 && (
          <span
            className="rounded bg-red-700 px-2 py-0.5 text-xs font-semibold text-white"
            title="CISA lists this as exploited in real attacks"
          >
            Exploited in the wild
            {due ? ` · ${due.text}` : ""}
          </span>
        )}
        {a.ransomware && (
          <span className="rounded bg-slate-800 px-2 py-0.5 text-xs font-semibold text-white">
            Used by ransomware groups
          </span>
        )}
      </div>
      <p className="mt-1 text-sm text-slate-600">
        Clears {plural(a.findings_cleared, "finding")} on{" "}
        {plural(a.machine_count, "machine")}
        {a.target_version && a.risk_removed_pct > 0
          ? Math.round(a.risk_removed_pct) >= 1
            ? `, about ${Math.round(a.risk_removed_pct)}% of your open risk`
            : ", under 1% of your open risk"
          : ""}
        .
        {a.findings_remaining > 0 && a.target_version && (
          <>
            {" "}
            {plural(a.findings_remaining, "other finding")} in this package{" "}
            {a.findings_remaining === 1 ? "has" : "have"} no fix yet.
          </>
        )}
      </p>
      {a.machines.length > 0 && (
        <p className="mt-1 text-sm text-slate-700">
          <span className="font-medium">Machines:</span>{" "}
          {a.machines.map((m) => m.hostname).join(", ")}
          {hidden > 0 && ` and ${hidden} more`}
        </p>
      )}
      {a.fix_command && (
        <div className="mt-3">
          <CopyBlock
            label={
              a.fix_source === "distro"
                ? "Run on each machine"
                : "Run on each machine (upstream version)"
            }
            text={a.fix_command}
          />
        </div>
      )}
      <p className="mt-3 flex flex-wrap items-center gap-4 text-sm">
        <Link
          className="text-sky-700 hover:underline"
          to={`/risks?search=${encodeURIComponent(a.package_name)}`}
        >
          See the {plural(a.findings_cleared + a.findings_remaining, "finding")}{" "}
          →
        </Link>
        <button
          type="button"
          className="text-sky-700 hover:underline"
          aria-expanded={guide}
          onClick={() => setGuide((v) => !v)}
        >
          {guide ? "Hide the guide" : "How to do this safely"}
        </button>
        {canTicket && (
          <button
            type="button"
            className="text-sky-700 hover:underline"
            aria-expanded={ticket}
            onClick={() => setTicket((v) => !v)}
          >
            {ticket ? "Hide ticket options" : "Create ticket"}
          </button>
        )}
      </p>
      {guide && <GuidePanel actionKey={a.key} groupId={groupId} />}
      {canTicket && ticket && (
        <TicketMenu actionKey={a.key} groupId={groupId} />
      )}
    </li>
  );
}
