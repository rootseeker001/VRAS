import clsx from "clsx";
import { JOB_STATUS_LABEL, type JobStatus } from "../lib/types";

const STYLE: Record<JobStatus, string> = {
  pending_approval: "bg-amber-100 text-amber-900",
  approved: "bg-sky-100 text-sky-900",
  running: "bg-sky-100 text-sky-900",
  succeeded: "bg-emerald-100 text-emerald-900",
  failed: "bg-red-100 text-red-800",
  rejected: "bg-slate-200 text-slate-700",
  cancelled: "bg-slate-200 text-slate-700",
  expired: "bg-slate-200 text-slate-700",
};

export function JobBadge({ status }: { status: JobStatus }) {
  return (
    <span
      className={clsx(
        "rounded px-1.5 py-0.5 text-xs font-medium",
        STYLE[status],
      )}
    >
      {JOB_STATUS_LABEL[status]}
    </span>
  );
}
