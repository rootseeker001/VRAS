import { Pill, type PillTone } from "./ui";
import { JOB_STATUS_LABEL, type JobStatus } from "../lib/types";

const TONE: Record<JobStatus, PillTone> = {
  pending_approval: "amber",
  approved: "sky",
  running: "sky",
  succeeded: "emerald",
  failed: "red",
  rejected: "slate",
  cancelled: "slate",
  expired: "slate",
};

export function JobBadge({ status }: { status: JobStatus }) {
  return (
    <Pill tone={TONE[status]} dot={status === "running"}>
      {JOB_STATUS_LABEL[status]}
    </Pill>
  );
}
