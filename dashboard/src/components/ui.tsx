import clsx from "clsx";
import { useEffect, type ReactNode } from "react";
import type { RiskStatus, Severity } from "../lib/types";
import { statusLabel } from "../lib/format";

const SEV_STYLES: Record<Severity, string> = {
  CRITICAL: "bg-red-100 text-red-900 ring-red-300",
  HIGH: "bg-orange-100 text-orange-900 ring-orange-300",
  MEDIUM: "bg-amber-100 text-amber-900 ring-amber-300",
  LOW: "bg-slate-100 text-slate-700 ring-slate-300",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={clsx(
        "inline-block rounded px-2 py-0.5 text-xs font-semibold ring-1 ring-inset",
        SEV_STYLES[severity],
      )}
    >
      {severity}
    </span>
  );
}

const STATUS_STYLES: Record<RiskStatus, string> = {
  open: "bg-sky-100 text-sky-900",
  acknowledged: "bg-violet-100 text-violet-900",
  resolved: "bg-emerald-100 text-emerald-900",
  false_positive: "bg-slate-100 text-slate-700",
};
export function StatusBadge({ status }: { status: RiskStatus }) {
  return (
    <span
      className={clsx(
        "inline-block rounded px-2 py-0.5 text-xs font-medium",
        STATUS_STYLES[status],
      )}
    >
      {statusLabel(status)}
    </span>
  );
}

export function ScoreChip({
  score,
  severity,
}: {
  score: number;
  severity: Severity;
}) {
  const bar: Record<Severity, string> = {
    CRITICAL: "bg-red-700",
    HIGH: "bg-orange-600",
    MEDIUM: "bg-amber-500",
    LOW: "bg-slate-400",
  };
  return (
    <div
      className="flex items-center gap-2"
      title={`Risk score ${score.toFixed(1)} / 100`}
    >
      <span className="w-10 text-right font-mono text-sm font-semibold tabular-nums">
        {score.toFixed(0)}
      </span>
      <div
        className="h-1.5 w-16 overflow-hidden rounded-full bg-slate-200"
        aria-hidden
      >
        <div
          className={clsx("h-full", bar[severity])}
          style={{ width: `${Math.min(100, score)}%` }}
        />
      </div>
    </div>
  );
}

export function Spinner({ label = "Loading…" }: { label?: string }) {
  return (
    <div
      role="status"
      className="flex items-center gap-2 py-10 text-sm text-slate-500"
    >
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-slate-300 border-t-slate-700" />
      {label}
    </div>
  );
}

export function ErrorBox({
  error,
  onRetry,
}: {
  error: unknown;
  onRetry?: () => void;
}) {
  const msg = error instanceof Error ? error.message : "Something went wrong";
  return (
    <div
      role="alert"
      className="rounded-md border border-red-200 bg-red-50 p-4 text-sm text-red-900"
    >
      <p>{msg}</p>
      {onRetry && (
        <button className="btn-secondary mt-3" onClick={onRetry}>
          Try again
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  children,
}: {
  title: string;
  children?: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-dashed border-slate-300 bg-white p-10 text-center">
      <h3 className="text-base font-semibold text-slate-800">{title}</h3>
      {children && (
        <div className="mx-auto mt-2 max-w-md text-sm text-slate-600">
          {children}
        </div>
      )}
    </div>
  );
}

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: string;
  subtitle?: string;
  actions?: ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-wrap items-start justify-between gap-3">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-slate-600">{subtitle}</p>}
      </div>
      {actions && <div className="flex gap-2">{actions}</div>}
    </div>
  );
}

export function Modal({
  title,
  onClose,
  children,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);
  return (
    <div
      className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-slate-900/50 p-4 pt-[8vh]"
      onMouseDown={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="card w-full max-w-xl p-6"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="mb-4 flex items-start justify-between">
          <h2 className="text-lg font-semibold">{title}</h2>
          <button
            aria-label="Close"
            className="rounded p-1 text-slate-500 hover:bg-slate-100"
            onClick={onClose}
          >
            ✕
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

export function StatCard({
  label,
  value,
  hint,
  tone,
}: {
  label: string;
  value: ReactNode;
  hint?: string;
  tone?: Severity;
}) {
  const toneText: Record<Severity, string> = {
    CRITICAL: "text-red-700",
    HIGH: "text-orange-700",
    MEDIUM: "text-amber-700",
    LOW: "text-slate-700",
  };
  return (
    <div className="card p-4">
      <div className="text-xs font-medium uppercase tracking-wide text-slate-500">
        {label}
      </div>
      <div
        className={clsx(
          "mt-1 text-3xl font-semibold tabular-nums",
          tone ? toneText[tone] : "text-slate-900",
        )}
      >
        {value}
      </div>
      {hint && <div className="mt-1 text-xs text-slate-500">{hint}</div>}
    </div>
  );
}
