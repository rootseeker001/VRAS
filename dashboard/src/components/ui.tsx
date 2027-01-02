import clsx from "clsx";
import { useEffect, type ReactNode } from "react";
import type { RiskStatus, Severity } from "../lib/types";
import { statusLabel } from "../lib/format";

/** Soft-tinted pill colours. One place, so every badge in the app agrees. */
export type PillTone =
  "red" | "orange" | "amber" | "emerald" | "sky" | "violet" | "slate";

const PILL_TONES: Record<PillTone, string> = {
  red: "bg-red-50 text-red-700 ring-red-200",
  orange: "bg-orange-50 text-orange-700 ring-orange-200",
  amber: "bg-amber-50 text-amber-800 ring-amber-200",
  emerald: "bg-emerald-50 text-emerald-700 ring-emerald-200",
  sky: "bg-sky-50 text-sky-700 ring-sky-200",
  violet: "bg-violet-50 text-violet-700 ring-violet-200",
  slate: "bg-slate-100 text-slate-600 ring-slate-200",
};

/** A small rounded label with a soft tint and an optional colour dot. */
export function Pill({
  tone,
  dot = false,
  className,
  title,
  children,
}: {
  tone: PillTone;
  dot?: boolean;
  className?: string;
  title?: string;
  children: ReactNode;
}) {
  return (
    <span
      title={title}
      className={clsx(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset",
        PILL_TONES[tone],
        className,
      )}
    >
      {dot && (
        <span
          className="h-1.5 w-1.5 shrink-0 rounded-full bg-current"
          aria-hidden
        />
      )}
      {children}
    </span>
  );
}

const SEV_TONE: Record<Severity, PillTone> = {
  CRITICAL: "red",
  HIGH: "orange",
  MEDIUM: "amber",
  LOW: "slate",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <Pill tone={SEV_TONE[severity]} dot className="font-semibold tracking-wide">
      {severity}
    </Pill>
  );
}

const STATUS_TONE: Record<RiskStatus, PillTone> = {
  open: "sky",
  acknowledged: "violet",
  resolved: "emerald",
  false_positive: "slate",
};
export function StatusBadge({ status }: { status: RiskStatus }) {
  return <Pill tone={STATUS_TONE[status]}>{statusLabel(status)}</Pill>;
}

export function ScoreChip({
  score,
  severity,
}: {
  score: number;
  severity: Severity;
}) {
  const bar: Record<Severity, string> = {
    CRITICAL: "bg-gradient-to-r from-red-400 to-red-600",
    HIGH: "bg-gradient-to-r from-orange-300 to-orange-500",
    MEDIUM: "bg-gradient-to-r from-amber-300 to-amber-500",
    LOW: "bg-gradient-to-r from-slate-300 to-slate-400",
  };
  return (
    <div
      className="flex items-center gap-2"
      title={`Risk score ${score.toFixed(1)} / 100`}
    >
      <span className="w-10 text-right text-sm font-semibold tabular-nums">
        {score.toFixed(0)}
      </span>
      <div
        className="h-1.5 w-16 overflow-hidden rounded-full bg-slate-100"
        aria-hidden
      >
        <div
          className={clsx("h-full rounded-full", bar[severity])}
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
      className="rounded-xl border border-red-200 bg-red-50 p-4 text-sm text-red-900"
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
    <div className="rounded-xl border border-dashed border-slate-300 bg-white p-10 text-center">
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
      className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-slate-900/50 p-4 pt-[8vh] backdrop-blur-[2px]"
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
            className="rounded-md p-1 text-slate-500 transition-colors hover:bg-slate-100"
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
    <div className="card p-4 transition-shadow hover:shadow-card-hover">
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

export type OsKind = "windows" | "linux" | "macos" | string | null | undefined;

/** A small operating-system glyph for lists of machines. Plain shapes, so it needs no image files. */
export function OsIcon({ os, className }: { os: OsKind; className?: string }) {
  const kind = (os ?? "").toLowerCase();
  const label =
    kind === "windows"
      ? "Windows"
      : kind === "linux"
        ? "Linux"
        : kind === "macos"
          ? "macOS"
          : "Unknown system";
  return (
    <svg
      viewBox="0 0 24 24"
      role="img"
      aria-label={label}
      className={clsx("h-4 w-4 shrink-0", className)}
    >
      <title>{label}</title>
      {kind === "windows" ? (
        <g fill="#0284c7">
          <rect x="3" y="3" width="8.2" height="8.2" rx="1" />
          <rect x="12.8" y="3" width="8.2" height="8.2" rx="1" />
          <rect x="3" y="12.8" width="8.2" height="8.2" rx="1" />
          <rect x="12.8" y="12.8" width="8.2" height="8.2" rx="1" />
        </g>
      ) : kind === "linux" ? (
        <g>
          <ellipse cx="12" cy="14" rx="6.5" ry="7.5" fill="#1e293b" />
          <ellipse cx="12" cy="15.5" rx="3.6" ry="5" fill="#f1f5f9" />
          <circle cx="12" cy="6.5" r="3.6" fill="#1e293b" />
          <circle cx="10.6" cy="6" r="0.8" fill="#fff" />
          <circle cx="13.4" cy="6" r="0.8" fill="#fff" />
          <path d="M10.6 8 L12 9.4 L13.4 8 Z" fill="#f59e0b" />
          <ellipse cx="8.6" cy="21.2" rx="2.6" ry="1.2" fill="#f59e0b" />
          <ellipse cx="15.4" cy="21.2" rx="2.6" ry="1.2" fill="#f59e0b" />
        </g>
      ) : kind === "macos" ? (
        <g fill="none" stroke="#475569" strokeWidth="1.8" strokeLinecap="round">
          <rect x="3.5" y="4.5" width="17" height="11.5" rx="1.8" />
          <path d="M2 19.5 H22" />
        </g>
      ) : (
        <g fill="none" stroke="#94a3b8" strokeWidth="1.8" strokeLinecap="round">
          <rect x="4" y="5" width="16" height="11" rx="2" />
          <path d="M9 20 H15" />
        </g>
      )}
    </svg>
  );
}

export type Heartbeat = "online" | "stale" | "offline";

/** A status dot. "online" pulses softly (and stays still for people who ask for less motion). */
export function HeartbeatDot({
  state,
  label,
}: {
  state: Heartbeat;
  label?: string;
}) {
  const colour =
    state === "online"
      ? "bg-emerald-500"
      : state === "stale"
        ? "bg-amber-500"
        : "bg-red-500";
  return (
    <span
      className="relative inline-flex h-2.5 w-2.5 shrink-0"
      role="img"
      aria-label={label ?? state}
      title={label ?? state}
    >
      {state === "online" && (
        <span
          className="absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-60 motion-safe:animate-heartbeat"
          aria-hidden
        />
      )}
      <span
        className={clsx(
          "relative inline-flex h-2.5 w-2.5 rounded-full",
          colour,
        )}
      />
    </span>
  );
}
