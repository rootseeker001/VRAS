import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useAuth } from "../auth/AuthProvider";
import { GroupSelect, useGroupParam } from "../components/GroupSelect";
import { ErrorBox, PageHeader, Spinner, StatCard } from "../components/ui";
import { api } from "../lib/api";
import { saveBlob } from "../lib/format";
import type {
  ComplianceCheck,
  ComplianceControl,
  ComplianceFrameworkKey,
} from "../lib/types";

const FRAMEWORKS: { key: ComplianceFrameworkKey; label: string }[] = [
  { key: "cyber_essentials", label: "Cyber Essentials" },
  { key: "iso27001", label: "ISO 27001 (Annex A)" },
  { key: "pci_dss", label: "PCI DSS" },
  { key: "hipaa", label: "HIPAA Security Rule" },
];
const PERIODS = [30, 90, 180, 365];

const COVERAGE: Record<
  ComplianceControl["coverage"],
  { label: string; cls: string }
> = {
  evidenced: {
    label: "Evidenced by VRAS",
    cls: "bg-emerald-50 text-emerald-800 ring-emerald-200",
  },
  partly: {
    label: "Partly evidenced",
    cls: "bg-amber-50 text-amber-800 ring-amber-200",
  },
  not_covered: {
    label: "Not evidenced by VRAS",
    cls: "bg-slate-100 text-slate-700 ring-slate-300",
  },
};
const RESULT: Record<
  ComplianceControl["result"],
  { label: string; cls: string }
> = {
  ok: { label: "Nothing to flag", cls: "text-emerald-700" },
  attention: { label: "Needs attention", cls: "text-red-700 font-semibold" },
  no_data: { label: "No data yet", cls: "text-slate-500" },
  not_assessed: { label: "Not assessed", cls: "text-slate-500" },
};
const CHECK_MARK: Record<
  ComplianceCheck["status"],
  { label: string; cls: string }
> = {
  ok: { label: "OK", cls: "text-emerald-700" },
  attention: { label: "Attention", cls: "text-red-700" },
  info: { label: "Note", cls: "text-slate-500" },
};

function ControlCard({ c }: { c: ComplianceControl }) {
  const cov = COVERAGE[c.coverage];
  const res = RESULT[c.result];
  return (
    <section
      className="card break-inside-avoid p-4"
      aria-label={`${c.id} ${c.title}`}
    >
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h2 className="text-base font-semibold">
          <span className="font-mono text-sm text-slate-500">{c.id}</span>{" "}
          {c.title}
        </h2>
        <span
          className={`rounded px-2 py-0.5 text-xs ring-1 ring-inset ${cov.cls}`}
        >
          {cov.label}
        </span>
        <span className={`text-sm ${res.cls}`}>{res.label}</span>
      </div>
      <p className="mt-1 text-sm text-slate-600">{c.asks}</p>
      <p className="mt-2 text-sm">
        <span className="font-medium">What VRAS can show: </span>
        {c.note}
      </p>
      {c.checks.length > 0 && (
        <ul className="mt-2 space-y-1 text-sm">
          {c.checks.map((k, i) => (
            <li key={i}>
              <span className={`mr-1 font-medium ${CHECK_MARK[k.status].cls}`}>
                {CHECK_MARK[k.status].label}:
              </span>
              {k.text}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** Evidence packs for auditors: what VRAS can show for each control of a framework, and what it cannot. */
export function Compliance() {
  const { org } = useAuth();
  const [params, setParams] = useState({
    framework: "cyber_essentials" as ComplianceFrameworkKey,
    days: 90,
  });
  const [group, setGroup] = useGroupParam();
  const [busy, setBusy] = useState<"pdf" | "csv" | null>(null);
  const [error, setError] = useState("");
  const { framework, days } = params;
  const pack = useQuery({
    queryKey: ["compliance", org?.id, framework, days, group],
    queryFn: () => api.compliancePack(framework, days, group || undefined),
    placeholderData: keepPreviousData,
  });

  async function download(kind: "pdf" | "csv") {
    setBusy(kind);
    setError("");
    try {
      const { blob, filename } = await api.complianceFile(
        framework,
        kind,
        days,
        group || undefined,
      );
      saveBlob(blob, filename);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Download failed.");
    } finally {
      setBusy(null);
    }
  }

  const p = pack.data;
  return (
    <div className="max-w-4xl">
      <PageHeader
        title="Compliance packs"
        subtitle="Evidence for an audit or questionnaire, mapped to the controls of a framework. Each control says plainly whether VRAS can evidence it, only part of it, or not at all. A pack supports an assessment; it is not a certification."
        actions={
          <>
            <button
              className="btn-secondary print:hidden"
              onClick={() => void download("csv")}
              disabled={busy !== null}
            >
              {busy === "csv" ? "Preparing…" : "Download CSV"}
            </button>
            <button
              className="btn-secondary print:hidden"
              onClick={() => void download("pdf")}
              disabled={busy !== null}
            >
              {busy === "pdf" ? "Preparing…" : "Download PDF"}
            </button>
            <button
              className="btn-primary print:hidden"
              onClick={() => window.print()}
            >
              Print
            </button>
          </>
        }
      />
      <div className="card mb-4 grid gap-3 p-3 sm:grid-cols-3 print:hidden">
        <div>
          <label htmlFor="c-fw" className="label">
            Framework
          </label>
          <select
            id="c-fw"
            className="input"
            value={framework}
            onChange={(e) =>
              setParams({
                ...params,
                framework: e.target.value as ComplianceFrameworkKey,
              })
            }
          >
            {FRAMEWORKS.map((f) => (
              <option key={f.key} value={f.key}>
                {f.label}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="c-days" className="label">
            Period
          </label>
          <select
            id="c-days"
            className="input"
            value={days}
            onChange={(e) =>
              setParams({ ...params, days: Number(e.target.value) })
            }
          >
            {PERIODS.map((d) => (
              <option key={d} value={d}>
                Last {d} days
              </option>
            ))}
          </select>
        </div>
        <GroupSelect id="c-group" value={group} onChange={setGroup} />
      </div>
      {error && (
        <p role="alert" className="mb-3 text-sm text-red-700">
          {error}
        </p>
      )}
      {pack.isLoading ? (
        <Spinner label="Building the pack…" />
      ) : pack.error ? (
        <ErrorBox error={pack.error} onRetry={() => void pack.refetch()} />
      ) : (
        p && (
          <div className={pack.isFetching ? "opacity-70" : ""}>
            <p className="mb-3 text-sm text-slate-600">
              {p.framework.name} · {p.organization} · {p.scope.label} · last{" "}
              {p.period_days} days · generated{" "}
              {new Date(p.generated_at).toLocaleString()}
            </p>
            <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <StatCard label="Controls listed" value={p.summary.controls} />
              <StatCard
                label="Evidenced"
                value={p.summary.evidenced}
                hint={`${p.summary.partly} partly`}
              />
              <StatCard
                label="Not evidenced by VRAS"
                value={p.summary.not_covered}
                hint="Needs other evidence"
              />
              <StatCard
                label="Need attention now"
                value={p.summary.attention}
                tone={p.summary.attention > 0 ? "HIGH" : undefined}
              />
            </div>
            <p className="mb-4 rounded-md bg-slate-50 p-3 text-sm text-slate-700 ring-1 ring-inset ring-slate-200">
              {p.disclaimer}
            </p>
            <div className="space-y-3">
              {p.controls.map((c) => (
                <ControlCard key={c.id} c={c} />
              ))}
            </div>
            <p className="mt-4 break-all font-mono text-xs text-slate-500">
              Fingerprint (SHA-256 of the pack data): {p.fingerprint}
            </p>
          </div>
        )
      )}
    </div>
  );
}
