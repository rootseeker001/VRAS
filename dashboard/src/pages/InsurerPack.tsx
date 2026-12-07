import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useAuth } from "../auth/AuthProvider";
import { GroupSelect, useGroupParam } from "../components/GroupSelect";
import { ErrorBox, PageHeader, Spinner, StatCard } from "../components/ui";
import { api } from "../lib/api";
import { saveBlob } from "../lib/format";
import type { InsurerAnswer } from "../lib/types";

const PERIODS = [30, 90, 180, 365];

const ANSWER: Record<InsurerAnswer["answer"], { label: string; cls: string }> =
  {
    yes: { label: "Yes", cls: "text-emerald-700" },
    partly: { label: "Partly", cls: "text-amber-700" },
    no: { label: "No", cls: "text-red-700" },
    not_evidenced: {
      label: "Not evidenced by VRAS",
      cls: "text-slate-600",
    },
  };

function AnswerTable({
  rows,
  label,
}: {
  rows: InsurerAnswer[];
  label: string;
}) {
  return (
    <div className="card mb-4 overflow-x-auto">
      <table className="w-full text-left text-sm" aria-label={label}>
        <thead className="bg-slate-50 text-xs uppercase text-slate-500">
          <tr>
            <th className="px-3 py-2">Question</th>
            <th className="px-3 py-2">Answer</th>
            <th className="px-3 py-2">What VRAS found</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-100">
          {rows.map((r) => (
            <tr key={r.id} className="align-top">
              <td className="px-3 py-2">{r.question}</td>
              <td className={`px-3 py-2 font-semibold ${ANSWER[r.answer].cls}`}>
                {ANSWER[r.answer].label}
              </td>
              <td className="px-3 py-2 text-slate-600">{r.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** One dated page of plain answers for a cyber-insurance questionnaire, signed by VRAS. Admins only. */
export function InsurerPack() {
  const { org } = useAuth();
  const [days, setDays] = useState(90);
  const [group, setGroup] = useGroupParam();
  const [busy, setBusy] = useState<"pdf" | "json" | null>(null);
  const [error, setError] = useState("");
  const view = useQuery({
    queryKey: ["insurer", org?.id, days, group],
    queryFn: () => api.insurerPack(days, group || undefined),
    placeholderData: keepPreviousData,
  });

  async function download(kind: "pdf" | "json") {
    setBusy(kind);
    setError("");
    try {
      const { blob, filename } = await api.insurerFile(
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

  const v = view.data;
  const p = v?.pack;
  const canSign = v?.signing_configured === true;
  return (
    <div className="max-w-5xl">
      <PageHeader
        title="Insurer evidence pack"
        subtitle="One dated page of plain answers to the questions cyber-insurance forms usually ask, from what VRAS sees, signed so the insurer can check it was not edited. Send the PDF and the signed file together."
        actions={
          <>
            <button
              className="btn-secondary"
              onClick={() => void download("json")}
              disabled={busy !== null || !canSign}
            >
              {busy === "json" ? "Preparing…" : "Download signed file"}
            </button>
            <button
              className="btn-primary"
              onClick={() => void download("pdf")}
              disabled={busy !== null || !canSign}
            >
              {busy === "pdf" ? "Preparing…" : "Download PDF"}
            </button>
          </>
        }
      />
      <div className="card mb-4 grid gap-3 p-3 sm:grid-cols-2">
        <div>
          <label htmlFor="i-days" className="label">
            Period for time-to-fix figures
          </label>
          <select
            id="i-days"
            className="input"
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
          >
            {PERIODS.map((d) => (
              <option key={d} value={d}>
                Last {d} days
              </option>
            ))}
          </select>
        </div>
        <GroupSelect id="i-group" value={group} onChange={setGroup} />
      </div>
      {v && !canSign && (
        <p
          role="status"
          className="mb-4 rounded-md bg-amber-50 p-3 text-sm text-amber-900 ring-1 ring-inset ring-amber-200"
        >
          Signing is not switched on for this VRAS server, so you can read the
          pack here but not download it. The owner switches it on by setting
          EVIDENCE_SIGNING_KEY.
        </p>
      )}
      {error && (
        <p role="alert" className="mb-3 text-sm text-red-700">
          {error}
        </p>
      )}
      {view.isLoading ? (
        <Spinner label="Building the pack…" />
      ) : view.error ? (
        <ErrorBox error={view.error} onRetry={() => void view.refetch()} />
      ) : (
        p && (
          <div className={view.isFetching ? "opacity-70" : ""}>
            <p className="mb-3 text-sm text-slate-600">
              {p.organization} · {p.scope.label} · as of{" "}
              {new Date(p.generated_at).toLocaleString()} · valid until{" "}
              {p.valid_until}
              {v?.key_id && <> · signing key {v.key_id}</>}
            </p>
            <div className="mb-4 grid gap-3 sm:grid-cols-3 lg:grid-cols-6">
              <StatCard label="Machines enrolled" value={p.headline.machines} />
              <StatCard label="Reported in 48 h" value={p.headline.reporting} />
              <StatCard
                label="Unsupported systems"
                value={p.headline.unsupported_systems}
                tone={p.headline.unsupported_systems > 0 ? "HIGH" : undefined}
              />
              <StatCard
                label="Critical/high overdue"
                value={p.headline.critical_high_past_deadline}
                tone={
                  p.headline.critical_high_past_deadline > 0
                    ? "HIGH"
                    : undefined
                }
              />
              <StatCard
                label="Known-exploited open"
                value={p.headline.open_known_exploited}
                tone={p.headline.open_known_exploited > 0 ? "HIGH" : undefined}
              />
              <StatCard
                label="Median days to fix"
                value={p.headline.median_days_to_fix ?? "n/a"}
              />
            </div>
            <p className="mb-4 rounded-md bg-slate-50 p-3 text-sm text-slate-700 ring-1 ring-inset ring-slate-200">
              {p.statement}
            </p>
            <h2 className="mb-2 text-base font-semibold">What VRAS can show</h2>
            <AnswerTable rows={p.answers} label="Answers VRAS can give" />
            <h2 className="mb-2 text-base font-semibold">
              Not visible to VRAS: answer these from other sources
            </h2>
            <AnswerTable
              rows={p.not_evidenced}
              label="Questions VRAS cannot answer"
            />
            <p className="mt-4 break-all font-mono text-xs text-slate-500">
              Fingerprint (SHA-256 of the pack data): {p.fingerprint}
            </p>
          </div>
        )
      )}
    </div>
  );
}
