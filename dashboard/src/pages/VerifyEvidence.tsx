import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../lib/api";
import type { EvidenceVerifyResult } from "../lib/types";

function readText(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(file);
  });
}

/** Public page: an insurer or broker uploads the signed file that came with a VRAS evidence pack and sees if it is genuine. */
export function VerifyEvidence() {
  const [result, setResult] = useState<EvidenceVerifyResult | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function check(file: File | undefined) {
    setResult(null);
    setError("");
    if (!file) return;
    if (file.size > 1_000_000) {
      setError("That file is too large to be a VRAS evidence pack.");
      return;
    }
    let envelope: unknown;
    let text: string;
    try {
      text = await readText(file);
      envelope = JSON.parse(text);
    } catch {
      setError(
        "That file is not readable JSON. Upload the .json file that came with the PDF.",
      );
      return;
    }
    const e = envelope as { pack?: unknown; signature?: unknown } | null;
    if (!e || typeof e !== "object" || !e.pack || !e.signature) {
      setError(
        "That file does not look like a signed VRAS evidence pack (it needs a pack and a signature).",
      );
      return;
    }
    setBusy(true);
    try {
      // Send the file's own text: reading it as JSON and sending it back would turn 4.0 into 4 and break the fingerprint.
      setResult(await api.verifyEvidence({ raw: text }));
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not check the file.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="min-h-screen bg-slate-50 p-4">
      <article className="card mx-auto max-w-xl p-6">
        <h1 className="text-2xl font-semibold">Check a VRAS evidence pack</h1>
        <p className="mt-2 text-sm text-slate-700">
          Upload the signed <span className="font-mono">.json</span> file that
          came with the PDF. VRAS checks that it is unchanged and was signed by
          this VRAS server. The file is not stored.
        </p>
        <label htmlFor="ev-file" className="label mt-4">
          Signed file
        </label>
        <input
          id="ev-file"
          type="file"
          accept=".json,application/json"
          className="input"
          onChange={(e) => void check(e.target.files?.[0])}
        />
        {busy && <p className="mt-3 text-sm text-slate-600">Checking…</p>}
        {error && (
          <p role="alert" className="mt-3 text-sm text-red-700">
            {error}
          </p>
        )}
        {result && (
          <div
            role="status"
            className={`mt-4 rounded-md p-3 text-sm ring-1 ring-inset ${
              result.valid
                ? "bg-emerald-50 text-emerald-900 ring-emerald-200"
                : "bg-red-50 text-red-900 ring-red-200"
            }`}
          >
            <p className="font-semibold">
              {result.valid ? "Genuine and unchanged" : "Not verified"}
            </p>
            <p className="mt-1">{result.reason}</p>
            {result.valid && (
              <ul className="mt-2 space-y-0.5">
                <li>Organization: {result.organization}</li>
                <li>Made: {result.generated_at}</li>
                <li>
                  Valid until: {result.valid_until}
                  {result.expired ? " (expired)" : ""}
                </li>
                <li>Signing key: {result.key_id}</li>
              </ul>
            )}
          </div>
        )}
        <p className="mt-6 text-sm">
          <Link to="/" className="text-sky-700 hover:underline">
            ← VRAS
          </Link>
        </p>
      </article>
    </div>
  );
}
