import { useCallback, useEffect, useState, type FormEvent } from "react";
import { AuthCard } from "./AuthCard";
import { supabase } from "../lib/supabase";

interface Factor {
  id: string;
  friendly_name?: string;
}

/** Shown after a password sign-in when the account has two-factor on: asks for the 6-digit code. */
export function MfaChallenge({
  onDone,
  onCancel,
}: {
  onDone: () => void;
  onCancel: () => void;
}) {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const factors = await supabase.auth.mfa.listFactors();
      const factor = factors.data?.totp?.[0];
      if (!factor)
        throw new Error("No authenticator is set up for this account");
      const res = await supabase.auth.mfa.challengeAndVerify({
        factorId: factor.id,
        code: code.trim(),
      });
      if (res.error) throw res.error;
      onDone();
    } catch (err) {
      setError(err instanceof Error ? err.message : "That code did not work");
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthCard title="Two-factor sign-in">
      <form onSubmit={submit} className="space-y-4">
        <p className="text-sm text-slate-600">
          Open your authenticator app and enter the 6-digit code for VRAS.
        </p>
        <div>
          <label htmlFor="mfa-code" className="label">
            6-digit code
          </label>
          <input
            id="mfa-code"
            inputMode="numeric"
            autoComplete="one-time-code"
            pattern="[0-9]{6}"
            maxLength={6}
            required
            className="input"
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
          />
        </div>
        {error && (
          <p
            role="alert"
            className="rounded bg-red-50 p-2 text-sm text-red-800"
          >
            {error}
          </p>
        )}
        <button
          className="btn-primary w-full"
          disabled={busy || code.length !== 6}
        >
          {busy ? "Checking…" : "Verify"}
        </button>
      </form>
      <button
        className="mt-4 w-full text-center text-sm text-slate-500 hover:underline"
        onClick={onCancel}
      >
        Sign out
      </button>
    </AuthCard>
  );
}

/** Settings, Security: turn authenticator-app sign-in on or off. */
export function MfaSetup() {
  const [factors, setFactors] = useState<Factor[] | null>(null);
  const [enrol, setEnrol] = useState<{
    id: string;
    qr: string;
    secret: string;
  } | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const res = await supabase.auth.mfa.listFactors();
    if (res.error) setError(res.error.message);
    else setFactors((res.data.totp ?? []) as Factor[]);
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  async function start() {
    setBusy(true);
    setError(null);
    try {
      const res = await supabase.auth.mfa.enroll({
        factorType: "totp",
        friendlyName: `VRAS ${new Date().toISOString().slice(0, 10)}`,
      });
      if (res.error) throw res.error;
      setEnrol({
        id: res.data.id,
        qr: res.data.totp.qr_code,
        secret: res.data.totp.secret,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not start setup");
    } finally {
      setBusy(false);
    }
  }

  async function confirm(e: FormEvent) {
    e.preventDefault();
    if (!enrol) return;
    setBusy(true);
    setError(null);
    try {
      const res = await supabase.auth.mfa.challengeAndVerify({
        factorId: enrol.id,
        code: code.trim(),
      });
      if (res.error) throw res.error;
      setEnrol(null);
      setCode("");
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "That code did not work");
    } finally {
      setBusy(false);
    }
  }

  async function turnOff(id: string) {
    if (
      !window.confirm(
        "Turn off two-factor sign-in? Your account will be protected by the password only.",
      )
    )
      return;
    setBusy(true);
    setError(null);
    try {
      const res = await supabase.auth.mfa.unenroll({ factorId: id });
      if (res.error) throw res.error;
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not turn it off");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card p-4" aria-labelledby="mfa-h">
      <h2 id="mfa-h" className="text-base font-semibold">
        Two-factor sign-in
      </h2>
      <p className="mt-1 text-sm text-slate-600">
        Adds a 6-digit code from an authenticator app (Google Authenticator,
        Microsoft Authenticator, Aegis, 1Password…) to every sign-in.
      </p>
      {error && (
        <p
          role="alert"
          className="mt-3 rounded bg-red-50 p-2 text-sm text-red-800"
        >
          {error}
        </p>
      )}
      {factors === null ? (
        <p className="mt-3 text-sm text-slate-500">Loading…</p>
      ) : enrol ? (
        <form onSubmit={confirm} className="mt-4 space-y-3">
          <p className="text-sm">
            1. Scan this code with your authenticator app.
          </p>
          <img
            src={enrol.qr}
            alt="QR code for your authenticator app"
            className="h-44 w-44 rounded border border-slate-200 bg-white p-1"
          />
          <p className="text-xs text-slate-500">
            Cannot scan? Enter this key by hand:{" "}
            <code className="select-all break-all">{enrol.secret}</code>
          </p>
          <p className="text-sm">2. Type the 6-digit code it shows.</p>
          <div className="flex gap-2">
            <input
              aria-label="6-digit code"
              inputMode="numeric"
              pattern="[0-9]{6}"
              maxLength={6}
              required
              className="input w-36"
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
            />
            <button
              className="btn-primary"
              disabled={busy || code.length !== 6}
            >
              Turn on
            </button>
            <button
              type="button"
              className="btn-secondary"
              onClick={() =>
                void supabase.auth.mfa
                  .unenroll({ factorId: enrol.id })
                  .then(() => setEnrol(null))
              }
            >
              Cancel
            </button>
          </div>
        </form>
      ) : factors.length > 0 ? (
        <div className="mt-3 flex items-center gap-3">
          <span className="rounded bg-emerald-50 px-2 py-1 text-sm text-emerald-900">
            On
          </span>
          <button
            className="btn-secondary"
            disabled={busy}
            onClick={() => void turnOff(factors[0].id)}
          >
            Turn off
          </button>
        </div>
      ) : (
        <button
          className="btn-primary mt-3"
          disabled={busy}
          onClick={() => void start()}
        >
          Set up two-factor sign-in
        </button>
      )}
    </section>
  );
}
