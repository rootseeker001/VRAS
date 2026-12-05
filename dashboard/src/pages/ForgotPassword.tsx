import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { AuthCard } from "../components/AuthCard";
import { supabase } from "../lib/supabase";

/** Step 1 of a password reset: ask Supabase to email a link that returns to /reset-password. */
export function ForgotPassword() {
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sent, setSent] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const { error } = await supabase.auth.resetPasswordForEmail(
        email.trim(),
        {
          redirectTo: `${window.location.origin}/reset-password`,
        },
      );
      // Only report real failures (rate limit, network). An unknown address looks the same as a known one,
      // so this page cannot be used to find out who has an account.
      if (error) setError(error.message);
      else setSent(true);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthCard title="Reset your password">
      {sent ? (
        <p
          role="status"
          className="rounded bg-emerald-50 p-2 text-sm text-emerald-900"
        >
          If an account exists for that address, a reset link is on its way. It
          can take a few minutes; check your spam folder too.
        </p>
      ) : (
        <form onSubmit={submit} className="space-y-4">
          <p className="text-sm text-slate-600">
            Enter your account email and we will send you a link to choose a new
            password.
          </p>
          <div>
            <label htmlFor="email" className="label">
              Email
            </label>
            <input
              id="email"
              type="email"
              required
              autoComplete="email"
              className="input"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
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
          <button className="btn-primary w-full" disabled={busy}>
            {busy ? "Please wait…" : "Send reset link"}
          </button>
        </form>
      )}
      <p className="mt-4 text-center text-sm text-slate-600">
        <Link to="/login" className="font-medium text-sky-700 hover:underline">
          Back to sign in
        </Link>
      </p>
    </AuthCard>
  );
}
