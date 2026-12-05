import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { AuthCard } from "../components/AuthCard";
import { Spinner } from "../components/ui";
import { supabase } from "../lib/supabase";

export const MIN_PASSWORD = 8;

/** Returns a message when the two entries cannot be used as a new password, otherwise null. */
export function passwordProblem(
  password: string,
  confirm: string,
): string | null {
  if (password.length < MIN_PASSWORD)
    return `Use at least ${MIN_PASSWORD} characters.`;
  if (password !== confirm) return "The two passwords do not match.";
  return null;
}

/**
 * Step 2 of a password reset, and also "Change password" for a signed-in user.
 * The emailed link signs the person in with a short-lived recovery session; updateUser then sets the new password.
 */
export function ResetPassword() {
  const { session, loading } = useAuth();
  const navigate = useNavigate();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  if (loading) return <Spinner />;

  if (!session) {
    return (
      <AuthCard title="Link expired or already used">
        <p className="text-sm text-slate-600">
          This reset link is no longer valid. Links work once and expire after
          an hour. Request a new one to continue.
        </p>
        <p className="mt-4 text-center text-sm">
          <Link
            to="/forgot-password"
            className="font-medium text-sky-700 hover:underline"
          >
            Send me a new link
          </Link>
        </p>
      </AuthCard>
    );
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    const problem = passwordProblem(password, confirm);
    if (problem) {
      setError(problem);
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const { error } = await supabase.auth.updateUser({ password });
      if (error) setError(error.message);
      else {
        setDone(true);
        setTimeout(() => navigate("/", { replace: true }), 1500);
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthCard title="Choose a new password">
      {done ? (
        <p
          role="status"
          className="rounded bg-emerald-50 p-2 text-sm text-emerald-900"
        >
          Password updated. Taking you to the dashboard…
        </p>
      ) : (
        <form onSubmit={submit} className="space-y-4">
          <div>
            <label htmlFor="new-password" className="label">
              New password
            </label>
            <input
              id="new-password"
              type="password"
              required
              minLength={MIN_PASSWORD}
              autoComplete="new-password"
              className="input"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            <p className="mt-1 text-xs text-slate-500">
              At least {MIN_PASSWORD} characters.
            </p>
          </div>
          <div>
            <label htmlFor="confirm-password" className="label">
              Repeat new password
            </label>
            <input
              id="confirm-password"
              type="password"
              required
              autoComplete="new-password"
              className="input"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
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
            {busy ? "Please wait…" : "Update password"}
          </button>
        </form>
      )}
    </AuthCard>
  );
}
