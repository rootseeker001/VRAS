import { useState, type FormEvent } from "react";
import { useLocation } from "react-router-dom";
import { Link, Navigate } from "../lib/router";
import { useAuth } from "../auth/AuthProvider";
import { OAUTH_GITHUB, OAUTH_GOOGLE } from "../lib/config";
import { supabase } from "../lib/supabase";

type Provider = "google" | "github";

/** Where a signed-in person goes when they did not come from a particular page. */
const HOME = "/app";

export function Login({ initialMode = "in" }: { initialMode?: "in" | "up" }) {
  const { session } = useAuth();
  const location = useLocation();
  const [mode, setMode] = useState<"in" | "up">(initialMode);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  if (session) {
    // A visit to a page inside the product while signed out is sent back there after signing in.
    const from = (location.state as { from?: string } | null)?.from;
    return (
      <Navigate to={from && from.startsWith("/app") ? from : HOME} replace />
    );
  }

  async function social(provider: Provider) {
    setBusy(true);
    setError(null);
    setNotice(null);
    // On success the browser leaves for the provider and comes back signed in, so there is nothing more to do here.
    const { error } = await supabase.auth.signInWithOAuth({
      provider,
      options: { redirectTo: `${window.location.origin}${HOME}` },
    });
    if (error) {
      setError(error.message);
      setBusy(false);
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      if (mode === "in") {
        const { error } = await supabase.auth.signInWithPassword({
          email,
          password,
        });
        if (error) setError(error.message);
      } else {
        const { data, error } = await supabase.auth.signUp({
          email,
          password,
          // The confirmation link returns here (must be in Supabase's redirect allow-list).
          options: { emailRedirectTo: `${window.location.origin}${HOME}` },
        });
        if (error) setError(error.message);
        else if (!data.session)
          setNotice(
            "Account created. Check your email for a confirmation link, then sign in.",
          );
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-[#0F172A] p-4">
      <div className="card w-full max-w-sm p-6">
        <div className="mb-5 flex items-center gap-2">
          <img src="/favicon.svg" alt="" className="h-8 w-8" />
          <div>
            <h1 className="text-xl font-semibold leading-tight">VRAS</h1>
            <p className="text-xs text-slate-500">
              Vulnerability Risk Assessment
            </p>
          </div>
        </div>
        {(OAUTH_GOOGLE || OAUTH_GITHUB) && (
          <>
            <div className="space-y-2">
              {OAUTH_GOOGLE && (
                <button
                  type="button"
                  className="btn-secondary w-full"
                  disabled={busy}
                  onClick={() => void social("google")}
                >
                  Continue with Google
                </button>
              )}
              {OAUTH_GITHUB && (
                <button
                  type="button"
                  className="btn-secondary w-full"
                  disabled={busy}
                  onClick={() => void social("github")}
                >
                  Continue with GitHub
                </button>
              )}
            </div>
            <p className="my-4 text-center text-xs uppercase tracking-wide text-slate-400">
              or use email
            </p>
          </>
        )}
        <form onSubmit={submit} className="space-y-4">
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
          <div>
            <label htmlFor="password" className="label">
              Password
            </label>
            <input
              id="password"
              type="password"
              required
              minLength={8}
              autoComplete={mode === "in" ? "current-password" : "new-password"}
              className="input"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
            {mode === "up" && (
              <p className="mt-1 text-xs text-slate-500">
                At least 8 characters.
              </p>
            )}
            {mode === "in" && (
              <p className="mt-1 text-right text-xs">
                <Link
                  to="/forgot-password"
                  className="text-sky-700 hover:underline"
                >
                  Forgot password?
                </Link>
              </p>
            )}
          </div>
          {error && (
            <p
              role="alert"
              className="rounded bg-red-50 p-2 text-sm text-red-800"
            >
              {error}
            </p>
          )}
          {notice && (
            <p
              role="status"
              className="rounded bg-emerald-50 p-2 text-sm text-emerald-900"
            >
              {notice}
            </p>
          )}
          <button className="btn-primary w-full" disabled={busy}>
            {busy
              ? "Please wait…"
              : mode === "in"
                ? "Sign in"
                : "Create account"}
          </button>
        </form>
        <p className="mt-4 text-center text-sm text-slate-600">
          {mode === "in" ? "New here?" : "Already have an account?"}{" "}
          <button
            className="font-medium text-sky-700 hover:underline"
            onClick={() => {
              setMode(mode === "in" ? "up" : "in");
              setError(null);
              setNotice(null);
            }}
          >
            {mode === "in" ? "Create an account" : "Sign in"}
          </button>
        </p>
        <p className="mt-3 text-center text-xs text-slate-500">
          By creating an account you agree to the{" "}
          <Link to="/terms" className="underline">
            Terms
          </Link>{" "}
          and{" "}
          <Link to="/privacy" className="underline">
            Privacy policy
          </Link>
          .
        </p>
      </div>
      <p className="mt-4 text-center text-sm text-slate-400">
        <Link to="/" className="hover:text-white hover:underline">
          ← Back to home
        </Link>
        <span className="mx-2 text-slate-600">·</span>
        <Link to="/demo" className="hover:text-white hover:underline">
          Try the live demo
        </Link>
      </p>
    </div>
  );
}
