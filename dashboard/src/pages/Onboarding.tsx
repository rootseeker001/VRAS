import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { InviteList } from "../components/Invites";
import { api } from "../lib/api";

export function Onboarding() {
  const { me, selectOrg, refreshMe, signOut } = useAuth();
  const nav = useNavigate();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const org = await api.createOrg(name.trim());
      selectOrg(org.id);
      await refreshMe();
      nav("/machines?add=1", { replace: true });
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Could not create the organization",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-50 p-4">
      <div className="card w-full max-w-md p-6">
        <h1 className="text-xl font-semibold">Set up your organization</h1>
        <p className="mt-1 text-sm text-slate-600">
          Signed in as {me?.email}. An organization groups your machines and
          teammates. You can add machines next.
        </p>
        {me && me.pending_invites.length > 0 && (
          <div className="mt-5 rounded border border-sky-200 bg-sky-50 p-3">
            <h2 className="text-sm font-semibold">You have been invited</h2>
            <InviteList invites={me.pending_invites} />
            <p className="mt-2 text-xs text-slate-600">
              Or create a separate organization of your own below.
            </p>
          </div>
        )}
        <form onSubmit={submit} className="mt-5 space-y-4">
          <div>
            <label htmlFor="org" className="label">
              Organization name
            </label>
            <input
              id="org"
              required
              maxLength={255}
              className="input"
              placeholder="Acme IT"
              value={name}
              onChange={(e) => setName(e.target.value)}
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
            disabled={busy || !name.trim()}
          >
            {busy ? "Creating…" : "Create organization"}
          </button>
        </form>
        <button
          className="mt-4 text-sm text-slate-500 hover:underline"
          onClick={() => void signOut()}
        >
          Sign out
        </button>
      </div>
    </div>
  );
}
