import { useState } from "react";
import { useAuth } from "../auth/AuthProvider";
import { api } from "../lib/api";
import type { PendingInvite } from "../lib/types";

/** Invitations addressed to the signed-in e-mail, with Accept / Decline. */
export function InviteList({ invites }: { invites: PendingInvite[] }) {
  const { refreshMe } = useAuth();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function act(id: string, accept: boolean) {
    setBusy(id);
    setError(null);
    try {
      if (accept) await api.acceptInvite(id);
      else await api.declineInvite(id);
      await refreshMe();
    } catch (e) {
      setError(e instanceof Error ? e.message : "That did not work");
    } finally {
      setBusy(null);
    }
  }

  return (
    <div>
      <ul className="divide-y divide-slate-100" aria-label="Invitations">
        {invites.map((i) => (
          <li
            key={i.id}
            className="flex flex-wrap items-center justify-between gap-2 py-2 text-sm"
          >
            <span>
              Join <b>{i.org_name}</b> as {i.role}
              {i.invited_by && (
                <span className="text-slate-500">
                  {" "}
                  (invited by {i.invited_by})
                </span>
              )}
            </span>
            <span className="flex gap-2">
              <button
                className="btn-primary"
                disabled={busy !== null}
                onClick={() => void act(i.id, true)}
              >
                Accept
              </button>
              <button
                className="btn-secondary"
                disabled={busy !== null}
                onClick={() => void act(i.id, false)}
              >
                Decline
              </button>
            </span>
          </li>
        ))}
      </ul>
      {error && (
        <p
          role="alert"
          className="mt-2 rounded bg-red-50 p-2 text-sm text-red-800"
        >
          {error}
        </p>
      )}
    </div>
  );
}
