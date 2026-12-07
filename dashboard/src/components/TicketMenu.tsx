import { useMutation, useQuery } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useAuth } from "../auth/AuthProvider";
import { api } from "../lib/api";
import { copyText } from "../lib/clipboard";
import { atLeast } from "../lib/format";
import type { TicketDestination, TicketResult } from "../lib/types";
import { Spinner } from "./ui";

export function mailtoHref(t: { title: string; email_body: string }): string {
  return `mailto:?subject=${encodeURIComponent(t.title)}&body=${encodeURIComponent(t.email_body)}`;
}

type Outcome = { ok: boolean; message: string; link?: string | null };

function fromResult(
  r: TicketResult,
  d: TicketDestination,
  opened: boolean,
): Outcome {
  if (!r.ok) return { ok: false, message: `${d.name}: ${r.detail}` };
  if (r.open_url)
    return {
      ok: true,
      message: opened
        ? "GitHub opened in a new tab with the ticket filled in. Press Submit there."
        : "Your browser blocked the new tab. Open GitHub with the link below.",
      link: r.open_url,
    };
  return {
    ok: true,
    message: r.ticket_ref
      ? `Ticket ${r.ticket_ref} created in ${d.name}.`
      : `Ticket sent to ${d.name}.`,
    link: r.ticket_url,
  };
}

/** "Create ticket" for one Actions card: copy, e-mail, or send to a saved destination. */
export function TicketMenu({
  actionKey,
  groupId,
}: {
  actionKey: string;
  groupId?: string;
}) {
  const { org } = useAuth();
  const canSend = atLeast(org?.role, "analyst");
  const box = useRef<HTMLDivElement>(null);
  const [outcome, setOutcome] = useState<Outcome | null>(null);
  const dest = useQuery({
    queryKey: ["ticket-destinations", org?.id],
    queryFn: api.ticketDestinations,
  });

  const copy = useMutation({
    mutationFn: () => api.ticketText(actionKey, groupId),
    onSuccess: async (t) => {
      const ok = await copyText(`${t.title}\n\n${t.body}`, box.current);
      setOutcome({
        ok,
        message: ok
          ? "Ticket text copied. Paste it into your ticket system."
          : "Could not copy. Select the text and copy it yourself.",
      });
    },
  });
  const mail = useMutation({
    mutationFn: () => api.ticketText(actionKey, groupId),
    onSuccess: (t) => {
      window.location.href = mailtoHref(t);
      setOutcome({
        ok: true,
        message: "Your e-mail program should open with the ticket filled in.",
      });
    },
  });
  const send = useMutation({
    mutationFn: (d: TicketDestination) =>
      api.createTicket(actionKey, d.id, groupId),
    onSuccess: (r, d) => {
      const opened = r.open_url
        ? window.open(r.open_url, "_blank", "noopener,noreferrer") !== null
        : false;
      setOutcome(fromResult(r, d, opened));
      void dest.refetch();
    },
  });

  const error = copy.error ?? mail.error ?? send.error;
  const destinations = dest.data?.destinations ?? [];
  return (
    <div
      ref={box}
      className="mt-3 rounded-md border border-slate-200 bg-slate-50 p-3"
      role="group"
      aria-label="Create ticket"
    >
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          className="btn-secondary"
          disabled={copy.isPending}
          onClick={() => copy.mutate()}
        >
          Copy as text
        </button>
        <button
          type="button"
          className="btn-secondary"
          disabled={mail.isPending}
          onClick={() => mail.mutate()}
        >
          E-mail
        </button>
        {canSend &&
          destinations.map((d) => (
            <button
              key={d.id}
              type="button"
              className="btn-secondary"
              disabled={send.isPending}
              title={d.target_label}
              onClick={() => send.mutate(d)}
            >
              {send.isPending && send.variables?.id === d.id
                ? "Sending…"
                : `Send to ${d.name}`}
            </button>
          ))}
        {dest.isLoading && <Spinner />}
      </div>
      {canSend && !dest.isLoading && destinations.length === 0 && (
        <p className="mt-2 text-xs text-slate-600">
          To create tickets in GitHub or Jira in one click, an admin can add a
          destination under Alerts.
        </p>
      )}
      {!canSend && (
        <p className="mt-2 text-xs text-slate-600">
          Analysts and admins can send tickets to GitHub or Jira. You can copy
          the text or e-mail it.
        </p>
      )}
      {outcome && (
        <p
          role="status"
          className={`mt-2 text-sm ${outcome.ok ? "text-emerald-800" : "text-red-800"}`}
        >
          {outcome.message}
          {outcome.link && (
            <>
              {" "}
              <a
                className="text-sky-700 underline"
                href={outcome.link}
                target="_blank"
                rel="noopener noreferrer"
              >
                Open it
              </a>
            </>
          )}
        </p>
      )}
      {error && (
        <p role="alert" className="mt-2 text-sm text-red-800">
          {(error as Error).message}
        </p>
      )}
    </div>
  );
}
