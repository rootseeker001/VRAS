import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useAuth } from "../auth/AuthProvider";
import { ErrorBox, Spinner } from "./ui";
import { api } from "../lib/api";
import { CONTACT_EMAIL } from "../lib/config";
import { openCheckout } from "../lib/paddle";
import type { Billing, BillingPrice } from "../lib/types";

export function money(p: BillingPrice | undefined): string | null {
  if (!p?.amount || !p.currency) return null;
  try {
    return new Intl.NumberFormat(undefined, {
      style: "currency",
      currency: p.currency,
    }).format(Number(p.amount));
  } catch {
    return `${p.amount} ${p.currency}`;
  }
}

const day = (iso: string | null) =>
  iso ? new Date(iso).toLocaleDateString(undefined, { dateStyle: "long" }) : "";

export function BillingTab() {
  const { org } = useAuth();
  const qc = useQueryClient();
  // After a payment the webhook may take a few seconds: poll until the plan flips.
  const [waiting, setWaiting] = useState(false);
  const q = useQuery({
    queryKey: ["billing", org?.id],
    queryFn: api.billing,
    refetchInterval: waiting ? 3000 : false,
  });
  const [interval, setInterval_] = useState<"month" | "year">("month");
  const [error, setError] = useState<string | null>(null);

  const paid = q.data?.has_subscription ?? false;
  useEffect(() => {
    if (waiting && paid) setWaiting(false);
  }, [waiting, paid]);
  useEffect(() => {
    if (!waiting) return;
    const t = window.setTimeout(() => setWaiting(false), 90_000);
    return () => window.clearTimeout(t);
  }, [waiting]);

  const upgrade = useMutation({
    mutationFn: async () => {
      const c = await api.billingCheckout(interval);
      await openCheckout(
        {
          transactionId: c.transaction_id,
          token: c.client_token,
          environment: c.environment,
        },
        () => {
          setWaiting(true);
          void qc.invalidateQueries({ queryKey: ["billing"] });
        },
      );
    },
    onMutate: () => setError(null),
    onError: (e) =>
      setError(e instanceof Error ? e.message : "Could not start checkout"),
  });
  const portal = useMutation({
    mutationFn: async () => {
      const { url } = await api.billingPortal();
      window.open(url, "_blank", "noopener,noreferrer");
    },
    onMutate: () => setError(null),
    onError: (e) =>
      setError(e instanceof Error ? e.message : "Could not open billing"),
  });

  if (q.isLoading) return <Spinner />;
  if (q.error || !q.data)
    return <ErrorBox error={q.error} onRetry={() => void q.refetch()} />;
  const b = q.data;
  const price = (i: "month" | "year") => b.prices.find((p) => p.interval === i);
  const contact = CONTACT_EMAIL ? (
    <a
      className="text-sky-700 hover:underline"
      href={`mailto:${CONTACT_EMAIL}?subject=VRAS plan for ${encodeURIComponent(org?.name ?? "")}`}
    >
      Contact us
    </a>
  ) : (
    <span>Contact the VRAS owner</span>
  );

  return (
    <div className="space-y-6">
      {error && (
        <p role="alert" className="rounded bg-red-50 p-2 text-sm text-red-800">
          {error}
        </p>
      )}
      {waiting && (
        <p
          role="status"
          className="rounded bg-emerald-50 p-2 text-sm text-emerald-900"
        >
          Payment received. Your plan updates in a few seconds…
        </p>
      )}
      {b.status === "past_due" && (
        <div
          role="alert"
          className="rounded bg-amber-50 p-3 text-sm text-amber-900"
        >
          <b>Your last payment did not go through.</b> The Pro plan stays active
          while the card is retried. Please update your payment method.
          {b.can_manage && (
            <button
              className="btn-secondary ml-3"
              disabled={portal.isPending}
              onClick={() => portal.mutate()}
            >
              Update payment method
            </button>
          )}
        </div>
      )}
      {b.cancel_at && (
        <p role="status" className="rounded bg-slate-100 p-3 text-sm">
          Your subscription ends on <b>{day(b.cancel_at)}</b>. You keep the Pro
          plan until then, then move to the free plan ({b.free_machines}{" "}
          machines).
        </p>
      )}

      <section className="card p-4" aria-labelledby="bill-now">
        <h2 id="bill-now" className="text-base font-semibold">
          Your plan
        </h2>
        <p className="mt-2 text-sm">
          {b.partner_name ? (
            <span className="rounded bg-slate-100 px-2 py-0.5 font-medium">
              Managed by {b.partner_name}
            </span>
          ) : (
            <span className="rounded bg-slate-100 px-2 py-0.5 font-medium capitalize">
              {b.plan}
            </span>
          )}{" "}
          ·{" "}
          {b.partner_name
            ? `${b.machine_count} machines here, ${b.partner_machines ?? 0} of ${b.max_agents} used in ${b.partner_name}'s shared pool`
            : `${b.machine_count} of ${b.max_agents} machines used`}
          {b.has_subscription && b.period_end && !b.cancel_at && (
            <>
              {" "}
              · renews on {day(b.period_end)}
              {b.interval
                ? ` (billed ${b.interval === "year" ? "yearly" : "monthly"})`
                : ""}
            </>
          )}
        </p>
        {b.has_subscription && b.can_manage && (
          <div className="mt-3">
            <button
              className="btn-secondary"
              disabled={portal.isPending}
              onClick={() => portal.mutate()}
            >
              Manage billing
            </button>
            <p className="mt-1 text-xs text-slate-500">
              Opens the payment provider's portal: update your card, download
              invoices, or cancel.
            </p>
          </div>
        )}
        {b.partner_name ? (
          <p className="mt-3 text-sm text-slate-600">
            {b.partner_name} manages this organization and pays for its machines
            from a shared pool. Ask them about your plan.
          </p>
        ) : (
          b.managed_by_owner && (
            <p className="mt-3 text-sm text-slate-600">
              Your plan is arranged directly with VRAS. {contact} to change it.
            </p>
          )
        )}
      </section>

      {!b.managed_by_owner && (
        <section aria-labelledby="bill-plans">
          <h2 id="bill-plans" className="sr-only">
            Plans
          </h2>
          <div className="grid gap-4 sm:grid-cols-2">
            <PlanCard
              title="Free"
              current={b.plan === "free"}
              priceLine="Free"
              items={[
                `Up to ${b.free_machines} machines`,
                "Risk-ranked findings with CVSS, EPSS and exploit data",
                "Team members, alerts and weekly summary",
              ]}
            />
            <PlanCard
              title="Pro"
              current={b.plan === "pro"}
              priceLine={
                money(price(interval))
                  ? `${money(price(interval))} / ${interval}`
                  : "Paid plan"
              }
              items={[
                `Up to ${b.pro_machines} machines`,
                "Everything in Free",
                "Priority support by e-mail",
              ]}
            >
              {b.plan !== "pro" && !b.has_subscription && (
                <>
                  {b.billing_enabled && b.prices.length > 1 && (
                    <div
                      role="radiogroup"
                      aria-label="Billing period"
                      className="mb-3 inline-flex rounded border border-slate-300 text-sm"
                    >
                      {(["month", "year"] as const).map((i) => (
                        <button
                          key={i}
                          role="radio"
                          aria-checked={interval === i}
                          className={`px-3 py-1 ${interval === i ? "bg-sky-600 text-white" : "bg-white text-slate-700"}`}
                          onClick={() => setInterval_(i)}
                        >
                          {i === "month" ? "Monthly" : "Yearly"}
                        </button>
                      ))}
                    </div>
                  )}
                  {!b.billing_enabled ? (
                    <p className="text-sm text-slate-600">
                      Online payment is not switched on yet. {contact} to
                      upgrade.
                    </p>
                  ) : b.can_manage ? (
                    <button
                      className="btn-primary"
                      disabled={upgrade.isPending || waiting}
                      onClick={() => upgrade.mutate()}
                    >
                      {upgrade.isPending ? "Opening…" : "Upgrade to Pro"}
                    </button>
                  ) : (
                    <p className="text-sm text-slate-600">
                      Ask an admin of {org?.name} to upgrade.
                    </p>
                  )}
                  {b.environment === "sandbox" && b.billing_enabled && (
                    <p className="mt-2 text-xs text-amber-700">
                      Test mode: no real money is charged.
                    </p>
                  )}
                </>
              )}
            </PlanCard>
          </div>
          <p className="mt-3 text-xs text-slate-500">
            Need more than {b.pro_machines} machines, invoicing or a custom
            agreement? {contact}. Payments are handled by Paddle, our merchant
            of record: it charges and remits tax and sends your invoices. VRAS
            never sees your card.
          </p>
        </section>
      )}
    </div>
  );
}

function PlanCard({
  title,
  current,
  priceLine,
  items,
  children,
}: {
  title: string;
  current: boolean;
  priceLine: string;
  items: string[];
  children?: React.ReactNode;
}) {
  return (
    <div
      className={`card p-4 ${current ? "ring-2 ring-sky-500" : ""}`}
      aria-label={`${title} plan`}
    >
      <div className="flex items-center justify-between">
        <h3 className="text-base font-semibold">{title}</h3>
        {current && (
          <span className="rounded bg-sky-100 px-2 py-0.5 text-xs font-medium text-sky-800">
            Current plan
          </span>
        )}
      </div>
      <p className="mt-1 text-lg font-semibold">{priceLine}</p>
      <ul className="mt-3 list-disc space-y-1 pl-5 text-sm text-slate-700">
        {items.map((i) => (
          <li key={i}>{i}</li>
        ))}
      </ul>
      <div className="mt-4">{children}</div>
    </div>
  );
}

export type { Billing };
