import clsx from "clsx";
import { Outlet } from "react-router-dom";
import { Link, NavLink, useIsDemo } from "../lib/router";
import { useAuth } from "../auth/AuthProvider";
import { atLeast } from "../lib/format";
import { DemoBanner } from "./DemoBanner";
import { InviteList } from "./Invites";

type NavItem = { to: string; label: string; end?: boolean };

const NAV: NavItem[] = [
  { to: "/", label: "Overview", end: true },
  { to: "/risks", label: "Risks" },
  { to: "/actions", label: "Actions" },
  { to: "/machines", label: "Machines" },
  { to: "/groups", label: "Groups" },
  { to: "/software", label: "Software" },
  { to: "/packages", label: "Packages" },
  { to: "/configuration", label: "Configuration" },
  { to: "/alerts", label: "Alerts" },
  { to: "/report", label: "Report" },
  { to: "/saved-reports", label: "Saved reports" },
  { to: "/subscription", label: "Subscription" },
  { to: "/settings", label: "Settings" },
  { to: "/help", label: "Help" },
];

/** The six pages the public demo shows. */
const DEMO_NAV: NavItem[] = [
  { to: "/", label: "Overview", end: true },
  { to: "/risks", label: "Risks" },
  { to: "/actions", label: "Actions" },
  { to: "/machines", label: "Machines" },
  { to: "/compliance", label: "Compliance" },
  { to: "/insurer", label: "Insurer pack" },
];

export function Layout() {
  const { me, org, selectOrg, signOut } = useAuth();
  const demo = useIsDemo();
  const isAdmin = atLeast(org?.role, "admin");
  const base = isAdmin
    ? [
        ...NAV.slice(0, 4),
        { to: "/jobs", label: "Jobs" },
        { to: "/maintenance", label: "Maintenance" },
        { to: "/policies", label: "Policies" },
        { to: "/catalog", label: "Software catalog" },
        { to: "/scripts", label: "Scripts" },
        ...NAV.slice(4),
      ]
    : [
        ...NAV.slice(0, 4),
        { to: "/maintenance", label: "Maintenance" },
        ...NAV.slice(4),
      ];
  const withCompliance = atLeast(org?.role, "analyst")
    ? base.flatMap((n) =>
        n.to === "/report"
          ? [
              n,
              { to: "/compliance", label: "Compliance" },
              ...(isAdmin ? [{ to: "/insurer", label: "Insurer pack" }] : []),
            ]
          : [n],
      )
    : base;
  const partnerNav: NavItem[] = me?.partner
    ? [
        { to: "/clients", label: "Clients" },
        { to: "/partner", label: "Partner settings" },
      ]
    : [];
  // A partner with no client yet has nothing else to show.
  const withPartner = org
    ? [...partnerNav.slice(0, 1), ...withCompliance, ...partnerNav.slice(1)]
    : [...partnerNav, { to: "/help", label: "Help" }];
  const nav = demo
    ? DEMO_NAV
    : me?.is_platform_admin
      ? [...withPartner, { to: "/admin", label: "Owner console" }]
      : withPartner;
  return (
    <div className="min-h-screen md:flex">
      <aside className="bg-[#0F172A] text-slate-200 md:sticky md:top-0 md:flex md:h-screen md:w-56 md:shrink-0 md:flex-col md:self-start print:hidden">
        <div className="flex shrink-0 items-center gap-2 px-4 py-4">
          <img src="/favicon.svg" alt="" className="h-7 w-7" />
          <span className="text-lg font-semibold tracking-tight text-white">
            VRAS
          </span>
        </div>
        <nav
          aria-label="Main"
          className="flex gap-1 overflow-x-auto px-2 pb-2 md:min-h-0 md:flex-1 md:flex-col md:overflow-y-auto md:pb-2"
        >
          {nav.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              end={n.end}
              className={({ isActive }) =>
                clsx(
                  "rounded-lg px-3 py-2 text-sm font-medium whitespace-nowrap transition-all duration-150 md:py-1.5",
                  isActive
                    ? "bg-sky-400/15 text-white shadow-sm ring-1 ring-inset ring-sky-300/25"
                    : "text-slate-400 hover:bg-white/5 hover:text-white",
                )
              }
            >
              {n.label}
            </NavLink>
          ))}
        </nav>
        {demo ? (
          <div className="border-t border-white/10 px-4 py-3 text-xs md:shrink-0">
            <div className="truncate font-medium text-slate-100">
              {org?.name}
            </div>
            <div className="mt-0.5 text-slate-500">Sample data · read-only</div>
            <Link
              to="/signup"
              className="mt-3 block rounded-lg bg-sky-500 px-3 py-2 text-center text-sm font-semibold text-white transition-colors hover:bg-sky-400"
            >
              Start free beta
            </Link>
            <Link
              to="/"
              className="mt-2 block text-center text-slate-400 hover:text-white hover:underline"
            >
              ← Back to home
            </Link>
          </div>
        ) : (
          <div className="border-t border-white/10 px-4 py-3 text-xs md:shrink-0">
            {me && me.orgs.length > 1 ? (
              <select
                aria-label="Organization"
                className="mb-2 w-full rounded-lg border border-white/10 bg-white/5 px-2 py-1 text-slate-100"
                value={org?.id}
                onChange={(e) => selectOrg(e.target.value)}
              >
                {me.orgs.map((o) => (
                  <option key={o.id} value={o.id}>
                    {o.name}
                  </option>
                ))}
              </select>
            ) : (
              <Link
                to={org ? "/settings" : "/partner"}
                className="mb-1 block truncate font-medium text-slate-100 hover:underline"
                title={org ? "Organization settings" : "Partner settings"}
              >
                {org?.name ?? me?.partner?.name}
              </Link>
            )}
            <div className="truncate text-slate-400">{me?.email}</div>
            <div className="mt-0.5 text-slate-500">
              {org?.role}
              {org?.via_partner && me?.partner ? ` via ${me.partner.name}` : ""}
              {org
                ? org.partner_name
                  ? ` · managed by ${org.partner_name}`
                  : ` · ${org.plan} plan`
                : ""}
            </div>
            <div className="mt-2 flex gap-3">
              <Link
                to="/reset-password"
                className="text-sky-300 hover:underline"
              >
                Change password
              </Link>
              <button
                className="text-sky-300 hover:underline"
                onClick={() => void signOut()}
              >
                Sign out
              </button>
            </div>
            <div className="mt-2 flex gap-3 text-slate-500">
              <Link to="/terms" className="hover:underline">
                Terms
              </Link>
              <Link to="/privacy" className="hover:underline">
                Privacy
              </Link>
            </div>
          </div>
        )}
      </aside>
      <main className="min-w-0 flex-1 p-4 md:p-8 md:pb-16 print:p-0">
        {demo && <DemoBanner />}
        {me && me.pending_invites.length > 0 && (
          <div className="card mb-4 border-sky-200 bg-sky-50 p-3 print:hidden">
            <InviteList invites={me.pending_invites} />
          </div>
        )}
        <Outlet />
      </main>
    </div>
  );
}
