import clsx from "clsx";
import { Link, NavLink, Outlet } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";

const NAV = [
  { to: "/", label: "Overview", end: true },
  { to: "/risks", label: "Risks" },
  { to: "/machines", label: "Machines" },
  { to: "/alerts", label: "Alerts" },
  { to: "/help", label: "Help" },
];

export function Layout() {
  const { me, org, selectOrg, signOut } = useAuth();
  return (
    <div className="min-h-screen md:flex">
      <aside className="relative bg-slate-900 text-slate-200 md:min-h-screen md:w-56 md:shrink-0">
        <div className="flex items-center gap-2 px-4 py-4">
          <img src="/favicon.svg" alt="" className="h-7 w-7" />
          <span className="text-lg font-semibold tracking-tight text-white">VRAS</span>
        </div>
        <nav aria-label="Main" className="flex gap-1 overflow-x-auto px-2 pb-2 md:flex-col md:pb-0">
          {NAV.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              end={n.end}
              className={({ isActive }) =>
                clsx(
                  "rounded-md px-3 py-2 text-sm font-medium whitespace-nowrap",
                  isActive ? "bg-slate-700 text-white" : "text-slate-300 hover:bg-slate-800 hover:text-white",
                )
              }
            >
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-slate-800 px-4 py-3 text-xs md:mt-auto md:absolute md:bottom-0 md:w-56">
          {me && me.orgs.length > 1 ? (
            <select
              aria-label="Organization"
              className="mb-2 w-full rounded bg-slate-800 px-2 py-1 text-slate-100"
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
            <div className="mb-1 truncate font-medium text-slate-100">{org?.name}</div>
          )}
          <div className="truncate text-slate-400">{me?.email}</div>
          <div className="mt-0.5 text-slate-500">
            {org?.role} · {org?.plan} plan
          </div>
          <div className="mt-2 flex gap-3">
            <Link to="/reset-password" className="text-sky-300 hover:underline">
              Change password
            </Link>
            <button className="text-sky-300 hover:underline" onClick={() => void signOut()}>
              Sign out
            </button>
          </div>
        </div>
      </aside>
      <main className="min-w-0 flex-1 p-4 md:p-8 md:pb-16">
        <Outlet />
      </main>
    </div>
  );
}
