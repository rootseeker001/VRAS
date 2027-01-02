import type { ReactNode } from "react";
import { useAuth } from "../auth/AuthProvider";
import { Pill } from "../components/ui";
import { actions, exploitWatch } from "../lib/demo/data";
import { Link } from "../lib/router";

/**
 * The public front page. Every claim here matches what the product does today; the preview cards use the same
 * sample data as /demo and say so.
 */

/** What the sample insurer pack shows (the same numbers as /demo): answered yes, partly, and no. */
export const PREVIEW_READINESS = { yes: 3, partly: 5, no: 3 };

const FEATURES: { title: string; text: string; icon: ReactNode }[] = [
  {
    title: "Lightweight cross-platform agent",
    text: "One small agent for Windows and Linux reports installed software, operating system, updates waiting and key security settings about every hour. Real-time inventory, with no scanner to run.",
    icon: (
      <path d="M9 3v2m6-2v2M9 19v2m6-2v2M3 9h2m-2 6h2m14-6h2m-2 6h2M7 7h10v10H7z" />
    ),
  },
  {
    title: "Exploit-first prioritization",
    text: "Findings are ranked by what attackers are actually using: CISA's known-exploited list, EPSS exploit probability and public exploit code, not by severity alone. Exploit Watch tells you when a risk changes.",
    icon: (
      <path d="M12 3s5 4.5 5 9a5 5 0 0 1-10 0c0-2 1-3 2-4 0 2 1 3 2 3 0-3-1-5 1-8z" />
    ),
  },
  {
    title: "One-click remote patching",
    text: "Request package and Windows updates from the dashboard. An admin approves, maintenance windows are respected, and you can rehearse with a dry run before anything changes on a machine.",
    icon: <path d="M13 2 4 14h7l-1 8 9-12h-7z" />,
  },
  {
    title: "Compliance and insurer pack",
    text: "Evidence packs mapped to Cyber Essentials, ISO 27001, PCI DSS and HIPAA, plus a signed one-page pack for cyber-insurance questionnaires. Evidence to support an assessment, not a certification.",
    icon: <path d="M12 3 5 6v5c0 5 3 8 7 10 4-2 7-5 7-10V6zm-3 9 2 2 4-4" />,
  },
];

const STEPS = [
  {
    n: 1,
    title: "Install the lightweight agent",
    text: "Run one installer command on each Windows or Linux machine. It starts reporting within minutes.",
  },
  {
    n: 2,
    title: "Detect and prioritize exploited CVEs",
    text: "VRAS matches what is installed against public vulnerability data and puts actively exploited flaws at the top.",
  },
  {
    n: 3,
    title: "Remediate in one click",
    text: "Pick the fix, send it for approval, and watch the update land. Every step is in the audit log.",
  },
];

function Icon({ children }: { children: ReactNode }) {
  return (
    <svg
      viewBox="0 0 24 24"
      className="h-6 w-6"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      {children}
    </svg>
  );
}

function Logo() {
  return (
    <span className="flex items-center gap-2">
      <img src="/favicon.svg" alt="" className="h-7 w-7" />
      <span className="text-lg font-semibold tracking-tight text-white">
        VRAS
      </span>
    </span>
  );
}

function Preview() {
  const fix = actions(4).actions;
  const watch = exploitWatch().slice(0, 3);
  const r = PREVIEW_READINESS;
  const total = r.yes + r.partly + r.no;
  return (
    <div
      className="mx-auto max-w-5xl overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl shadow-slate-900/20"
      aria-label="Preview of the VRAS dashboard, with sample data"
    >
      <div className="flex items-center gap-1.5 border-b border-slate-200 bg-slate-50 px-4 py-2.5">
        <span className="h-2.5 w-2.5 rounded-full bg-slate-300" />
        <span className="h-2.5 w-2.5 rounded-full bg-slate-300" />
        <span className="h-2.5 w-2.5 rounded-full bg-slate-300" />
        <span className="ml-3 text-xs text-slate-500">
          Overview · sample data
        </span>
      </div>
      <div className="grid gap-4 bg-[#F8FAFC] p-4 md:grid-cols-5 md:p-6">
        <section className="card p-4 md:col-span-3" aria-labelledby="pv-fix">
          <h3 id="pv-fix" className="text-sm font-semibold text-slate-700">
            Fix this first
          </h3>
          <ol className="mt-2 divide-y divide-slate-100 text-sm">
            {fix.map((a) => (
              <li
                key={a.key}
                className="flex flex-wrap items-center gap-2 py-2.5"
              >
                <span className="font-medium text-slate-900">
                  Update {a.package_name} to {a.target_version}
                </span>
                <span className="text-slate-500">
                  on {a.machine_count} machine{a.machine_count === 1 ? "" : "s"}
                </span>
                {a.kev_count > 0 && (
                  <Pill tone="red" dot>
                    Exploited in the wild
                  </Pill>
                )}
                {a.ransomware && <Pill tone="violet">Used by ransomware</Pill>}
              </li>
            ))}
          </ol>
        </section>
        <div className="space-y-4 md:col-span-2">
          <section className="card p-4" aria-labelledby="pv-watch">
            <h3 id="pv-watch" className="text-sm font-semibold text-slate-700">
              Exploit Watch
            </h3>
            <ul className="mt-2 divide-y divide-slate-100 text-sm">
              {watch.map((e) => (
                <li key={`${e.cve_id}/${e.kind}`} className="py-2">
                  <span className="font-mono text-xs font-medium text-slate-900">
                    {e.cve_id}
                  </span>
                  <span className="ml-2 text-slate-600">
                    {e.kind === "kev"
                      ? "added to CISA's exploited list"
                      : "exploit odds rising"}
                  </span>
                </li>
              ))}
            </ul>
          </section>
          <section className="card p-4" aria-labelledby="pv-ins">
            <h3 id="pv-ins" className="text-sm font-semibold text-slate-700">
              Cyber insurance readiness
            </h3>
            <p className="mt-1 text-xs text-slate-500">
              {total} questionnaire answers VRAS can evidence
            </p>
            <div
              className="mt-3 flex h-2.5 overflow-hidden rounded-full bg-slate-100"
              role="img"
              aria-label={`${r.yes} yes, ${r.partly} partly, ${r.no} no`}
            >
              <span
                className="bg-emerald-500"
                style={{ width: `${(r.yes / total) * 100}%` }}
              />
              <span
                className="bg-amber-400"
                style={{ width: `${(r.partly / total) * 100}%` }}
              />
              <span
                className="bg-red-400"
                style={{ width: `${(r.no / total) * 100}%` }}
              />
            </div>
            <div className="mt-2 flex flex-wrap gap-2 text-xs">
              <Pill tone="emerald" dot>
                {r.yes} yes
              </Pill>
              <Pill tone="amber" dot>
                {r.partly} partly
              </Pill>
              <Pill tone="red" dot>
                {r.no} no
              </Pill>
            </div>
          </section>
        </div>
        <p className="flex items-center gap-2 text-xs text-slate-500 md:col-span-5">
          Sample data from a made-up company. Open the live demo to explore it.
        </p>
      </div>
    </div>
  );
}

export function Landing() {
  const { session } = useAuth();
  const signedIn = Boolean(session);
  return (
    <div className="bg-white text-slate-900">
      <header className="bg-[#0F172A]">
        <nav
          aria-label="Site"
          className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-4 md:px-6"
        >
          <Link to="/" aria-label="VRAS home">
            <Logo />
          </Link>
          <div className="flex items-center gap-4 text-sm">
            <a
              href="#features"
              className="hidden text-slate-300 hover:text-white sm:inline"
            >
              Features
            </a>
            <a
              href="#how"
              className="hidden text-slate-300 hover:text-white sm:inline"
            >
              How it works
            </a>
            <Link
              to="/demo"
              className="hidden text-slate-300 hover:text-white sm:inline"
            >
              Demo
            </Link>
            {signedIn ? (
              <Link
                to="/app"
                className="rounded-lg bg-sky-500 px-3.5 py-1.5 font-semibold text-white transition-colors hover:bg-sky-400"
              >
                Open dashboard
              </Link>
            ) : (
              <>
                <Link to="/login" className="text-slate-200 hover:text-white">
                  Log in
                </Link>
                <Link
                  to="/signup"
                  className="rounded-lg bg-sky-500 px-3.5 py-1.5 font-semibold text-white transition-colors hover:bg-sky-400"
                >
                  Start free beta
                </Link>
              </>
            )}
          </div>
        </nav>
        <div className="mx-auto max-w-4xl px-4 pb-44 pt-12 text-center md:px-6 md:pb-56 md:pt-20">
          <p className="mb-4 inline-flex items-center gap-2 rounded-full border border-sky-400/30 bg-sky-400/10 px-3 py-1 text-xs font-medium text-sky-200">
            <span className="h-1.5 w-1.5 rounded-full bg-sky-300" />
            Free beta · Windows and Linux
          </p>
          <h1 className="text-4xl font-semibold tracking-tight text-white md:text-6xl">
            Fix the vulnerabilities attackers are{" "}
            <span className="text-sky-300">actually using</span>
          </h1>
          <p className="mx-auto mt-5 max-w-2xl text-lg text-slate-300">
            VRAS is an agent-based vulnerability management platform. It ranks
            your findings by what is being exploited in the wild, and patches
            your Windows and Linux machines in one click, with approval built
            in.
          </p>
          <div className="mt-8 flex flex-col items-center justify-center gap-3 sm:flex-row">
            <Link
              to="/demo"
              className="w-full rounded-lg bg-sky-500 px-6 py-3 text-base font-semibold text-white shadow-lg shadow-sky-500/25 transition-colors hover:bg-sky-400 sm:w-auto"
            >
              Try Live Demo
            </Link>
            <Link
              to="/signup"
              className="w-full rounded-lg border border-slate-500 px-6 py-3 text-base font-semibold text-white transition-colors hover:border-slate-300 hover:bg-white/5 sm:w-auto"
            >
              Start Free Beta
            </Link>
          </div>
          <p className="mt-4 text-sm text-slate-400">
            The demo opens straight away. No sign-up needed.
          </p>
        </div>
      </header>

      <main>
        <section
          aria-label="Product preview"
          className="relative bg-[#F8FAFC] px-4 pb-16 md:px-6 md:pb-24"
        >
          <div className="-mt-32 md:-mt-44">
            <Preview />
          </div>
        </section>

        <section
          id="features"
          aria-labelledby="features-h"
          className="bg-white px-4 py-16 md:px-6 md:py-24"
        >
          <div className="mx-auto max-w-6xl">
            <h2
              id="features-h"
              className="text-center text-3xl font-semibold tracking-tight md:text-4xl"
            >
              Everything you need to shrink your attack surface
            </h2>
            <p className="mx-auto mt-3 max-w-2xl text-center text-slate-600">
              Built for small IT teams and the providers who look after them.
            </p>
            <div className="mt-12 grid gap-6 sm:grid-cols-2">
              {FEATURES.map((f) => (
                <article
                  key={f.title}
                  className="rounded-xl border border-slate-200 bg-[#F8FAFC] p-6 transition-shadow hover:shadow-md"
                >
                  <span className="flex h-11 w-11 items-center justify-center rounded-lg bg-[#0F172A] text-sky-300">
                    <Icon>{f.icon}</Icon>
                  </span>
                  <h3 className="mt-4 text-lg font-semibold">{f.title}</h3>
                  <p className="mt-2 text-slate-600">{f.text}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section
          id="how"
          aria-labelledby="how-h"
          className="bg-[#F8FAFC] px-4 py-16 md:px-6 md:py-24"
        >
          <div className="mx-auto max-w-5xl">
            <h2
              id="how-h"
              className="text-center text-3xl font-semibold tracking-tight md:text-4xl"
            >
              How it works
            </h2>
            <ol className="mt-12 grid gap-6 md:grid-cols-3">
              {STEPS.map((s) => (
                <li
                  key={s.n}
                  className="rounded-xl border border-slate-200 bg-white p-6 shadow-card"
                >
                  <span className="flex h-9 w-9 items-center justify-center rounded-full bg-sky-100 text-sm font-semibold text-sky-800">
                    {s.n}
                  </span>
                  <h3 className="mt-4 text-lg font-semibold">{s.title}</h3>
                  <p className="mt-2 text-slate-600">{s.text}</p>
                </li>
              ))}
            </ol>
          </div>
        </section>

        <section
          aria-labelledby="cta-h"
          className="bg-[#0F172A] px-4 py-16 text-center md:px-6"
        >
          <h2
            id="cta-h"
            className="text-3xl font-semibold tracking-tight text-white"
          >
            See it on a real-looking fleet in one minute
          </h2>
          <div className="mt-6 flex flex-col items-center justify-center gap-3 sm:flex-row">
            <Link
              to="/demo"
              className="w-full rounded-lg bg-sky-500 px-6 py-3 font-semibold text-white transition-colors hover:bg-sky-400 sm:w-auto"
            >
              Try Live Demo
            </Link>
            <Link
              to="/signup"
              className="w-full rounded-lg border border-slate-500 px-6 py-3 font-semibold text-white transition-colors hover:border-slate-300 hover:bg-white/5 sm:w-auto"
            >
              Start Free Beta
            </Link>
          </div>
        </section>
      </main>

      <footer className="border-t border-white/10 bg-[#0F172A] px-4 py-10 text-sm text-slate-400 md:px-6">
        <div className="mx-auto grid max-w-6xl gap-8 sm:grid-cols-3">
          <div>
            <Logo />
            <p className="mt-3 max-w-xs">
              Vulnerability risk assessment for Windows and Linux. Free beta.
            </p>
          </div>
          <nav aria-label="Product">
            <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              Product
            </h2>
            <ul className="mt-3 space-y-2">
              <li>
                <a href="#features" className="hover:text-white">
                  Features
                </a>
              </li>
              <li>
                <a href="#how" className="hover:text-white">
                  How it works
                </a>
              </li>
              <li>
                <Link to="/demo" className="hover:text-white">
                  Live demo
                </Link>
              </li>
              <li>
                <Link to="/verify-evidence" className="hover:text-white">
                  Verify an evidence file
                </Link>
              </li>
            </ul>
          </nav>
          <nav aria-label="Account and legal">
            <h2 className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              Account
            </h2>
            <ul className="mt-3 space-y-2">
              <li>
                <Link to="/login" className="hover:text-white">
                  Log in
                </Link>
              </li>
              <li>
                <Link to="/signup" className="hover:text-white">
                  Sign up
                </Link>
              </li>
              <li>
                <Link to="/terms" className="hover:text-white">
                  Terms
                </Link>
              </li>
              <li>
                <Link to="/privacy" className="hover:text-white">
                  Privacy
                </Link>
              </li>
              <li>
                <a href="/health.json" className="hover:text-white">
                  Status
                </a>
              </li>
            </ul>
          </nav>
        </div>
      </footer>
    </div>
  );
}
