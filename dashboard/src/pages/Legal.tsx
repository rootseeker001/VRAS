import { Link } from "react-router-dom";
import { CONTACT_EMAIL } from "../lib/config";

const UPDATED = "5 December 2026";

function Page({
  title,
  children,
}: {
  title: string;
  children: React.ReactNode;
}) {
  return (
    <div className="min-h-screen bg-slate-50 p-4">
      <article className="card mx-auto max-w-2xl p-6">
        <h1 className="text-2xl font-semibold">{title}</h1>
        <p className="mt-1 text-xs text-slate-500">Last updated {UPDATED}</p>
        <div className="mt-4 space-y-3 text-sm text-slate-700 [&_h2]:mt-5 [&_h2]:text-base [&_h2]:font-semibold [&_h2]:text-slate-900 [&_ul]:list-disc [&_ul]:pl-5">
          {children}
        </div>
        <p className="mt-6 text-sm">
          <Link to="/" className="text-sky-700 hover:underline">
            ← Back to VRAS
          </Link>
        </p>
      </article>
    </div>
  );
}

const contact = CONTACT_EMAIL ? (
  <a className="text-sky-700 hover:underline" href={`mailto:${CONTACT_EMAIL}`}>
    {CONTACT_EMAIL}
  </a>
) : (
  "the VRAS owner"
);

export function Terms() {
  return (
    <Page title="Terms of use">
      <p>
        These terms apply when you use VRAS, a service that shows which software
        on your computers has known security vulnerabilities. By creating an
        account you agree to them.
      </p>
      <h2>Your account</h2>
      <ul>
        <li>
          Give accurate details and keep your password and two-factor device
          safe. You are responsible for what happens under your account.
        </li>
        <li>
          Only install the VRAS agent on machines you own or are authorised to
          manage.
        </li>
        <li>
          The people you invite to your organization can see its machines and
          findings according to the role you give them.
        </li>
      </ul>
      <h2>Acceptable use</h2>
      <p>
        Do not attack, overload or try to bypass the security of VRAS, access
        other organizations' data, or use the service to harm others.
      </p>
      <h2>What VRAS does and does not promise</h2>
      <p>
        VRAS compares the software you report with public vulnerability
        databases (NVD, EPSS, CISA KEV, Debian and Ubuntu security data). Risk
        scores are guidance, not a guarantee. A machine can have problems that
        VRAS cannot see, and VRAS can report a vulnerability that does not apply
        in your setup. You remain responsible for deciding what to fix.
      </p>
      <h2>Availability and changes</h2>
      <p>
        The service is provided as is and may be interrupted for maintenance.
        Plans and machine limits may change; we will tell you before limits you
        already use are reduced.
      </p>
      <h2>Ending the relationship</h2>
      <p>
        You can download your data and delete your organization at any time
        under Settings, Organization. We may suspend an organization that breaks
        these terms.
      </p>
      <h2>Contact</h2>
      <p>Questions: {contact}.</p>
    </Page>
  );
}

export function Privacy() {
  return (
    <Page title="Privacy policy">
      <p>This explains what VRAS collects, why, and how you stay in control.</p>
      <h2>What we collect</h2>
      <ul>
        <li>
          Account: your e-mail address and a password (stored hashed by our
          login provider).
        </li>
        <li>
          Machines: hostname, operating system and version, IP address, and when
          the agent last reported.
        </li>
        <li>
          Software inventory: names and versions of installed packages. The
          agent does not read your files, documents, browsing history or
          passwords.
        </li>
        <li>
          Activity: an audit log of actions inside your organization (who
          changed what, when).
        </li>
      </ul>
      <h2>How we use it</h2>
      <p>
        To find vulnerabilities in your software, show them to the people in
        your organization, send alerts and weekly summaries you asked for, and
        keep the service secure. We do not sell your data or use it for
        advertising.
      </p>
      <h2>Who else handles it</h2>
      <p>
        We use Supabase (database and sign-in), Render (hosting), GitHub
        (scheduled data updates) and Resend (e-mail). They process data only to
        run VRAS.
      </p>
      <h2>Your choices</h2>
      <ul>
        <li>
          Admins can download all organization data and delete the organization
          (and with it every machine, finding and invitation) under Settings,
          Organization.
        </li>
        <li>
          Deleting a machine removes its inventory and findings. Individuals can
          leave an organization at any time.
        </li>
        <li>You can turn on two-factor sign-in under Settings, My security.</li>
      </ul>
      <h2>Keeping it safe</h2>
      <p>
        Data is encrypted in transit, organizations are isolated from each
        other, machine and invitation tokens are stored hashed, and access is
        logged.
      </p>
      <h2>Contact</h2>
      <p>Privacy questions or requests: {contact}.</p>
    </Page>
  );
}
