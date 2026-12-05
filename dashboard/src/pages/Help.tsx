import { PageHeader } from "../components/ui";

const SECTIONS: { title: string; body: string[] }[] = [
  {
    title: "Add a machine",
    body: [
      "Go to Machines, click Add machine and choose Linux or Windows. Copy the install command and run it on the machine as administrator (sudo on Linux).",
      "The command holds a single-use token that expires after 24 hours. The machine appears within a minute and its first scan starts. Several machines can share a hostname; they are told apart by IP address, and admins can give each one a friendly name with Rename.",
    ],
  },
  {
    title: "Read the Risks page",
    body: [
      "Each row is one vulnerability (CVE) on one machine. The score runs 0 to 100 and combines severity (CVSS), the chance of exploitation soon (EPSS) and whether a public exploit exists. 80 and above is Critical, 60 High, 30 Medium.",
      "Filter by severity, status, machine or operating-system family, and export the filtered list as CSV. Software that comes from one source package (the several libssl packages from OpenSSL, for example) is shown once, and fixes your Linux vendor already backported are not reported.",
    ],
  },
  {
    title: "Work through findings",
    body: [
      "Each finding is open, acknowledged, resolved or a false positive. Change the status on the Risks page after you update the software or decide the finding does not apply. Findings fixed by an update close on their own; resolved and false-positive ones are kept as history.",
    ],
  },
  {
    title: "Alerts",
    body: [
      'On the Alerts page create a rule such as "email me when a CRITICAL appears". Emails are sent only when the operator has configured email delivery; alerts are always recorded in the log.',
    ],
  },
  {
    title: "Roles",
    body: [
      "Viewers can read, analysts can change finding status, admins can also add, rename and delete machines and manage tokens.",
    ],
  },
  {
    title: "Password",
    body: [
      'Use "Change password" in the sidebar while signed in. If you forgot it, choose "Forgot password?" on the sign-in page and follow the emailed link.',
    ],
  },
  {
    title: "Limits to know",
    body: [
      "Only vulnerabilities published in 2023 or later are matched. The agent reports installed software once an hour; it does not scan your network. Patched-by-vendor filtering covers Debian, Ubuntu and Kali.",
    ],
  },
];

export function Help() {
  return (
    <div className="max-w-3xl">
      <PageHeader title="Help" subtitle="How VRAS works and how to use it" />
      <div className="space-y-4">
        {SECTIONS.map((s) => (
          <section key={s.title} className="card p-4">
            <h2 className="mb-2 text-base font-semibold">{s.title}</h2>
            {s.body.map((p) => (
              <p key={p} className="mb-2 text-sm text-slate-700 last:mb-0">
                {p}
              </p>
            ))}
          </section>
        ))}
      </div>
    </div>
  );
}
