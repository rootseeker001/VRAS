import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { Link, Navigate } from "react-router-dom";
import { useAuth } from "../auth/AuthProvider";
import { ErrorBox, PageHeader, Spinner } from "../components/ui";
import { api } from "../lib/api";
import { atLeast, timeAgo } from "../lib/format";
import type { PartnerBranding, Role } from "../lib/types";

const ROLES: Role[] = ["viewer", "analyst", "admin"];
const MAX_LOGO = 300 * 1024;
const HEX = /^#[0-9a-fA-F]{6}$/;

const ACTION_TEXT: Record<string, string> = {
  "partner.create": "Partner account created",
  "client.create": "Client added",
  "client.attach": "Existing organization attached",
  "client.detach": "Organization detached",
  "staff.add": "Staff added",
  "staff.role": "Staff role changed",
  "staff.remove": "Staff removed",
  "branding.update": "Branding changed",
  "branding.logo": "Logo uploaded",
  "branding.logo_removed": "Logo removed",
  "partner.update": "Pool or name changed by the VRAS owner",
};

/** A small preview of how a client's documents will look. */
export function BrandPreview({
  name,
  color,
  logo,
  hideCredit,
  fallbackName,
}: {
  name: string;
  color: string;
  logo: string | null;
  hideCredit: boolean;
  fallbackName: string;
}) {
  const accent = HEX.test(color) ? color : "#1d4ed8";
  return (
    <div
      className="rounded-md border border-slate-200 bg-white p-4"
      aria-label="Preview"
    >
      <div className="flex items-center gap-3">
        {logo && <img src={logo} alt="Logo" className="h-10 w-auto" />}
        <span className="text-lg font-bold" style={{ color: accent }}>
          {name.trim() || fallbackName}
        </span>
      </div>
      <p className="mt-2 text-sm text-slate-700">
        Security report for a client, in your name and colour.
      </p>
      <p className="mt-3 text-xs text-slate-500">
        {hideCredit ? "No credit line." : "Powered by VRAS"}
      </p>
    </div>
  );
}

function BrandingCard({
  initial,
  partnerName,
  canEdit,
}: {
  initial: PartnerBranding;
  partnerName: string;
  canEdit: boolean;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState(initial.brand_name ?? "");
  const [color, setColor] = useState(initial.brand_color ?? "");
  const [hide, setHide] = useState(initial.hide_vras_credit);
  const [logo, setLogo] = useState(initial.logo_data_url);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  useEffect(() => setLogo(initial.logo_data_url), [initial.logo_data_url]);

  const fail = (e: unknown) =>
    setMsg({ ok: false, text: e instanceof Error ? e.message : "Failed" });
  const done = (text: string) => {
    setMsg({ ok: true, text });
    void qc.invalidateQueries({ queryKey: ["partner-branding"] });
    void qc.invalidateQueries({ queryKey: ["partner-activity"] });
    void qc.invalidateQueries({ queryKey: ["branding"] });
  };
  const save = useMutation({
    mutationFn: () =>
      api.setPartnerBranding({
        brand_name: name.trim() || null,
        brand_color: color.trim() || null,
        hide_vras_credit: hide,
      }),
    onSuccess: () => done("Saved. New documents use this look."),
    onError: fail,
  });
  const upload = useMutation({
    mutationFn: (f: File) => api.uploadPartnerLogo(f),
    onSuccess: (b) => {
      setLogo(b.logo_data_url);
      done("Logo uploaded.");
    },
    onError: fail,
  });
  const removeLogo = useMutation({
    mutationFn: () => api.removePartnerLogo(),
    onSuccess: () => {
      setLogo(null);
      done("Logo removed.");
    },
    onError: fail,
  });
  const colorBad = color.trim() !== "" && !HEX.test(color.trim());

  return (
    <section className="card mb-4 p-4" aria-label="Branding">
      <h2 className="text-base font-semibold">Branding</h2>
      <p className="mt-1 text-sm text-slate-600">
        Applied to your clients&apos; printable Report page, compliance and
        insurer PDFs and scheduled report e-mails. It changes how documents
        look, never what they say about findings. The text still names VRAS
        where it describes what VRAS can show, and the insurer pack is always
        signed by VRAS.
      </p>
      <div className="mt-4 grid gap-4 md:grid-cols-2">
        <div className="space-y-3">
          <div>
            <label htmlFor="brand-name" className="label">
              Display name
            </label>
            <input
              id="brand-name"
              className="input"
              maxLength={60}
              placeholder={partnerName}
              value={name}
              disabled={!canEdit}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="brand-color" className="label">
              Accent colour
            </label>
            <div className="flex items-center gap-2">
              <input
                id="brand-color"
                className="input max-w-36 font-mono"
                placeholder="#1d4ed8"
                value={color}
                disabled={!canEdit}
                onChange={(e) => setColor(e.target.value)}
                aria-invalid={colorBad}
              />
              <input
                type="color"
                aria-label="Pick a colour"
                value={HEX.test(color.trim()) ? color.trim() : "#1d4ed8"}
                disabled={!canEdit}
                onChange={(e) => setColor(e.target.value)}
                className="h-9 w-12 cursor-pointer rounded border border-slate-300"
              />
            </div>
            {colorBad && (
              <p className="mt-1 text-xs text-red-700">
                Use six hex digits, like #1d4ed8.
              </p>
            )}
          </div>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-1"
              checked={hide}
              disabled={!canEdit}
              onChange={(e) => setHide(e.target.checked)}
            />
            <span>
              Remove the &quot;Powered by VRAS&quot; line
              <span className="block text-xs text-slate-500">
                Only that credit line goes. Check that your agreement with the
                VRAS owner allows it.
              </span>
            </span>
          </label>
          <div>
            <span className="label">Logo</span>
            <div className="flex flex-wrap items-center gap-3">
              {logo ? (
                <img
                  src={logo}
                  alt="Current logo"
                  className="h-10 w-auto rounded border border-slate-200 bg-white p-1"
                />
              ) : (
                <span className="text-sm text-slate-500">No logo</span>
              )}
              {canEdit && (
                <>
                  <label className="btn-secondary cursor-pointer">
                    {logo ? "Replace" : "Upload"}
                    <input
                      type="file"
                      accept="image/png,image/jpeg"
                      className="sr-only"
                      aria-label="Upload logo"
                      onChange={(e) => {
                        const f = e.target.files?.[0];
                        e.target.value = "";
                        if (!f) return;
                        if (f.size > MAX_LOGO)
                          setMsg({
                            ok: false,
                            text: "The logo must be under 300 KB.",
                          });
                        else upload.mutate(f);
                      }}
                    />
                  </label>
                  {logo && (
                    <button
                      className="btn-secondary"
                      onClick={() => removeLogo.mutate()}
                    >
                      Remove
                    </button>
                  )}
                </>
              )}
            </div>
            <p className="mt-1 text-xs text-slate-500">
              PNG or JPEG under 300 KB. It is shrunk to fit. It appears on the
              PDFs and the Report page, not in e-mails.
            </p>
          </div>
        </div>
        <div>
          <span className="label">Preview</span>
          <BrandPreview
            name={name}
            color={color.trim()}
            logo={logo}
            hideCredit={hide}
            fallbackName={partnerName}
          />
        </div>
      </div>
      {msg && (
        <p
          role={msg.ok ? "status" : "alert"}
          className={`mt-3 rounded p-2 text-sm ${msg.ok ? "bg-emerald-50 text-emerald-900" : "bg-red-50 text-red-800"}`}
        >
          {msg.text}
        </p>
      )}
      {canEdit && (
        <button
          className="btn-primary mt-4"
          disabled={colorBad || save.isPending}
          onClick={() => save.mutate()}
        >
          Save branding
        </button>
      )}
    </section>
  );
}

function StaffCard({ canEdit, myId }: { canEdit: boolean; myId?: string }) {
  const qc = useQueryClient();
  const staff = useQuery({
    queryKey: ["partner-staff"],
    queryFn: api.partnerStaff,
  });
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [error, setError] = useState<string | null>(null);
  const refresh = () => {
    setError(null);
    void qc.invalidateQueries({ queryKey: ["partner-staff"] });
    void qc.invalidateQueries({ queryKey: ["partner-activity"] });
  };
  const fail = (e: unknown) =>
    setError(e instanceof Error ? e.message : "Failed");
  const add = useMutation({
    mutationFn: () => api.addPartnerStaff(email.trim(), role),
    onSuccess: () => {
      setEmail("");
      refresh();
    },
    onError: fail,
  });
  const change = useMutation({
    mutationFn: (v: { id: string; role: string }) =>
      api.setPartnerStaffRole(v.id, v.role),
    onSuccess: refresh,
    onError: fail,
  });
  const remove = useMutation({
    mutationFn: (id: string) => api.removePartnerStaff(id),
    onSuccess: refresh,
    onError: fail,
  });

  return (
    <section className="card mb-4 p-4" aria-label="Staff">
      <h2 className="text-base font-semibold">Staff</h2>
      <p className="mt-1 text-sm text-slate-600">
        Staff reach every client at their role here, without being added to each
        one.
      </p>
      {error && (
        <p
          role="alert"
          className="mt-2 rounded bg-red-50 p-2 text-sm text-red-800"
        >
          {error}
        </p>
      )}
      {staff.isLoading ? (
        <Spinner />
      ) : staff.error || !staff.data ? (
        <ErrorBox error={staff.error} />
      ) : (
        <table className="mt-3 w-full text-left text-sm">
          <thead className="text-xs uppercase text-slate-500">
            <tr>
              <th className="py-1">Person</th>
              <th className="py-1">Role</th>
              <th className="py-1" />
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100">
            {staff.data.map((s) => (
              <tr key={s.user_id}>
                <td className="py-2">
                  {s.email ?? s.user_id}
                  {s.user_id === myId && (
                    <span className="ml-2 text-xs text-slate-500">(you)</span>
                  )}
                </td>
                <td className="py-2">
                  {canEdit ? (
                    <select
                      className="input w-auto py-1"
                      aria-label={`Role of ${s.email ?? s.user_id}`}
                      value={s.role}
                      onChange={(e) =>
                        change.mutate({ id: s.user_id, role: e.target.value })
                      }
                    >
                      {ROLES.map((r) => (
                        <option key={r} value={r}>
                          {r}
                        </option>
                      ))}
                    </select>
                  ) : (
                    s.role
                  )}
                </td>
                <td className="py-2 text-right">
                  {canEdit && (
                    <button
                      className="text-sm text-red-700 hover:underline"
                      onClick={() => {
                        if (
                          window.confirm(
                            `Remove ${s.email ?? "this person"} from the partner account?`,
                          )
                        )
                          remove.mutate(s.user_id);
                      }}
                    >
                      Remove
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {canEdit && (
        <form
          className="mt-4 flex flex-wrap items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            if (email.trim()) add.mutate();
          }}
        >
          <div className="min-w-56 flex-1">
            <label htmlFor="staff-email" className="label">
              Add a person by e-mail
            </label>
            <input
              id="staff-email"
              type="email"
              className="input"
              placeholder="name@yourcompany.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
          <div>
            <label htmlFor="staff-role" className="label">
              Role
            </label>
            <select
              id="staff-role"
              className="input"
              value={role}
              onChange={(e) => setRole(e.target.value as Role)}
            >
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </div>
          <button
            className="btn-primary"
            disabled={!email.trim() || add.isPending}
          >
            Add
          </button>
          <p className="basis-full text-xs text-slate-500">
            The person must already have a VRAS account: ask them to sign up
            first. There are no partner invitations.
          </p>
        </form>
      )}
    </section>
  );
}

function ActivityCard() {
  const q = useQuery({
    queryKey: ["partner-activity"],
    queryFn: api.partnerActivity,
  });
  return (
    <section className="card p-4" aria-label="Activity">
      <h2 className="text-base font-semibold">Activity</h2>
      {q.isLoading ? (
        <Spinner />
      ) : q.error || !q.data ? (
        <ErrorBox error={q.error} />
      ) : q.data.length === 0 ? (
        <p className="mt-2 text-sm text-slate-500">Nothing yet.</p>
      ) : (
        <ul className="mt-2 divide-y divide-slate-100 text-sm">
          {q.data.map((e) => (
            <li
              key={e.id}
              className="flex flex-wrap justify-between gap-2 py-1.5"
            >
              <span>
                {ACTION_TEXT[e.action] ?? e.action}
                {typeof e.detail.client === "string" && `: ${e.detail.client}`}
                {typeof e.detail.email === "string" && `: ${e.detail.email}`}
              </span>
              <span className="text-xs text-slate-500">
                {e.actor_email ?? "system"} · {timeAgo(e.created_at)}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

/** Partner settings: branding, staff and activity. Only for staff of an MSP partner account. */
export function Partner() {
  const { me } = useAuth();
  const q = useQuery({
    queryKey: ["partner"],
    queryFn: api.partner,
    enabled: Boolean(me?.partner),
    retry: false,
  });
  const branding = useQuery({
    queryKey: ["partner-branding"],
    queryFn: api.partnerBranding,
    enabled: Boolean(me?.partner),
  });
  if (me && !me.partner) return <Navigate to="/" replace />;
  if (q.isLoading || branding.isLoading) return <Spinner />;
  if (q.error || !q.data)
    return <ErrorBox error={q.error} onRetry={() => void q.refetch()} />;
  if (branding.error || !branding.data)
    return <ErrorBox error={branding.error} />;
  const { partner } = q.data;
  const canEdit = atLeast(partner.role, "admin");

  return (
    <div className="max-w-4xl">
      <PageHeader
        title="Partner settings"
        subtitle={`${partner.name} · you are ${partner.role}`}
        actions={
          <Link to="/clients" className="btn-secondary">
            Back to clients
          </Link>
        }
      />
      <BrandingCard
        initial={branding.data}
        partnerName={partner.name}
        canEdit={canEdit}
      />
      <StaffCard canEdit={canEdit} myId={me?.user_id} />
      <ActivityCard />
    </div>
  );
}
