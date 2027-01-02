/**
 * The /demo "server": answers the dashboard's API calls from sample data, in the browser. Nothing here reaches the
 * real API or database, and every change (anything but a read) is refused with a plain message. It is loaded only when
 * someone opens /demo, so people using a real account never download it.
 */
import type { CompliancePack, InsurerPackView } from "../types";
import * as data from "./data";
import packsJson from "./packs.json";

export interface DemoReply {
  status: number;
  code?: string;
  message?: string;
  body?: unknown;
}

type PackSet = Record<string, unknown>;
const PACKS = packsJson as unknown as Record<string, PackSet>;

const READ_ONLY =
  "This is a read-only demo with sample data, so nothing was changed. Create a free account to do this with your own machines.";

const ok = (body: unknown): DemoReply => ({ status: 200, body });
const missing = (
  message = "This part of VRAS is not included in the demo.",
): DemoReply => ({
  status: 404,
  code: "DEMO_NOT_INCLUDED",
  message,
});

export const DEMO_DOWNLOAD_MESSAGE =
  "Downloads are switched off in the demo. Create a free account to download reports for your own machines.";

function scopeKey(groupId: string | null): string {
  return groupId && PACKS[groupId] ? groupId : "org";
}

function stamped<T extends { generated_at: string; period_days: number }>(
  pack: T,
  days: number,
): T {
  return { ...pack, generated_at: new Date().toISOString(), period_days: days };
}

export function demoHandle(method: string, rawPath: string): DemoReply {
  const url = new URL(rawPath, "http://demo.invalid");
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const q = url.searchParams;

  if (method !== "GET") {
    if (method === "POST" && path === "/jobs") {
      return {
        status: 403,
        code: "DEMO_READ_ONLY",
        message:
          "In a real account this asks an admin to approve the update, then installs it on the machine. The demo is read-only, so nothing was sent.",
      };
    }
    return { status: 403, code: "DEMO_READ_ONLY", message: READ_ONLY };
  }

  if (path === "/me") return ok(data.DEMO_ME);
  if (path === "/dashboard/summary")
    return ok(data.summary(q.get("group_id") ?? undefined));
  if (path === "/risks") {
    return ok(
      data.risks({
        severity: q.get("severity"),
        status: q.get("status"),
        agent_id: q.get("agent_id"),
        group_id: q.get("group_id"),
        os: q.get("os"),
        search: q.get("search"),
        page: q.get("page") ? Number(q.get("page")) : undefined,
        page_size: q.get("page_size") ? Number(q.get("page_size")) : undefined,
      }),
    );
  }
  if (path === "/actions") {
    return ok(
      data.actions(
        q.get("limit") ? Number(q.get("limit")) : undefined,
        q.get("group_id") ?? undefined,
      ),
    );
  }
  const guide = /^\/actions\/([^/]+)\/guide$/.exec(path);
  if (guide) {
    const g = data.actionGuide(decodeURIComponent(guide[1]));
    return g ? ok(g) : missing("No guide for that action.");
  }
  if (path === "/machines") return ok(data.machines());
  const machine = /^\/machines\/([^/]+)\/(hardware|updates)$/.exec(path);
  if (machine) {
    return ok(
      machine[2] === "hardware"
        ? data.hardware(machine[1])
        : data.machineUpdates(machine[1]),
    );
  }
  if (path === "/jobs") return ok(data.jobs(q.get("agent_id") ?? undefined));
  if (/^\/maintenance\/machines\/[^/]+$/.test(path)) {
    return ok({
      restricted: false,
      open_now: true,
      opens_at: null,
      closes_at: null,
      windows: [],
    });
  }
  if (path === "/groups") return ok(data.groups());
  if (path === "/exploit-watch") return ok(data.exploitWatch());
  if (path === "/tickets/destinations")
    return ok({ destinations: [], tokens_available: false });

  const comp = /^\/compliance\/([a-z0-9_]+)$/.exec(path);
  if (comp) {
    const set = PACKS[scopeKey(q.get("group_id"))];
    const pack = set[comp[1]] as CompliancePack | undefined;
    if (!pack) return missing("Unknown framework.");
    return ok(stamped(pack, Number(q.get("days") ?? 90)));
  }
  if (path === "/insurer-pack") {
    const base = PACKS[scopeKey(q.get("group_id"))]
      .insurer as InsurerPackView["pack"];
    const days = Number(q.get("days") ?? 90);
    const view: InsurerPackView = {
      pack: {
        ...stamped(base, days),
        valid_until: new Date(Date.now() + 30 * 86_400_000)
          .toISOString()
          .slice(0, 10),
      },
      signing_configured: true,
      key_id: "demo-sample-key",
    };
    return ok(view);
  }
  return missing();
}
