import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type {
  TicketDestination,
  TicketDestinations as TicketDestinationsData,
  TicketResult,
} from "../lib/types";

let role = "analyst";
let data: TicketDestinationsData;
const dest = (over: Partial<TicketDestination> = {}): TicketDestination => ({
  id: "d1",
  name: "Security board",
  kind: "github_link",
  target_label: "acme/security-tasks",
  created_at: new Date().toISOString(),
  last_used_at: null,
  last_ok_at: null,
  last_error: null,
  ...over,
});
const result = (over: Partial<TicketResult> = {}): TicketResult => ({
  ok: true,
  detail: "ok",
  open_url: null,
  ticket_url: null,
  ticket_ref: null,
  ...over,
});
const ticketText = vi.fn(async (...args: unknown[]) => {
  void args;
  return { title: "T [HIGH]", body: "Body **x**", email_body: "Short body" };
});
const createTicket = vi.fn(
  async (...args: unknown[]): Promise<TicketResult> => {
    void args;
    return result();
  },
);
const createDestination = vi.fn(async (...args: unknown[]) => {
  void args;
  return dest({ id: "d2" });
});
const deleteDestination = vi.fn(async (...args: unknown[]) => {
  void args;
});
const copyText = vi.fn(async (...args: unknown[]) => {
  void args;
  return true;
});

vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ org: { id: "o1", name: "Acme", role } }),
}));
vi.mock("../lib/clipboard", () => ({
  copyText: (...a: unknown[]) => copyText(...a),
}));
vi.mock("../lib/api", () => ({
  api: {
    ticketDestinations: vi.fn(async () => data),
    ticketText: (...a: unknown[]) => ticketText(...a),
    createTicket: (...a: unknown[]) => createTicket(...a),
    createTicketDestination: (...a: unknown[]) => createDestination(...a),
    deleteTicketDestination: (...a: unknown[]) => deleteDestination(...a),
  },
}));

import { TicketDestinations } from "../components/TicketDestinations";
import { TicketMenu, mailtoHref } from "../components/TicketMenu";

function wrap(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  role = "analyst";
  data = { destinations: [dest()], tokens_available: true };
  vi.restoreAllMocks();
});

describe("Create ticket menu", () => {
  it("copies the ticket text for anyone, including viewers", async () => {
    role = "viewer";
    wrap(<TicketMenu actionKey="abc" groupId="g1" />);
    fireEvent.click(screen.getByRole("button", { name: "Copy as text" }));
    await waitFor(() => expect(copyText).toHaveBeenCalled());
    expect(ticketText).toHaveBeenCalledWith("abc", "g1");
    expect(copyText.mock.calls[0][0]).toBe("T [HIGH]\n\nBody **x**");
    expect(await screen.findByText(/Ticket text copied/)).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /Send to/ }),
    ).not.toBeInTheDocument();
    expect(
      screen.getByText(/Analysts and admins can send/),
    ).toBeInTheDocument();
  });

  it("builds a mailto link from the short text", () => {
    expect(mailtoHref({ title: "A & B", email_body: "line 1\nline 2" })).toBe(
      "mailto:?subject=A%20%26%20B&body=line%201%0Aline%202",
    );
  });

  it("opens GitHub's pre-filled page for a link destination", async () => {
    const open = vi.spyOn(window, "open").mockReturnValue({} as Window);
    createTicket.mockResolvedValueOnce(
      result({ open_url: "https://github.com/acme/x/issues/new?title=t" }),
    );
    wrap(<TicketMenu actionKey="abc" />);
    fireEvent.click(
      await screen.findByRole("button", { name: "Send to Security board" }),
    );
    await waitFor(() => expect(open).toHaveBeenCalled());
    expect(createTicket).toHaveBeenCalledWith("abc", "d1", undefined);
    expect(open.mock.calls[0][0]).toBe(
      "https://github.com/acme/x/issues/new?title=t",
    );
    expect(
      await screen.findByText(/GitHub opened in a new tab/),
    ).toBeInTheDocument();
  });

  it("falls back to a link when the browser blocks the new tab", async () => {
    vi.spyOn(window, "open").mockReturnValue(null);
    createTicket.mockResolvedValueOnce(
      result({ open_url: "https://github.com/acme/x/issues/new?title=t" }),
    );
    wrap(<TicketMenu actionKey="abc" />);
    fireEvent.click(
      await screen.findByRole("button", { name: "Send to Security board" }),
    );
    expect(await screen.findByText(/blocked the new tab/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open it" })).toHaveAttribute(
      "href",
      "https://github.com/acme/x/issues/new?title=t",
    );
  });

  it("shows the new ticket's reference and address after a direct hand-off", async () => {
    data = {
      destinations: [dest({ id: "d3", name: "Jira SEC", kind: "jira_api" })],
      tokens_available: true,
    };
    createTicket.mockResolvedValueOnce(
      result({
        ticket_ref: "SEC-45",
        ticket_url: "https://acme.atlassian.net/browse/SEC-45",
      }),
    );
    wrap(<TicketMenu actionKey="abc" />);
    fireEvent.click(
      await screen.findByRole("button", { name: "Send to Jira SEC" }),
    );
    expect(
      await screen.findByText(/Ticket SEC-45 created in Jira SEC/),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open it" })).toHaveAttribute(
      "href",
      "https://acme.atlassian.net/browse/SEC-45",
    );
  });

  it("says plainly when the destination refused the ticket", async () => {
    createTicket.mockResolvedValueOnce(
      result({ ok: false, detail: "GitHub did not accept the token." }),
    );
    wrap(<TicketMenu actionKey="abc" />);
    fireEvent.click(
      await screen.findByRole("button", { name: "Send to Security board" }),
    );
    expect(
      await screen.findByText(
        "Security board: GitHub did not accept the token.",
      ),
    ).toBeInTheDocument();
  });

  it("points an analyst to Alerts when no destination exists", async () => {
    data = { destinations: [], tokens_available: true };
    wrap(<TicketMenu actionKey="abc" />);
    expect(
      await screen.findByText(/an admin can add a destination/),
    ).toBeInTheDocument();
  });
});

describe("Ticket destinations settings", () => {
  it("adds a GitHub link destination with only a name and a repository", async () => {
    role = "admin";
    wrap(<TicketDestinations />);
    await screen.findByText("Security board");
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: " Board 2 " },
    });
    fireEvent.change(screen.getByLabelText("GitHub repository"), {
      target: { value: " acme/other " },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add destination" }));
    await waitFor(() => expect(createDestination).toHaveBeenCalled());
    expect(createDestination.mock.calls[0][0]).toEqual({
      name: "Board 2",
      kind: "github_link",
      repo: "acme/other",
    });
  });

  it("asks for the Jira details and keeps the token in a password field", async () => {
    role = "admin";
    wrap(<TicketDestinations />);
    await screen.findByText("Security board");
    fireEvent.change(screen.getByLabelText("Type"), {
      target: { value: "jira_api" },
    });
    const token = screen.getByLabelText("Jira API token");
    expect(token).toHaveAttribute("type", "password");
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "J" } });
    fireEvent.change(screen.getByLabelText("Jira address"), {
      target: { value: "acme.atlassian.net" },
    });
    fireEvent.change(screen.getByLabelText("Project key"), {
      target: { value: "SEC" },
    });
    fireEvent.change(screen.getByLabelText("Account e-mail"), {
      target: { value: "a@acme.com" },
    });
    fireEvent.change(token, { target: { value: "tok" } });
    fireEvent.click(screen.getByRole("button", { name: "Add destination" }));
    await waitFor(() => expect(createDestination).toHaveBeenCalled());
    expect(createDestination.mock.calls[0][0]).toEqual({
      name: "J",
      kind: "jira_api",
      site: "acme.atlassian.net",
      project_key: "SEC",
      issue_type: "Task",
      email: "a@acme.com",
      token: "tok",
    });
  });

  it("explains and blocks token destinations until the server has a key", async () => {
    role = "admin";
    data = { destinations: [], tokens_available: false };
    wrap(<TicketDestinations />);
    await screen.findByText("No ticket destinations yet");
    fireEvent.change(screen.getByLabelText("Type"), {
      target: { value: "github_api" },
    });
    expect(screen.getByText(/no SECRETS_KEY yet/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "g" } });
    fireEvent.change(screen.getByLabelText("GitHub repository"), {
      target: { value: "a/b" },
    });
    fireEvent.change(screen.getByLabelText("GitHub token"), {
      target: { value: "t" },
    });
    expect(
      screen.getByRole("button", { name: "Add destination" }),
    ).toBeDisabled();
  });

  it("shows destinations to everyone but the form and delete only to admins", async () => {
    role = "analyst";
    wrap(<TicketDestinations />);
    expect(await screen.findByText("Security board")).toBeInTheDocument();
    expect(screen.getByText("acme/security-tasks")).toBeInTheDocument();
    expect(screen.queryByLabelText("Name")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "Delete" }),
    ).not.toBeInTheDocument();
  });

  it("deletes after a confirmation", async () => {
    role = "admin";
    vi.spyOn(window, "confirm").mockReturnValue(true);
    wrap(<TicketDestinations />);
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    await waitFor(() => expect(deleteDestination).toHaveBeenCalled());
    expect(deleteDestination.mock.calls[0][0]).toBe("d1");
  });

  it("shows the last failure of a destination", async () => {
    data = {
      destinations: [dest({ last_error: "GitHub refused: no permission" })],
      tokens_available: true,
    };
    wrap(<TicketDestinations />);
    expect(
      await screen.findByText(/Last attempt failed: GitHub refused/),
    ).toBeInTheDocument();
  });
});
