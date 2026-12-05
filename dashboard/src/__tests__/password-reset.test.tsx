import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

const resetPasswordForEmail = vi.fn();
const updateUser = vi.fn();
let mockSession: unknown = null;

vi.mock("../lib/supabase", () => ({
  supabase: {
    auth: {
      resetPasswordForEmail: (...a: unknown[]) => resetPasswordForEmail(...a),
      updateUser: (...a: unknown[]) => updateUser(...a),
    },
  },
}));
vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ session: mockSession, loading: false }),
}));

import { ForgotPassword } from "../pages/ForgotPassword";
import { passwordProblem, ResetPassword } from "../pages/ResetPassword";

const wrap = (ui: React.ReactNode) => render(<MemoryRouter>{ui}</MemoryRouter>);

beforeEach(() => {
  resetPasswordForEmail.mockReset();
  updateUser.mockReset();
  mockSession = null;
});

describe("passwordProblem", () => {
  it("rejects short and mismatched passwords", () => {
    expect(passwordProblem("short", "short")).toMatch(/at least 8/i);
    expect(passwordProblem("longenough1", "different1")).toMatch(
      /do not match/i,
    );
    expect(passwordProblem("longenough1", "longenough1")).toBeNull();
  });
});

describe("ForgotPassword", () => {
  it("asks Supabase for a link that returns to /reset-password and shows a neutral message", async () => {
    resetPasswordForEmail.mockResolvedValue({ error: null });
    wrap(<ForgotPassword />);
    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: " nadia@example.com " },
    });
    fireEvent.click(screen.getByRole("button", { name: /send reset link/i }));
    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent(
        /if an account exists/i,
      ),
    );
    expect(resetPasswordForEmail).toHaveBeenCalledWith("nadia@example.com", {
      redirectTo: `${window.location.origin}/reset-password`,
    });
  });

  it("shows real failures such as rate limits", async () => {
    resetPasswordForEmail.mockResolvedValue({
      error: { message: "email rate limit exceeded" },
    });
    wrap(<ForgotPassword />);
    fireEvent.change(screen.getByLabelText("Email"), {
      target: { value: "a@b.co" },
    });
    fireEvent.click(screen.getByRole("button", { name: /send reset link/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "email rate limit exceeded",
    );
  });
});

describe("ResetPassword", () => {
  it("tells people with no valid link to request a new one", () => {
    wrap(<ResetPassword />);
    expect(
      screen.getByText(/link expired or already used/i),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("link", { name: /send me a new link/i }),
    ).toHaveAttribute("href", "/forgot-password");
  });

  it("does not call Supabase when the passwords differ", async () => {
    mockSession = { user: { id: "u" } };
    wrap(<ResetPassword />);
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "longenough1" },
    });
    fireEvent.change(screen.getByLabelText("Repeat new password"), {
      target: { value: "longenough2" },
    });
    fireEvent.click(screen.getByRole("button", { name: /update password/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/do not match/i);
    expect(updateUser).not.toHaveBeenCalled();
  });

  it("updates the password when both entries match", async () => {
    mockSession = { user: { id: "u" } };
    updateUser.mockResolvedValue({ error: null });
    wrap(<ResetPassword />);
    fireEvent.change(screen.getByLabelText("New password"), {
      target: { value: "longenough1" },
    });
    fireEvent.change(screen.getByLabelText("Repeat new password"), {
      target: { value: "longenough1" },
    });
    fireEvent.click(screen.getByRole("button", { name: /update password/i }));
    await waitFor(() =>
      expect(screen.getByRole("status")).toHaveTextContent(/password updated/i),
    );
    expect(updateUser).toHaveBeenCalledWith({ password: "longenough1" });
  });
});
