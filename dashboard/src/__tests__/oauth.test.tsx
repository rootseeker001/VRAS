import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

const signInWithOAuth = vi.fn();
const flags = { google: true, github: true };

vi.mock("../lib/supabase", () => ({
  supabase: {
    auth: {
      signInWithOAuth: (...a: unknown[]) => signInWithOAuth(...a),
      signInWithPassword: vi.fn(),
      signUp: vi.fn(),
    },
  },
}));
vi.mock("../auth/AuthProvider", () => ({
  useAuth: () => ({ session: null, loading: false }),
}));
vi.mock("../lib/config", () => ({
  get OAUTH_GOOGLE() {
    return flags.google;
  },
  get OAUTH_GITHUB() {
    return flags.github;
  },
}));

import { Login } from "../pages/Login";

const show = () =>
  render(
    <MemoryRouter>
      <Login />
    </MemoryRouter>,
  );

beforeEach(() => {
  signInWithOAuth.mockReset();
  flags.google = true;
  flags.github = true;
});

describe("social sign-in", () => {
  it("sends the person to Google and returns to the dashboard", async () => {
    signInWithOAuth.mockResolvedValue({ error: null });
    show();
    fireEvent.click(
      screen.getByRole("button", { name: /continue with google/i }),
    );
    await waitFor(() => expect(signInWithOAuth).toHaveBeenCalledTimes(1));
    expect(signInWithOAuth).toHaveBeenCalledWith({
      provider: "google",
      options: { redirectTo: `${window.location.origin}/app` },
    });
  });

  it("uses the github provider for the GitHub button", async () => {
    signInWithOAuth.mockResolvedValue({ error: null });
    show();
    fireEvent.click(
      screen.getByRole("button", { name: /continue with github/i }),
    );
    await waitFor(() =>
      expect(signInWithOAuth).toHaveBeenCalledWith(
        expect.objectContaining({ provider: "github" }),
      ),
    );
  });

  it("shows the provider error and lets the person try again", async () => {
    signInWithOAuth.mockResolvedValue({
      error: { message: "Unsupported provider: provider is not enabled" },
    });
    show();
    fireEvent.click(
      screen.getByRole("button", { name: /continue with google/i }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(/not enabled/i);
    expect(
      screen.getByRole("button", { name: /continue with google/i }),
    ).toBeEnabled();
  });

  it("hides a button whose provider is not switched on", () => {
    flags.github = false;
    show();
    expect(
      screen.getByRole("button", { name: /continue with google/i }),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /continue with github/i }),
    ).toBeNull();
  });

  it("shows no social section at all when both are off", () => {
    flags.google = false;
    flags.github = false;
    show();
    expect(screen.queryByText(/or use email/i)).toBeNull();
    expect(
      screen.getByRole("button", { name: /^sign in$/i }),
    ).toBeInTheDocument();
  });
});
