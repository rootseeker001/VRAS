/** Build-time settings. All values are public (they ship in the browser bundle). */
export const API_URL: string = (
  import.meta.env.VITE_API_URL ?? "http://localhost:8000/api/v1"
).replace(/\/$/, "");
export const SUPABASE_URL: string = import.meta.env.VITE_SUPABASE_URL ?? "";
export const SUPABASE_KEY: string =
  import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY ?? "";
export const CONFIG_OK = Boolean(SUPABASE_URL && SUPABASE_KEY);

/** Where the agent installer is published (GitHub Releases of this project). Must match the repo in agent/windows/install.ps1. */
export const AGENT_RELEASE_URL: string = (
  import.meta.env.VITE_AGENT_RELEASE_URL ??
  "https://github.com/rootseeker001/VRAS/releases/latest/download"
).replace(/\/$/, "");

/** Optional public contact address shown on plan, terms and privacy pages. */
export const CONTACT_EMAIL: string = import.meta.env.VITE_CONTACT_EMAIL ?? "";

/** Social sign-in buttons. Set to "true" only after the provider is enabled in Supabase, so no broken button is ever shown. */
export const OAUTH_GOOGLE: boolean =
  import.meta.env.VITE_OAUTH_GOOGLE === "true";
export const OAUTH_GITHUB: boolean =
  import.meta.env.VITE_OAUTH_GITHUB === "true";
