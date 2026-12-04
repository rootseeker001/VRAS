/** Build-time settings. All values are public (they ship in the browser bundle). */
export const API_URL: string = (import.meta.env.VITE_API_URL ?? "http://localhost:8000/api/v1").replace(/\/$/, "");
export const SUPABASE_URL: string = import.meta.env.VITE_SUPABASE_URL ?? "";
export const SUPABASE_KEY: string = import.meta.env.VITE_SUPABASE_PUBLISHABLE_KEY ?? "";
export const CONFIG_OK = Boolean(SUPABASE_URL && SUPABASE_KEY);
