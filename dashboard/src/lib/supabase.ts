import { createClient } from "@supabase/supabase-js";
import { SUPABASE_KEY, SUPABASE_URL } from "./config";

// Placeholder values keep the module importable when the env is missing; the app
// shows a configuration error screen instead of crashing (see App.tsx).
export const supabase = createClient(
  SUPABASE_URL || "http://invalid.local",
  SUPABASE_KEY || "missing",
  {
    auth: { persistSession: true, autoRefreshToken: true },
  },
);
