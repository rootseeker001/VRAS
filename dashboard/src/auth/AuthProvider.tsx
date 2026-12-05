import { useQuery, useQueryClient } from "@tanstack/react-query";
import type { Session } from "@supabase/supabase-js";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { api, setApiOrg } from "../lib/api";
import { supabase } from "../lib/supabase";
import type { Me, Org } from "../lib/types";

interface AuthState {
  session: Session | null;
  loading: boolean; // initial session restore
  me: Me | undefined;
  meLoading: boolean;
  meError: Error | null;
  org: Org | undefined;
  selectOrg: (id: string) => void;
  refreshMe: () => Promise<void>;
  signOut: () => Promise<void>;
}

const Ctx = createContext<AuthState | null>(null);
const ORG_KEY = "vras.org";

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const [session, setSession] = useState<Session | null>(null);
  const [loading, setLoading] = useState(true);
  const [orgId, setOrgId] = useState<string | null>(() => {
    try {
      return localStorage.getItem(ORG_KEY);
    } catch {
      return null;
    }
  });

  useEffect(() => {
    supabase.auth.getSession().then(({ data }) => {
      setSession(data.session);
      setLoading(false);
    });
    const { data: sub } = supabase.auth.onAuthStateChange((_event, s) => {
      setSession(s);
      if (!s) qc.clear(); // never show one user's cached data to the next
    });
    return () => sub.subscription.unsubscribe();
  }, [qc]);

  const userId = session?.user.id;
  const meQuery = useQuery({
    queryKey: ["me", userId],
    queryFn: api.me,
    enabled: Boolean(userId),
    retry: 1,
  });

  const me = meQuery.data;
  const org = useMemo(() => {
    if (!me || me.orgs.length === 0) return undefined;
    return me.orgs.find((o) => o.id === orgId) ?? me.orgs[0];
  }, [me, orgId]);

  // Keep the API client in step with the selected org *before* children fetch.
  setApiOrg(org?.id ?? null);

  const selectOrg = useCallback(
    (id: string) => {
      setOrgId(id);
      try {
        localStorage.setItem(ORG_KEY, id);
      } catch {
        /* storage unavailable: selection just won't persist */
      }
      qc.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" });
    },
    [qc],
  );

  const refreshMe = useCallback(async () => {
    await qc.invalidateQueries({ queryKey: ["me"] });
  }, [qc]);

  const signOut = useCallback(async () => {
    await supabase.auth.signOut();
    qc.clear();
  }, [qc]);

  const value: AuthState = {
    session,
    loading,
    me,
    meLoading: meQuery.isLoading,
    meError: meQuery.error as Error | null,
    org,
    selectOrg,
    refreshMe,
    signOut,
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth must be used inside <AuthProvider>");
  return v;
}
