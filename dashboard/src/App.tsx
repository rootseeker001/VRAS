import { Route, Routes, useLocation } from "react-router-dom";
import { useEffect, useState } from "react";
import { DemoAuthProvider, useAuth } from "./auth/AuthProvider";
import { MfaChallenge } from "./components/Mfa";
import { supabase } from "./lib/supabase";
import { Admin } from "./pages/Admin";
import { Privacy, Terms } from "./pages/Legal";
import { Report } from "./pages/Report";
import { Settings } from "./pages/Settings";
import { Subscription } from "./pages/Subscription";
import { Layout } from "./components/Layout";
import { ErrorBox, Spinner } from "./components/ui";
import { CONFIG_OK } from "./lib/config";
import {
  LEGACY_PRODUCT_PATHS,
  Navigate,
  RouteBase,
  useRouteBase,
} from "./lib/router";
import { Landing } from "./pages/Landing";
import { Alerts } from "./pages/Alerts";
import { Clients } from "./pages/Clients";
import { Partner } from "./pages/Partner";
import { ForgotPassword } from "./pages/ForgotPassword";
import { Help } from "./pages/Help";
import { Login } from "./pages/Login";
import { Actions } from "./pages/Actions";
import { Groups } from "./pages/Groups";
import { Jobs } from "./pages/Jobs";
import { Catalog } from "./pages/Catalog";
import { Scripts } from "./pages/Scripts";
import { Maintenance } from "./pages/Maintenance";
import { Policies } from "./pages/Policies";
import { Machines } from "./pages/Machines";
import { Compliance } from "./pages/Compliance";
import { InsurerPack } from "./pages/InsurerPack";
import { VerifyEvidence } from "./pages/VerifyEvidence";
import { Configuration } from "./pages/Configuration";
import { Packages } from "./pages/Packages";
import { Software } from "./pages/Software";
import { Onboarding } from "./pages/Onboarding";
import { Overview } from "./pages/Overview";
import { ResetPassword } from "./pages/ResetPassword";
import { Risks } from "./pages/Risks";
import { SavedReports } from "./pages/SavedReports";

const LANDED_KEY = "vras.landed";

function Gate() {
  const { session, loading, me, meLoading, meError, org, refreshMe, signOut } =
    useAuth();
  const location = useLocation();
  const base = useRouteBase();
  // Staff of an MSP partner land on the all-clients page once per browser session.
  const [landed, setLanded] = useState(() => {
    try {
      return sessionStorage.getItem(LANDED_KEY) === "1";
    } catch {
      return false;
    }
  });
  // "checking" until we know whether this password-only sign-in still needs a two-factor code.
  const [mfa, setMfa] = useState<"checking" | "needed" | "ok">("checking");
  const userId = session?.user.id;
  useEffect(() => {
    if (!userId) return;
    let live = true;
    void supabase.auth.mfa.getAuthenticatorAssuranceLevel().then(({ data }) => {
      if (live)
        setMfa(
          data && data.nextLevel === "aal2" && data.currentLevel !== "aal2"
            ? "needed"
            : "ok",
        );
    });
    return () => {
      live = false;
    };
  }, [userId]);
  if (loading) return <Spinner />;
  if (!session) {
    // Signed out: go to the login page and come back here afterwards.
    return (
      <Navigate
        to="/login"
        replace
        state={{ from: `${location.pathname}${location.search}` }}
      />
    );
  }
  if (mfa === "checking") return <Spinner />;
  if (mfa === "needed") {
    return (
      <MfaChallenge
        onDone={() => {
          setMfa("ok");
          void refreshMe();
        }}
        onCancel={() => void signOut()}
      />
    );
  }
  if (meLoading) return <Spinner label="Loading your account…" />;
  if (meError) {
    return (
      <div className="mx-auto mt-20 max-w-md p-4">
        <ErrorBox error={meError} onRetry={() => void refreshMe()} />
      </div>
    );
  }
  if (me?.partner) {
    const onPartnerPage =
      location.pathname === `${base}/clients` ||
      location.pathname === `${base}/partner`;
    // A partner with no client yet has no organization to show: only the partner pages and Help work.
    if (!org && !onPartnerPage && location.pathname !== `${base}/help`)
      return <Navigate to="/clients" replace />;
    if (
      !landed &&
      (location.pathname === base || location.pathname === `${base}/`)
    ) {
      try {
        sessionStorage.setItem(LANDED_KEY, "1");
      } catch {
        /* private mode: the redirect just repeats */
      }
      setLanded(true);
      return <Navigate to="/clients" replace />;
    }
  } else if (me && !org) {
    return <Onboarding />;
  }
  return <Layout />;
}

/** Old addresses (from e-mails, webhooks and bookmarks) such as /risks keep working: they move to /app/risks. */
function Fallback() {
  const { pathname, search, hash } = useLocation();
  const first = pathname.split("/")[1] ?? "";
  if (LEGACY_PRODUCT_PATHS.includes(first))
    return <Navigate to={`/app${pathname}${search}${hash}`} replace />;
  return <Navigate to="/" replace />;
}

/** Every page of the real product. They live under /app. */
const productRoutes = (
  <>
    <Route index element={<Overview />} />
    <Route path="risks" element={<Risks />} />
    <Route path="actions" element={<Actions />} />
    <Route path="groups" element={<Groups />} />
    <Route path="jobs" element={<Jobs />} />
    <Route path="maintenance" element={<Maintenance />} />
    <Route path="catalog" element={<Catalog />} />
    <Route path="scripts" element={<Scripts />} />
    <Route path="policies" element={<Policies />} />
    <Route path="software" element={<Software />} />
    <Route path="packages" element={<Packages />} />
    <Route path="configuration" element={<Configuration />} />
    <Route path="machines" element={<Machines />} />
    <Route path="alerts" element={<Alerts />} />
    <Route path="saved-reports" element={<SavedReports />} />
    <Route path="clients" element={<Clients />} />
    <Route path="partner" element={<Partner />} />
    <Route path="help" element={<Help />} />
    <Route path="settings" element={<Settings />} />
    <Route path="report" element={<Report />} />
    <Route path="compliance" element={<Compliance />} />
    <Route path="insurer" element={<InsurerPack />} />
    <Route path="subscription" element={<Subscription />} />
    <Route path="billing" element={<Navigate to="/subscription" replace />} />
    <Route path="admin" element={<Admin />} />
  </>
);

/** The public demo: the same pages, six of them, running on sample data with no sign-in and no changes possible. */
function DemoShell() {
  return (
    <DemoAuthProvider>
      <RouteBase base="/demo">
        <Layout />
      </RouteBase>
    </DemoAuthProvider>
  );
}

function AppShell() {
  return (
    <RouteBase base="/app">
      <Gate />
    </RouteBase>
  );
}

export default function App() {
  if (!CONFIG_OK) {
    return (
      <div className="mx-auto mt-20 max-w-lg p-4">
        <ErrorBox
          error={
            new Error(
              "This build is missing VITE_SUPABASE_URL or VITE_SUPABASE_PUBLISHABLE_KEY. See dashboard/.env.example.",
            )
          }
        />
      </div>
    );
  }
  return (
    <Routes>
      <Route path="/" element={<Landing />} />
      <Route path="/login" element={<Login />} />
      <Route path="/signup" element={<Login initialMode="up" />} />
      <Route path="/terms" element={<Terms />} />
      <Route path="/privacy" element={<Privacy />} />
      <Route path="/verify-evidence" element={<VerifyEvidence />} />
      <Route path="/forgot-password" element={<ForgotPassword />} />
      <Route path="/reset-password" element={<ResetPassword />} />
      <Route path="/demo" element={<DemoShell />}>
        <Route index element={<Overview />} />
        <Route path="risks" element={<Risks />} />
        <Route path="actions" element={<Actions />} />
        <Route path="machines" element={<Machines />} />
        <Route path="compliance" element={<Compliance />} />
        <Route path="insurer" element={<InsurerPack />} />
        <Route path="*" element={<Navigate to="/demo" replace />} />
      </Route>
      <Route path="/app" element={<AppShell />}>
        {productRoutes}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
      <Route path="*" element={<Fallback />} />
    </Routes>
  );
}
