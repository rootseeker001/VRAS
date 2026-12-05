import { Navigate, Route, Routes } from "react-router-dom";
import { useAuth } from "./auth/AuthProvider";
import { Layout } from "./components/Layout";
import { ErrorBox, Spinner } from "./components/ui";
import { CONFIG_OK } from "./lib/config";
import { Alerts } from "./pages/Alerts";
import { ForgotPassword } from "./pages/ForgotPassword";
import { Help } from "./pages/Help";
import { Login } from "./pages/Login";
import { Machines } from "./pages/Machines";
import { Onboarding } from "./pages/Onboarding";
import { Overview } from "./pages/Overview";
import { ResetPassword } from "./pages/ResetPassword";
import { Risks } from "./pages/Risks";

function Gate() {
  const { session, loading, me, meLoading, meError, org, refreshMe } = useAuth();
  if (loading) return <Spinner />;
  if (!session) return <Navigate to="/login" replace />;
  if (meLoading) return <Spinner label="Loading your account…" />;
  if (meError) {
    return (
      <div className="mx-auto mt-20 max-w-md p-4">
        <ErrorBox error={meError} onRetry={() => void refreshMe()} />
      </div>
    );
  }
  if (me && !org) return <Onboarding />;
  return <Layout />;
}

export default function App() {
  if (!CONFIG_OK) {
    return (
      <div className="mx-auto mt-20 max-w-lg p-4">
        <ErrorBox error={new Error("This build is missing VITE_SUPABASE_URL or VITE_SUPABASE_PUBLISHABLE_KEY. See dashboard/.env.example.")} />
      </div>
    );
  }
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/forgot-password" element={<ForgotPassword />} />
      <Route path="/reset-password" element={<ResetPassword />} />
      <Route element={<Gate />}>
        <Route index element={<Overview />} />
        <Route path="risks" element={<Risks />} />
        <Route path="machines" element={<Machines />} />
        <Route path="alerts" element={<Alerts />} />
        <Route path="help" element={<Help />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
