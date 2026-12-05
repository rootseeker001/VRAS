import { BillingTab } from "../components/Billing";
import { PageHeader } from "../components/ui";
import { useAuth } from "../auth/AuthProvider";

export function Subscription() {
  const { org } = useAuth();
  return (
    <div className="max-w-4xl">
      <PageHeader title="Subscription" subtitle={org?.name} />
      <BillingTab />
    </div>
  );
}
