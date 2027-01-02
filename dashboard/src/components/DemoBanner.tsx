import { Link } from "../lib/router";

/** Shown at the top of every page of the public demo, so nobody mistakes sample data for a real account. */
export function DemoBanner() {
  return (
    <div
      role="status"
      className="sticky top-0 z-20 -mx-4 -mt-4 mb-4 border-b border-sky-200 bg-sky-50/95 px-4 py-2 text-sm text-sky-900 backdrop-blur md:-mx-8 md:-mt-8 md:mb-6 md:px-8 print:hidden"
    >
      You are viewing a live interactive demo with sample data —{" "}
      <Link
        to="/signup"
        className="font-semibold underline decoration-sky-400 underline-offset-2 hover:text-sky-700"
      >
        Create a Free Account to Add Your Machines
      </Link>
    </div>
  );
}
