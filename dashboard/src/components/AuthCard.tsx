import type { ReactNode } from "react";

/** The centred card used by the sign-in, forgot-password and reset-password screens. */
export function AuthCard({
  title,
  children,
}: {
  title?: string;
  children: ReactNode;
}) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-slate-900 p-4">
      <div className="card w-full max-w-sm p-6">
        <div className="mb-5 flex items-center gap-2">
          <img src="/favicon.svg" alt="" className="h-8 w-8" />
          <div>
            <h1 className="text-xl font-semibold leading-tight">VRAS</h1>
            <p className="text-xs text-slate-500">
              Vulnerability Risk Assessment
            </p>
          </div>
        </div>
        {title && <h2 className="mb-3 text-base font-semibold">{title}</h2>}
        {children}
      </div>
    </div>
  );
}
