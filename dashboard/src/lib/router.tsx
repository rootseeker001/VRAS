import {
  createContext,
  useCallback,
  useContext,
  type ComponentProps,
  type ReactNode,
} from "react";
import {
  Link as RouterLink,
  NavLink as RouterNavLink,
  Navigate as RouterNavigate,
  useNavigate as useRouterNavigate,
  type NavigateOptions,
  type To,
} from "react-router-dom";

/**
 * The product lives under /app (signed in) and /demo (sample data), but every page was written with links
 * like "/risks". These wrappers add the current prefix, so the pages keep working unchanged. Outside the
 * product (landing page, login) the prefix is empty and nothing is rewritten.
 */
const BaseContext = createContext("");

/** Pages that are public and never move under /app or /demo. */
const PUBLIC_PATHS = [
  "/login",
  "/signup",
  "/forgot-password",
  "/reset-password",
  "/terms",
  "/privacy",
  "/verify-evidence",
  "/demo",
  "/app",
];

/** The top-level paths the product used before the /app move. Old e-mailed links still work through these. */
export const LEGACY_PRODUCT_PATHS = [
  "risks",
  "actions",
  "groups",
  "jobs",
  "maintenance",
  "catalog",
  "scripts",
  "policies",
  "software",
  "packages",
  "configuration",
  "machines",
  "alerts",
  "saved-reports",
  "clients",
  "partner",
  "help",
  "settings",
  "report",
  "compliance",
  "insurer",
  "subscription",
  "billing",
  "admin",
];

function isPublicPath(path: string): boolean {
  return PUBLIC_PATHS.some(
    (p) =>
      path === p ||
      path.startsWith(`${p}/`) ||
      path.startsWith(`${p}?`) ||
      path.startsWith(`${p}#`),
  );
}

/** Adds the product prefix to an absolute in-product path. Relative paths and public pages are left alone. */
export function withBase(base: string, to: To): To {
  if (!base) return to;
  if (typeof to === "string") {
    if (!to.startsWith("/") || isPublicPath(to)) return to;
    return to === "/" ? base : `${base}${to}`;
  }
  const p = to.pathname;
  if (p && p.startsWith("/") && !isPublicPath(p)) {
    return { ...to, pathname: p === "/" ? base : `${base}${p}` };
  }
  return to;
}

export function RouteBase({
  base,
  children,
}: {
  base: string;
  children: ReactNode;
}) {
  return <BaseContext.Provider value={base}>{children}</BaseContext.Provider>;
}

/** "/app", "/demo", or "" outside the product. */
export function useRouteBase(): string {
  return useContext(BaseContext);
}

export function useIsDemo(): boolean {
  return useContext(BaseContext) === "/demo";
}

export function Link({ to, ...rest }: ComponentProps<typeof RouterLink>) {
  const base = useRouteBase();
  return <RouterLink to={withBase(base, to)} {...rest} />;
}

export function NavLink({ to, ...rest }: ComponentProps<typeof RouterNavLink>) {
  const base = useRouteBase();
  return <RouterNavLink to={withBase(base, to)} {...rest} />;
}

export function Navigate({
  to,
  ...rest
}: ComponentProps<typeof RouterNavigate>) {
  const base = useRouteBase();
  return <RouterNavigate to={withBase(base, to)} {...rest} />;
}

export function useNavigate() {
  const navigate = useRouterNavigate();
  const base = useRouteBase();
  return useCallback(
    (to: To | number, options?: NavigateOptions) => {
      if (typeof to === "number") navigate(to);
      else if (options) navigate(withBase(base, to), options);
      else navigate(withBase(base, to));
    },
    [navigate, base],
  );
}
