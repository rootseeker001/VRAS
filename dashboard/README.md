# VRAS dashboard

React + TypeScript single-page app (Vite, Tailwind, TanStack Query, Recharts). It talks only to the
VRAS API; sign-in is handled by Supabase Auth and the resulting JWT is sent as a Bearer token.

## Run locally

```bash
cd dashboard
cp .env.example .env.local     # fill in the three VITE_ values
npm install
npm run dev                    # http://localhost:5173
```

| Variable | Meaning |
|---|---|
| `VITE_API_URL` | API base including `/api/v1`, e.g. `https://vras-api.onrender.com/api/v1` |
| `VITE_SUPABASE_URL` | Supabase project URL |
| `VITE_SUPABASE_PUBLISHABLE_KEY` | Supabase **publishable** (anon) key. Public by design; never use a service_role key here |

The API must list the dashboard's origin in its `CORS_ORIGINS` setting.

## Scripts

`npm run lint` · `npm test` · `npm run build` (type-checks, then bundles to `dist/`)

## Pages

| Route | What it does | Minimum role |
|---|---|---|
| `/login` | Email + password sign-in / sign-up | – |
| (first login) | Create your organization | – |
| `/` | Open findings by severity, 30-day trend, top CVEs | viewer |
| `/risks` | Filter/search findings, expand details, change status, export CSV | viewer (status edit: analyst) |
| `/machines` | Machine list, add machine (one-time install token), remove machine | viewer (add/remove: admin) |
| `/alerts` | Email alert rules and recent alert history | viewer (edit: admin) |

The role checks in the UI only hide buttons; the API enforces them.

## Deploy (Render static site)

* Root directory `dashboard`, build command `npm ci && npm run build`, publish directory `dist`
* Environment: the three `VITE_` variables above (they are baked in at build time; redeploy after changing)
* Rewrite rule: source `/*` → destination `/index.html` (action *Rewrite*), so deep links and reloads work
* Add the site's URL to the API's `CORS_ORIGINS`
* In Supabase → Authentication → URL Configuration, set the Site URL to the same address so confirmation emails link back to it
