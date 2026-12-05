# FlawX vulnerable demo app

> **DELIBERATELY VULNERABLE. Never deploy it or expose it to a network.**
> It listens on `127.0.0.1:3000` only. It's the scan target for FlawX's end-to-end tests.

It contains at least one instance of every quick-profile (Q) check in `docs/CHECKS.md`.
`expected-findings.json` lists each one and where it is. It also lists the few checks that can't
be shown on a local plain-HTTP app, and why.

## Layout
| Path | What's planted |
|---|---|
| `server.js` | CORS with credentials for any origin, hardcoded cookie/session secrets, no security headers, project root served as static files (exposes `/.env`, `/package.json`) |
| `src/routes/users.js` | SQL injection (concat + template literal) against a fake in-memory DB |
| `src/routes/tools.js` | Command injection (`cp.exec`), code injection (`eval`) |
| `src/auth.js` | `jwt.decode` without verify, hardcoded JWT secret, cookie without flags |
| `src/config.js` | Hardcoded AWS access key ID, TLS verification disabled |
| `public/app.js` (+ `.map`) | DOM XSS via `innerHTML`, exposed source map |
| `keys/server.key` | Private key committed to the repo |
| `.env` | Committed `.env` file |
| `Dockerfile` | Secrets in `ENV`/`ARG`, `node:latest`, runs as root |
| `web/` | Next.js part: `dangerouslySetInnerHTML`, `productionBrowserSourceMaps`, secret in `NEXT_PUBLIC_*`, no lockfile |

## Fake secrets (all of them are fake)
None of these values works anywhere. They're here so that secret scanners have something to find.

| Value | Where |
|---|---|
| `AKIAFLAWXDEMOK3Y7Q2Z` (fake AWS access key ID) | `src/config.js`, `.env` |
| `flawx-demo-fake-jwt-secret` | `src/auth.js`, `.env`, `Dockerfile` |
| `flawx-demo-fake-session-secret`, `flawx-demo-fake-cookie-secret` | `server.js` |
| `flawx-demo-fake-password` | `.env` (`DATABASE_URL`) |
| `flawx-demo-fake-npm-token` | `Dockerfile` |
| `flawx-demo-fake-stripe-secret` | `web/.env.production` |
| RSA private key block | `keys/server.key`: random bytes in PEM armor (seeded, not a usable key) |

If GitHub push protection or another secret scanner flags these, they are test data and can be
allowed (marked as "used in tests").

## Setup (done by the human; agents never download, see AGENTS.md rule 10)
The vulnerable-dependency check (FX-DEP-001) needs a lockfile. Create it **without installing
anything and without running package scripts**:

```bash
cd demo/vulnerable-express
npm install --package-lock-only --ignore-scripts
```

Commit the resulting `package-lock.json`. To actually run the app for URL scans (M3):

```bash
npm install --ignore-scripts
npm start            # http://127.0.0.1:3000 (PORT=xxxx changes the port; the host is always 127.0.0.1)
```

`web/` deliberately has **no** lockfile (FX-DEP-004). Don't run `npm install` there.

`.gitleaks.toml` allowlists this README and `expected-findings.json`, which quote the fake key
on purpose. FlawX extends that config when it scans the demo.
