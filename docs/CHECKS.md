# Check catalogue

Every check has a stable ID. Findings carry it as `rule_id` (external tools keep their own
rule ID in `tool_rule_id`). **Never reuse or renumber an ID.** To retire a check, mark it `retired`.

**Profiles:** Q = quick, S = standard, D = deep (gated: local or confirmed targets only)
**Status:** `planned` → `done` (update this when you implement a check)
Severity is the default and may be adjusted by context.

---

## A. Code (SAST), JavaScript/TypeScript: Opengrep + FlawX rules (`rules/opengrep/javascript/`)
Node, Express, Fastify, Koa, NestJS, Next.js and React. Rules that follow user input (taint mode)
treat `req.*`, `request.*` (Fastify), `ctx.*` / `ctx.request.*` (Koa) and NestJS `@Query()`,
`@Body()`, `@Param()`, `@Headers()`, `@Req()` parameters as user input.

### A1 Injection
| ID | Check | CWE | Sev | Prof | Status |
|---|---|---|---|---|---|
| FX-JS-001 | SQL injection: string concat/template literal in `query()`, `knex.raw`, `sequelize.query`, `$queryRawUnsafe` / `$executeRawUnsafe` | 89 | high | Q | done |
| FX-JS-002 | NoSQL injection: `req.body`/`req.query` passed directly into Mongo filters; `$where` usage | 943 | high | S | done |
| FX-JS-003 | Command injection: `child_process.exec/execSync` or `spawn(..., {shell:true})` with user input | 78 | critical | Q | done |
| FX-JS-004 | Code injection: `eval`, `new Function`, `vm.runIn*`, string `setTimeout` | 95 | high | Q | done |
| FX-JS-005 | Path traversal: `fs.*` / `res.sendFile` / `path.join` with user input and no containment check | 22 | high | S | done |
| FX-JS-006 | SSRF: `fetch`/`axios`/`got`/`http.request` with a user-controlled URL | 918 | high | S | done |
| FX-JS-007 | Open redirect: `res.redirect(req.query.*)`, Next `redirect()` with user input | 601 | medium | S | done |
| FX-JS-008 | Server-side template injection: user input compiled as a template (ejs/pug/handlebars) | 1336 | high | S | done |
| FX-JS-009 | Unsafe deserialization: `node-serialize`, `serialize-javascript` misuse, YAML unsafe load | 502 | critical | S | done |
| FX-JS-010 | ReDoS: `new RegExp(userInput)` | 1333 | medium | S | done |
| FX-JS-011 | XXE: libxmljs `noent:true` / external entity parsing enabled | 611 | high | S | done |
| FX-JS-012 | Prototype pollution: deep merge/`lodash.merge`/`Object.assign` of user objects; `obj[key]=` with user key | 1321 | high | S | done |

### A2 XSS / client-side
| ID | Check | CWE | Sev | Prof | Status |
|---|---|---|---|---|---|
| FX-JS-020 | React `dangerouslySetInnerHTML` with non-sanitized data | 79 | high | Q | done |
| FX-JS-021 | DOM sinks: `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML` with dynamic data | 79 | high | Q | done |
| FX-JS-022 | Reflected XSS: `res.send(req.query.*)` / unescaped template output (`<%-`, `{{{ }}}`) | 79 | high | S | done |
| FX-JS-023 | `javascript:` URLs from user data in `href`/`src` | 79 | medium | S | done |
| FX-JS-024 | `postMessage` listener without origin check | 346 | medium | S | done |

### A3 Authentication, session, JWT
| ID | Check | CWE | Sev | Prof | Status |
|---|---|---|---|---|---|
| FX-JS-030 | `jwt.decode` used for auth instead of `jwt.verify` | 347 | critical | Q | done |
| FX-JS-031 | `jwt.verify` without an `algorithms` allow-list / `none` allowed | 347 | high | S | done |
| FX-JS-032 | Hardcoded JWT / session / cookie secret | 798 | high | Q | done |
| FX-JS-033 | Weak password hashing: md5/sha1/sha256 for passwords, bcrypt rounds < 10 | 916 | high | S | done |
| FX-JS-034 | `Math.random()` used for tokens/IDs/OTPs | 338 | medium | S | done |
| FX-JS-035 | Non-constant-time secret comparison (`===` on tokens/HMACs) | 208 | low | S | done |
| FX-JS-036 | Cookies set without `httpOnly` / `secure` / `sameSite` (Express `res.cookie`, Fastify `reply.setCookie`, Koa `ctx.cookies.set` with flags off) | 614 | medium | Q | done |
| FX-JS-037 | `express-session` default/weak secret, insecure cookie config | 1004 | medium | S | done |

### A4 Configuration & framework
| ID | Check | CWE | Sev | Prof | Status |
|---|---|---|---|---|---|
| FX-JS-040 | CORS `origin: '*'` / reflected origin together with `credentials: true` (cors, @fastify/cors, NestJS `enableCors`/`cors` option, @koa/cors) | 942 | high | Q | done |
| FX-JS-041 | Express, Fastify, Koa or NestJS app without `helmet` / `@fastify/helmet` / `koa-helmet` (or equivalent headers) | 693 | low | S | done |
| FX-JS-042 | `x-powered-by` not disabled | 200 | info | S | done |
| FX-JS-043 | Stack traces / error objects sent to the client (Express, Fastify `reply.code().send`, Koa `ctx.body`) | 209 | medium | S | done |
| FX-JS-044 | Mass assignment: `Model.create(req.body)` / `update(req.body)` / spread of `req.body` into DB calls; NestJS `ValidationPipe` without `whitelist: true` | 915 | medium | S | done |
| FX-JS-045 | File upload without size limit / type filter (multer, formidable, busboy) | 434 | medium | S | done |
| FX-JS-046 | TLS verification disabled: `rejectUnauthorized:false`, `NODE_TLS_REJECT_UNAUTHORIZED=0` | 295 | high | Q | done |
| FX-JS-047 | Weak crypto: `createCipher` (deprecated), ECB, static IV, md5/sha1 for integrity | 327 | medium | S | done |
| FX-JS-048 | Sensitive data logged (`console.log` of password/token/authorization) | 532 | low | S | done |
| FX-JS-049 | No CSRF protection on cookie-authenticated state-changing routes (heuristic) | 352 | medium | S | done |

### A5 Next.js / React specific
| ID | Check | CWE | Sev | Prof | Status |
|---|---|---|---|---|---|
| FX-NX-001 | Server Action (`'use server'`) mutating data without an auth/session check | 862 | high | S | done |
| FX-NX-002 | API route / route handler without an auth check (heuristic; feeds the route map) | 306 | medium | S | done |
| FX-NX-003 | Secret-looking values in `NEXT_PUBLIC_*` env vars (exposed to the browser) | 200 | high | Q | done |
| FX-NX-004 | `getServerSideProps`/server components passing whole DB objects to the client (over-exposure) | 213 | medium | S | done |
| FX-NX-005 | `next.config` `images.remotePatterns` wildcard host (SSRF / abuse) | 918 | medium | S | done |
| FX-NX-006 | `productionBrowserSourceMaps: true` | 540 | medium | Q | done |
| FX-NX-007 | Middleware `matcher` that leaves protected paths unmatched (heuristic) | 862 | medium | S | skipped: no precise pattern (see HANDOFF 2026-12-05) |

## A6. Code (SAST), Python: Opengrep + FlawX rules (`rules/opengrep/python/`)
Django, Flask, FastAPI, aiohttp and Tornado. Rules that follow user input (taint mode) treat
`flask.request.*`, Django `request.GET/POST`, Starlette `query_params`/`path_params`, the
parameters of route handlers (`@app.route`, `@app.get`, ...), aiohttp `request.query` /
`match_info` / `await request.post()` / `await request.json()` and Tornado
`self.get_*argument()` / `self.request.body` / handler path arguments as user input.

| ID | Check | CWE | Sev | Prof | Status |
|---|---|---|---|---|---|
| FX-PY-001 | SQL injection: f-string/`%`/`+`/`.format()` query passed to `execute`, `objects.raw`, `RawSQL`, SQLAlchemy `text()`, `pandas.read_sql` | 89 | high | Q | done |
| FX-PY-002 | Command injection: `os.system`/`os.popen`, `subprocess.*(..., shell=True)`, `getoutput`, `create_subprocess_shell` with a non-constant command | 78 | critical | Q | done |
| FX-PY-003 | Code injection: `eval`/`exec`/`compile` of a non-constant string | 95 | high | Q | done |
| FX-PY-004 | Path traversal: user input reaches `open`, `Path`, `send_file`, `FileResponse`, `os.remove`, `shutil.*` without `secure_filename`/`safe_join` | 22 | high | S | done |
| FX-PY-005 | SSRF: user input as the URL of `requests`/`httpx`/`urllib` | 918 | high | S | done |
| FX-PY-006 | Open redirect: user input in `redirect`/`HttpResponseRedirect`/`RedirectResponse` | 601 | medium | S | done |
| FX-PY-007 | Server-side template injection: `render_template_string`/`jinja2.Template`/`from_string`/Django `Template` of a non-constant template | 1336 | high | Q | done |
| FX-PY-008 | Unsafe deserialization: `pickle`, `marshal`, `shelve`, `dill`, `jsonpickle`, `pandas.read_pickle`, `yaml.load` without `SafeLoader` | 502 | critical | Q | done |
| FX-PY-009 | XXE: lxml `XMLParser(resolve_entities=True / no_network=False)`, SAX external entities on | 611 | high | S | done |
| FX-PY-010 | ReDoS: user input compiled as a regular expression (`re.*`) without `re.escape` | 1333 | medium | S | done |
| FX-PY-020 | Jinja2 `Environment` without autoescaping (default) or `autoescape=False` | 79 | high | S | done |
| FX-PY-021 | `mark_safe`/`Markup` of non-constant text | 79 | high | Q | done |
| FX-PY-022 | Reflected XSS: user input in an HTML response (`return f"..."` from a Flask route, `make_response`, `HttpResponse`, `HTMLResponse`) without escaping | 79 | high | S | done |
| FX-PY-030 | `jwt.decode` with signature verification off (`verify_signature: False`, `verify=False`, `get_unverified_claims`) | 347 | critical | Q | done |
| FX-PY-031 | `jwt.decode` without an `algorithms` allow-list / `none` allowed | 347 | high | S | done |
| FX-PY-032 | Hardcoded `SECRET_KEY` / `secret_key` / JWT signing key (also as an `os.environ.get` default) | 798 | high | Q | done |
| FX-PY-033 | Weak password hashing: `hashlib` MD5/SHA of passwords, weak Django `PASSWORD_HASHERS` | 916 | high | S | done |
| FX-PY-034 | `random` module used for tokens/OTPs/keys/passwords | 338 | medium | S | done |
| FX-PY-035 | Non-constant-time comparison of signatures/HMACs/API keys (`==`) | 208 | low | S | done |
| FX-PY-036 | Cookies set without `secure`+`httponly` (incl. aiohttp, Tornado `set_secure_cookie`); `SESSION_COOKIE_SECURE`/`CSRF_COOKIE_SECURE`/`..._HTTPONLY = False` | 614 | medium | Q | done |
| FX-PY-040 | CORS any origin with credentials (flask-cors, FastAPI/Starlette `CORSMiddleware`, django-cors-headers, aiohttp-cors `"*"`, Tornado reflected `Origin`) | 942 | high | Q | done |
| FX-PY-041 | Debug mode on: `app.run(debug=True)`, `DEBUG = True`, `FastAPI(debug=True)`, Tornado `Application(debug=True)` | 489 | high | Q | done |
| FX-PY-042 | Django `ALLOWED_HOSTS = ["*"]` | 183 | medium | S | done |
| FX-PY-043 | Exception messages / stack traces returned to the client (incl. aiohttp/Tornado responses, Tornado `serve_traceback=True`) | 209 | medium | S | done |
| FX-PY-044 | Mass assignment: `Model(**request.json)`, `objects.create(**request.POST)`, `setattr` loop over the body, `fields = "__all__"` | 915 | medium | S | done |
| FX-PY-045 | CSRF protection off: `@csrf_exempt`, `WTF_CSRF_ENABLED = False`, Tornado `xsrf_cookies=False` / empty `check_xsrf_cookie` | 352 | medium | S | done |
| FX-PY-046 | TLS verification disabled: `verify=False`, `CERT_NONE`, `check_hostname = False`, `_create_unverified_context` | 295 | high | Q | done |
| FX-PY-047 | Weak crypto: DES/3DES/RC4/Blowfish, AES-ECB, hard-coded IV | 327 | medium | S | done |
| FX-PY-048 | Passwords/tokens/secrets written to logs or `print` | 532 | low | S | done |
| FX-PY-049 | Upload saved under the client's filename (`f.save(... f.filename ...)` without `secure_filename`) | 22 | medium | S | done |

## B. Dependencies & supply chain
| ID | Check | Engine | Sev | Prof | Status |
|---|---|---|---|---|---|
| FX-DEP-001 | Known vulnerable npm packages (lockfile) | Trivy | per CVE | Q | done |
| FX-DEP-002 | Second CVE source / cross-check | osv-scanner | per CVE | S | done |
| FX-DEP-003 | **Malicious package** (OSV `MAL-` advisories) | osv-scanner | critical | Q | done |
| FX-DEP-004 | Missing lockfile (npm: `package.json` without a lockfile; Python: `requirements*.txt` with unpinned packages, `pyproject.toml`/`Pipfile` without a lock) | native | medium | Q | done |
| FX-DEP-005 | Dependency with `preinstall`/`install`/`postinstall` script | native | low | S | done |
| FX-DEP-006 | Possible typosquat (name close to a top npm or PyPI package) | native | medium | S | done |
| FX-DEP-007 | Deprecated / unmaintained package | native | low | S | done |
| FX-DEP-008 | Risky license (AGPL/GPL/unknown) in dependencies | Trivy | info | S | done |
| FX-DEP-009 | Dependency installed from git URL / tarball / non-registry source | native | low | S | done |

## C. Secrets
| ID | Check | Engine | Sev | Prof | Status |
|---|---|---|---|---|---|
| FX-SEC-001 | Secrets in working tree | Gitleaks | high/critical | Q | done |
| FX-SEC-002 | Secrets in git history | Gitleaks | high | S | done |
| FX-SEC-003 | `.env` file committed or not listed in `.gitignore` | native | high | Q | done |
| FX-SEC-004 | Secrets in built client bundles (`.next/static`, `dist/`, `build/`) | native | critical | S | done |
| FX-SEC-005 | Private keys / certificates in repo | Gitleaks | high | Q | done |

## D. Container & IaC (Trivy config)
| ID | Check | Sev | Prof | Status |
|---|---|---|---|---|
| FX-CT-001 | Dockerfile runs as root (no `USER`) | medium | S | done |
| FX-CT-002 | Base image uses `latest` / no tag | low | S | done |
| FX-CT-003 | Secrets in `ENV` / `ARG` | high | Q | done |
| FX-CT-004 | `ADD` from remote URL | low | S | planned |
| FX-CT-005 | docker-compose: `privileged`, host network, docker socket mount | high | S | planned |
| FX-CT-006 | docker-compose: DB ports published to `0.0.0.0` | medium | S | planned |
| FX-CT-007 | Vulnerable OS packages in built image (`--image`) | per CVE | Q (when `--image` is given) | done |
| FX-CT-008 | Base image OS is end of life (no more security fixes) | medium | Q (when `--image` is given) | done |

## E. Web: passive (safe on any URL)
| ID | Check | Engine | Sev | Prof | Status |
|---|---|---|---|---|---|
| FX-WEB-001 | Missing/weak `Content-Security-Policy` + **CSP quality** (`unsafe-inline`, wildcards, no `object-src`, no `base-uri`) | native | medium | Q | done |
| FX-WEB-002 | Missing `Strict-Transport-Security` / short max-age | native | medium | Q | done |
| FX-WEB-003 | Clickjacking: no `frame-ancestors` / `X-Frame-Options` | native | medium | Q | done |
| FX-WEB-004 | Missing `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` | native | low | Q | done |
| FX-WEB-005 | Cookies missing `Secure`/`HttpOnly`/`SameSite`; session cookie scope too broad | native | medium | Q | done |
| FX-WEB-006 | HTTP does not redirect to HTTPS | native | medium | Q | done |
| FX-WEB-007 | TLS: old protocol (TLS 1.0/1.1), expired/expiring/self-signed/mismatched cert | native | high | Q | done |
| FX-WEB-008 | CORS: reflects arbitrary Origin / allows `null` / wildcard with credentials | native | high | Q | done |
| FX-WEB-009 | Exposed files: `/.git/`, `/.env`, `/.DS_Store`, backups (`*.bak`, `*.zip`), `package.json`, `/server-status` | native + Nuclei | high | Q | done |
| FX-WEB-010 | Exposed JS source maps (`*.js.map`) | native | medium | Q | done |
| FX-WEB-011 | Directory listing enabled | native | medium | S | done |
| FX-WEB-012 | Version disclosure (`Server`, `X-Powered-By`, framework banners) | native | info | Q | done |
| FX-WEB-013 | Verbose errors / stack traces on 404/500 | native | medium | S | done |
| FX-WEB-014 | Dangerous HTTP methods enabled (`TRACE`, `PUT`, `DELETE` on static) | native | low | S | done |
| FX-WEB-015 | GraphQL introspection enabled in production | native | medium | S | done |
| FX-WEB-016 | Swagger/OpenAPI/docs UI publicly exposed | native | low | S | done |
| FX-WEB-017 | Third-party scripts without Subresource Integrity | native | low | S | done |
| FX-WEB-018 | Outdated / vulnerable client-side JS libraries (jQuery, Angular.js, Lodash...) | native | medium | S | done |
| FX-WEB-019 | Secrets / internal URLs in served JS or `__NEXT_DATA__` | native | high | S | done |
| FX-WEB-020 | Mixed content on HTTPS pages | native | low | S | done |
| FX-WEB-021 | Email spoofing: missing/weak SPF, DMARC | native | low | S | done |
| FX-WEB-022 | Missing CAA record | native | info | S | done |
| FX-WEB-023 | Subdomain takeover (dangling CNAME) | Nuclei | high | S | done |
| FX-WEB-024 | Missing `security.txt` | native | info | S | done |
| FX-WEB-025 | Known CVEs / misconfig / exposed panels (curated **safe** template set) | Nuclei | per template | S | done |
| FX-WEB-026 | ZAP baseline passive scan (spider + passive rules) | ZAP | per alert | S | done |

## F. Web: active (gated: local/confirmed only)
| ID | Check | Engine | Sev | Prof | Status |
|---|---|---|---|---|---|
| FX-ACT-001 | ZAP active scan: XSS, SQLi, command injection, path traversal, SSRF, XXE... | ZAP | per alert | D | done |
| FX-ACT-002 | Intrusive Nuclei templates (fuzzing, CVE exploitation checks) | Nuclei | per template | D | done |
| FX-ACT-003 | Deep SQLi on chosen endpoints/params | sqlmap | critical | D | done |
| FX-ACT-004 | Open redirect parameter probing | native | medium | D | done |
| FX-ACT-005 | Authenticated scanning (headers/cookies from config) for all of the above | all | n/a | D | done (ZAP active: one header via ZAP_AUTH_HEADER; intrusive Nuclei, sqlmap & access-control: full url.auth) |

## G. Access control (gated: local/confirmed only)
| ID | Check | Engine | Sev | Prof | Status |
|---|---|---|---|---|---|
| FX-AC-001 | **IDOR/BOLA**: replay user A's requests with user B's session; flag if A's data is returned | native | critical | D | done |
| FX-AC-002 | Broken authentication: replay authenticated requests with no session | native | critical | D | done |
| FX-AC-003 | Vertical privilege escalation: admin routes reachable by a normal user | native | critical | D | done |
| FX-AC-004 | JWT tampering: `alg:none`, signature stripped, expired token accepted, weak HS256 secret | native | critical | D | done |
| FX-AC-005 | No rate limiting on login/OTP/password-reset (low volume, capped requests) | native | medium | D | done |
| FX-AC-006 | Unauthenticated route inventory (from code route map, verified at runtime) | native | medium | S | done (code map `flawx routes` + runtime check in web-passive, local targets) |

## Not covered (stated in every report)
Business-logic flaws, complex multi-step auth flows, race conditions, and anything that needs
human judgement. FlawX is an automated baseline; recommend a manual review or pentest for those.
