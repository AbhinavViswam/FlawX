# FlawX vulnerable Python demo (Flask)

> **DELIBERATELY VULNERABLE. Never deploy it or expose it to a network.**
> It listens on `127.0.0.1:5000` only and runs Flask's debugger, which lets anyone who can reach
> it run code. It's the Python scan target for FlawX's tests (FX-099).

It contains every quick-profile (Q) Python check in `docs/CHECKS.md` (section A6) and every
standard-profile Python check that applies to Flask. `expected-findings.json` lists each one and
where it is, plus the checks that can't be shown here and why. The JavaScript demo is
`demo/vulnerable-express`.

## Layout
| Path | What's planted |
|---|---|
| `app.py` | SQL injection (f-string), command injection (`shell=True`), `eval`, path traversal, upload saved under the client's filename, SSRF, open redirect, template injection (`render_template_string`), reflected XSS, `Markup` of user input, ReDoS, `pickle.loads` of the request body, mass assignment (`setattr` loop), exception text returned to the client, hardcoded `secret_key`, CORS any origin with credentials, `debug=True` |
| `auth.py` | `jwt.decode` without signature check and without `algorithms`, hardcoded JWT secret, password logged, MD5 password hash, cookie without `secure`/`httponly`, `random` one-time code, HMAC compared with `!=` |
| `config.py` | `DEBUG = True`, hardcoded `SECRET_KEY`, `SESSION_COOKIE_SECURE = False`, `WTF_CSRF_ENABLED = False` |
| `legacy/reports.py` | Not imported by the app (needs pycryptodome): Jinja2 without autoescape, `verify=False`, SAX external entities (XXE), DES |
| `requirements.txt` | `flask` not pinned (FX-DEP-004) |
| `templates/hello.html` | The safe way to render user input (autoescaped template), used by `/` |

The app also contains safe look-alikes (a parameterized query, `render_template`) that must
**not** be reported; the tests require exactly the expected findings.

## Fake secrets (all of them are fake)
None of these values works anywhere. They're here so that FlawX has something to find.

| Value | Where |
|---|---|
| `flawx-demo-fake-flask-secret` | `app.py` (`app.secret_key`) |
| `flawx-demo-fake-config-secret` | `config.py` (`SECRET_KEY`) |
| `flawx-demo-fake-jwt-secret` | `auth.py` (`JWT_SECRET`) |

## Scan it
```bash
flawx scan demo/vulnerable-flask              # standard profile
flawx scan demo/vulnerable-flask -p quick     # quick profile: Q rules only
```

## Run it (optional, local only; done by the human, see AGENTS.md rule 10)
Use a separate virtual environment, never FlawX's own:
```bash
cd demo/vulnerable-flask
python -m venv .venv
.venv\Scripts\activate            # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
python app.py                     # http://127.0.0.1:5000
```
Then `flawx scan --url http://127.0.0.1:5000` runs the passive URL checks against it.
`shop.db` and `uploads/` are created next to `app.py` and are git-ignored.
