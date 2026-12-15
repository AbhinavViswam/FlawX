# FlawX dashboard: user guide and test walkthrough

This guide walks you through FlawX **as a user**, from installation to every page of the local
dashboard. Follow the steps in order the first time. Each step says what to do and what you
should see.

Everything runs on your own machine at `http://127.0.0.1:7878`. Nothing is uploaded anywhere.

The same walkthrough is built into the dashboard: click **How to use** in the sidebar
(`/guide`). If you change one, update the other.

---

## 0. What you need

| Needed for | What | Check it with |
|---|---|---|
| Everything | Python 3.11+ | `python --version` |
| Folder scans | Opengrep, Gitleaks, Trivy (osv-scanner optional) | Tools page, or `flawx doctor` |
| URL scans | Nuclei (optional), Docker Desktop running (for ZAP) | Tools page |
| Running the demo app for URL scans | Node.js + npm | `node --version` |
| Image scans | Docker Desktop + a local image | `docker images` |

You don't have to install the scanners by hand: the **Tools** page can install them for you (step 3).

## 1. Install FlawX

```bash
git clone <this repo> flawx
cd flawx
python -m venv .venv
# Windows:      .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate
pip install -e .
```

## 2. Start the dashboard

```bash
flawx ui                          # opens http://127.0.0.1:7878 in your browser
flawx ui --port 8000 --no-browser # other port, don't open the browser
```

**Expect:**
- the browser opens with a sidebar showing **Dashboard, New scan, Scans, Projects, Tools,
  Settings**;
- on a fresh install, the **Get started with FlawX** wizard on the Dashboard.

Stop the dashboard with `Ctrl+C` in the terminal.

## 3. Set up the scanners (Tools page)

1. Open **Tools** in the sidebar, or use step 1 of the wizard.
2. Look at the **External tools** table. Each tool shows found / missing, its version and how
   it was found (PATH, the FlawX tools folder, or Docker).
3. For each missing tool, click **Download and install**.
   - **Expect:** a progress page. The download is checked against a pinned SHA-256 checksum
     before anything is unpacked.
   - The tool goes into `~/.flawx/tools/<tool>-<version>/`. Your PATH is not touched.
4. Click **Re-check**. **Expect:** the tool now shows as found.
5. **Docker Desktop card:** shows whether Docker is installed and running. FlawX never installs
   Docker. If it's missing, use **Get Docker Desktop**, start it, then **Re-check**.
6. Optional buttons:
   - **ZAP image:** pulls the pinned ZAP Docker image. Needs Docker running.
   - **Nuclei templates:** downloads the latest templates.
   - **Trivy DB:** downloads the vulnerability database.

> Only one heavy job (a scan or an install) runs at a time. If you start a second one, you'll
> see a "busy" message. That's expected.

## 4. Your first scan: the bundled demo app

`demo/vulnerable-express` is a **deliberately vulnerable** app shipped for testing. All of its
secrets are fake.

1. **Start the scan:**
   - **Wizard:** click **Scan the demo app**, or
   - **New scan:** go to **Folder**, enter the full path, e.g.
     `C:\...\flawx\demo\vulnerable-express`, choose profile **quick**, then click the start
     button.
   - Instead of typing the path, click **Browse…** next to the field, click through your
     folders, then **Use this folder**. Only folder names are shown and nothing is uploaded.
2. **Expect:** a live progress page that lists each scan unit (code, secrets, dependencies…) as
   it finishes.
3. When it's done, you're taken to the **scan result** page. **Expect:**
   - **A low grade (D or F)**, which is correct for this app.
   - **A severity bar** and the findings table, with entries such as:
     - SQL injection
     - command injection / `eval`
     - a hardcoded AWS key
     - the committed `.env` and private key
     - JWT decoded without verification
     - Dockerfile problems

## 5. Read and triage findings (scan result page)

1. **Filter the list:**
   - by **Severity**, **Category**, **Tool** or **Status**;
   - with the **Search** box: type `sql` or `AKIA`.
   - **Expect:** the list narrows. The page shows 50 findings at a time; use the pagination
     links to see the rest.
2. **Click a finding.** **Expect** these sections:
   - **What it is**
   - **Location** (file and line)
   - **Evidence**, with secrets **masked**
   - **How to fix it**
   - CWE/OWASP, **References**
   - **Reachability**: whether the dependency's vulnerable code is actually used.
3. **Ignore a finding** (a false positive or an accepted risk):
   1. On the finding page, fill **Reason** (e.g. "test data only, never deployed").
   2. Optionally set an **Expires date**, then submit.
   3. **Expect:** the finding shows *"This finding is ignored by .flawxignore"*. A line was
      added to `.flawxignore` in the project folder.
4. **How to read this report:** at the top of the result page, this note explains grades and
   statuses.

## 6. Download reports

On the scan result page, use the **Download** buttons:

| Format | File | Use it for |
|---|---|---|
| HTML | standalone report | share with a teammate, open offline |
| JSON | machine-readable findings | scripts, other tools |
| SARIF | `.sarif` | GitHub code scanning |
| Markdown | `flawx-summary.md` | PR comment (new findings only) |
| Badge | `flawx-badge.svg` | README grade badge |

**Copy badge Markdown** copies a snippet you can paste into a README.

**Expect:** each file downloads and opens correctly. The HTML report needs no internet.

## 7. Cancel a scan

1. Start a **standard** or **deep** scan of the demo folder from **New scan**.
2. While it runs, click **Cancel**.
3. **Expect:** the scan stops after the unit that's running, and the job shows as cancelled.

## 8. Scan a running website (URL scan)

Only scan sites **you own** or are allowed to test. Local addresses (`localhost`, private IPs)
are always allowed.

1. **Start the demo app in a second terminal** (needs Node):
   ```bash
   cd demo/vulnerable-express
   npm install --ignore-scripts
   npm start                      # http://127.0.0.1:3000
   ```
2. **New scan:**
   1. Choose **URL** and enter `http://localhost:3000`.
   2. Pick profile **standard**.
   3. Start the scan.
3. **Expect:** findings for:
   - missing security headers
   - permissive CORS
   - cookie flags
   - exposed `/.env` and source maps
   - plus ZAP/Nuclei results, if Docker and Nuclei are available
4. **Ownership gate:**
   - Enter a **public** URL and tick nothing. **Expect:** the active and intrusive parts are
     **skipped**, not run.
   - They only run on non-local targets when you tick **I own this target**.
5. **Deep profile:** also runs the access-control tests. To use them, give two test users under
   **Advanced** (or in Settings), as `Authorization: Bearer ${FLAWX_TOKEN}` style values. Real
   tokens stay in environment variables, never in the file.

## 9. Scan a container image (optional)

1. Build or have a local image, e.g. `docker build -t flawx-demo demo/vulnerable-express`.
2. **New scan:** choose **Image** and enter `flawx-demo`.
3. **Expect:** OS and package CVEs from Trivy.

FlawX never pulls images; the image must already exist locally.

## 10. Projects page

Open **Projects** and click the demo project.

1. **Trend:** scan the demo twice. **Expect:** a trend chart. With only one scan you'll see
   *"Scan again to build a trend chart."*
2. **Detected HTTP routes:**
   - lists the Express, Fastify, Koa, NestJS, Next.js, Flask, FastAPI, Django, aiohttp and Tornado routes (method, path, file, line, middleware);
   - filter to routes with **no auth check found**.
3. **.flawxignore:**
   - the ignore you added in step 5 is listed with its reason and expiry;
   - remove it here.
   - **Expect:** it disappears and the finding is active again on the next scan.
4. **Baseline:**
   - click to **write active findings from scan … into the baseline**;
   - **Expect:** later scans split findings into *new / existing / fixed*.
5. **Generate fix patch:**
   - **Expect:** a **Mechanical fix patch preview** (a diff) with **Copy patch** and
     **Download** buttons.
   - Fixes it can make: Helmet and cookie flags for Express; `yaml.safe_load`, removing
     `verify=False`, env-driven debug mode and cookie flags for Python; dependency version bumps
     in `package.json` and `requirements.txt`.
   - FlawX never edits your files. To apply the patch yourself: `git apply flawx-fix.patch`.

## 11. Watch mode (auto re-scan on save)

1. On the project page, turn **Watch** on. **Expect:** *"Watching …"* appears and stays
   visible on every page.
2. Edit and save a file in the demo app, e.g. add a line to `src/config.js`. **Expect:** a quick
   re-scan runs within a few seconds and shows new or fixed findings.
3. Turn Watch off. It also stops automatically when you stop `flawx ui`.

## 12. Settings (`flawx.yml`)

`flawx.yml` is an optional file in your project's root that tells FlawX how to scan that project.
Every setting, its default and a short explanation are in
[`flawx.example.yml`](../flawx.example.yml) at the root of the FlawX repo. You can also copy that
file into your project, rename it to `flawx.yml` and keep only what you change.

1. Open **Settings**, enter a project folder and load it.
2. Change a field, e.g. **profile** = `quick`, or add an **exclude** path. Click preview.
   **Expect:** a diff of `flawx.yml`, or *"No changes compared to the current file."*
3. **Secret protection test:** in an auth field, type a real-looking token such as
   `Authorization: Bearer abc123`.
   - **Expect:** saving is **refused**. Use `Bearer ${FLAWX_TOKEN}` and set `FLAWX_TOKEN` as an
     environment variable instead.
4. Switch to the raw YAML editor and type something invalid. **Expect:** a validation error and
   nothing saved.
5. Click **Save flawx.yml** with valid values. **Expect:** the file is written in the project
   folder.

## 13. Look and feel

1. **Theme:** switch **Light / Dark / System** in the sidebar. **Expect:** the choice is
   remembered after a reload.
2. **About:**
   - shows the version and license;
   - **Open first-run wizard** brings the wizard back;
   - **Show on empty dashboard again** resets its dismissal.
3. **Keyboard:** you can Tab through the pages, and focus is always visible.

## 14. Quick health checks (optional)

| Check | How | Expect |
|---|---|---|
| Local only | open `http://<your-LAN-IP>:7878` from another device | it does **not** load (bound to 127.0.0.1) |
| Memory | Task Manager → the `python` process running `flawx ui` | about 60–70 MB when idle (budget: 150 MB) |
| CPU | leave the dashboard idle | about 0% (no polling unless a job runs) |
| No internet | disconnect and open any page | the UI works fully (all assets are local) |

## Troubleshooting

| Problem | Fix |
|---|---|
| "Nothing was scanned (no tools found)" | Install tools on the **Tools** page, then **Re-check** |
| Install fails with a checksum error | The download was corrupted or changed. Retry; never bypass it |
| ZAP shows unavailable | Start Docker Desktop, pull the **ZAP image** on Tools, **Re-check** |
| "Busy" when starting a scan | Another scan or install is running; wait or **Cancel** it |
| Port 7878 in use | `flawx ui --port 8000` |
| Trivy is slow on its first run | It downloads its vulnerability database once; use **Trivy DB** on Tools beforehand |
| URL scan of a public site skipped active tests | Expected. Tick **I own this target** only for sites you own |

The terminal commands (`flawx scan`, `flawx doctor`, `flawx watch`, …) still work. See the
README.
