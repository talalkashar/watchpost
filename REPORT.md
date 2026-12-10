# Watchpost security and functional review

Reviewed December 10, 2026 on branch `hardening-1210`. The backend and installer changes are in `642848e` and `853d942`. The combined branch passed the Python suite, smoke test, JavaScript tests and lint. All application traffic went to disposable loopback instances with synthetic data.

**Publication.** PR to `main` pending. GitHub rejected the SSH-agent push with key-file and Keychain access disabled. The Paradev integration list was empty. The branch was local at the time of this report.

## Findings

| Severity | Where | Evidence and impact | Disposition |
| --- | --- | --- | --- |
| Medium | Retention archive creation, tier changes and thaw | New gzip files previously inherited the process umask. Under a common 022 umask, another local user with directory access could read the event records. | Fixed. Files are staged privately, verified and atomically published. Tests check 0600 in both tiers and after thaw, and cleanup after a failed copy. Previously created files retain their existing permissions. |
| Medium | Public demo sign-in | A browser could submit an empty form and replace its active login with a demo viewer session. | Fixed. Browser entry requires the JSON media type. Tests check the rejected request sets no cookie and the regular demo client still works. |
| Low | Demo session expiry | The browser could retain the cookie beyond the server's two-hour demo ceiling. | Fixed. The cookie and server use the shorter of the configured lifetime and the demo ceiling. |
| Low | Request handling and CSRF | Invalid request targets, cookie syntax, non-ASCII CSRF values and long decimal lengths could bypass the normal client-error response. An interrupted transfer could reach the application with a partial body. | Fixed. Regression tests cover private error responses, normal authorization denial, framing limits and short reads. |
| Low | Sign-in and structured event ingest | An unencodable username could reach SQLite. Invalid batch source types could raise an internal error. One unencodable event field could prevent valid sibling records from being stored. | Fixed. Regression tests cover generic login denial, source validation and a mixed batch returning 207 with one accepted and one rejected record. |
| Low | Upload, backtest and JSON parsers | Numeric and parser limits could cause a server error or obscure the invalid row. | Fixed. Tests cover invalid numeric parameters, decoder limits, CSV errors, and per-line JSON rejection. |
| Medium | Debian installer, Caddy domain | The domain check treated multiline input as separate lines even though the installer used the whole argument. | Fixed. Validation checks the complete domain and DNS label lengths before installation. Tested with an unprivileged identity. |
| Low | Ingest format menu | At both sizes the menu offered auto, authlog, JSON, JSONL and CSV. The server also supports weblog. Auto successfully parsed 22 records from the bundled nginx log. | Front-end handoff. Add weblog to the manual format choices in `static/app.js`. |
| Informational | Map fallback test | The three page errors occurred while setting up the fallback fixture. Its initialization script read local storage on the new tab's `about:blank` document, where the browser denied storage access. City selection and incident navigation passed. | Test-harness handoff. Limit the test storage read to the local app origin in `scripts/ui_check.js`. |
| Operational | Debian installer file selection | The installer copies the checkout with a small exclusion list and sets copied files to mode 0644. Local scratch files outside its exclusions can be copied along with the app. | Open. Use a clean release checkout. Switching to a tracked-file manifest would change what operators can deploy from a modified or unpacked checkout. |

## Browser and route coverage

Both requested viewports, 390x844 and 1440x900, used a fresh headless browser profile. The console was checked empty and with demo data. The sweep covered sign-in, `/`, `/overview`, Dashboard, Graph, Incidents, Alerts, Events, Hunt, Metrics, Ingest, Rules & review, Noise lab, Coverage, Health, Account and Admin. It followed alert, incident, rule, entity, graph and saved-hunt pivots. The public asset pass checked 55 paths, including the CSS bundle, overview alias and the intentional 410 for the retired sitemap.

| Check | Result |
| --- | --- |
| Main browser suite | 597 checks passed across its viewport set. Sign-in, public entry and sign-out, password and viewer flows, menus, dialogs, queue filters, backtest preview, saved views, graph interactions, keyboard navigation and mobile touch paths were exercised. Some graph and error-state checks use fixtures. |
| Additional control sweep | 17 route visits per requested size. The run recorded 147 control actions on mobile and 165 on desktop. A detached mobile Health button was retried with a fresh locator. Re-check returned 200 at both sizes. |
| End-to-end workflows | At both sizes the bundled SSH log produced HTTP 207, 19 accepted records and one expected rejection. Search, event details, a search with zero matches, valid asset creation, storyline start and stop, revoking a disposable session and administrative MFA reset worked. A stored markup-shaped label appeared as literal text in the list and dialog. |
| Credential-display forms | Token creation and MFA enrollment and confirmation controls were clicked with inert display fixtures at both sizes. The API suite exercised credential lifecycle behavior on disposable accounts. |
| Expected errors and cancellations | Initial session checks returned 401 when signed out. The disabled private demo entry returned 404. Invalid filter or asset data returned 400. Duplicate demo loads and saved searches returned 409. The main browser run also recorded seven stream cancellations and two investigation-request cancellations during navigation. |
| Empty installation | All 14 navigation views rendered at both sizes with zero recorded page or console script errors. Dashboard, Graph, Events and Hunt displayed their empty states. The seeded pass also checked zero-result filters. |
| Additional form submissions | Both sizes returned 201 for a maintenance proposal and a new asset, 202 and 200 for storyline start and stop, and 200 for JSON rules import and Sigma import previews. |
| Coverage limits | Repeated controls on data rows were sampled by action and state. The counts do not establish that every possible record, conditional form combination, browser engine or physical phone was tested. |

## Security checks

| Area | Evidence |
| --- | --- |
| Authentication, sessions and roles | The role matrix covered all 114 registered method and route pairs (56 GET, 58 POST) with a signed-out client and a password-authenticated viewer. All 108 protected pairs required authentication. The viewer received 403 on all 60 restricted pairs and 200 on the other 48 protected pairs, including logout. Public login and MFA rejected empty credentials. The remaining four public pairs returned 200. Local tests cover random new login sessions, expiry, logout, revocation, MFA, cookie flags, CSRF, lockout and rate limiting. |
| Response policy | The secure configuration test checks HSTS, CSP with frame-ancestors and script restrictions, nosniff, frame denial, referrer policy and permissions policy across success and error responses. The route matrix checked that API responses had no permissive CORS origin. Unexpected errors go through a generic client response and diagnostic redaction. |
| Injection, log display and files | Reviewed bound SQLite parameters and allowlisted hunt fields, normalized upload data, text-node rendering, SVG generation, static root checks, and retention paths. The test suite covers SQL metacharacters, traversal, redaction, file limits and malformed uploads. UI testing used inert markup and no executable payload. |
| Outbound requests | Feed and webhook destinations come from operator configuration. Their HTTP clients restrict schemes and redirects. The review used local fixtures and made no live delivery. |
| Secrets | Inspected tracked filenames, response projections, redaction code and synthetic response tests. The scan found no tracked files matching the checked credential, key or database filename patterns. This was a filename and code review, with no scan of secret contents or repository history. |
| Dependencies | Python declares zero runtime packages. Local Python was 3.14.2, SQLite 3.50.4 and OpenSSL 3.0.18. The pip-audit tool was unavailable. OSV returned no matching advisory for the vendored npm three 0.187.0 (bundle revision 187). Build tooling and the interpreter are outside that result. Python has published later security releases. [Python release history](https://www.python.org/downloads/release/python-3142/) · [OSV package query](https://google.github.io/osv.dev/post-v1-query/) |
| Deployment | Reviewed Render secure cookies, generated operator passwords, the shared viewer login, ephemeral database and shared proxy rate allowances. Reviewed the systemd service identity, file permissions and reverse-proxy examples. The install test only exercised input validation. No production install or deployment was performed. |

## Verification and remaining risks

- `./run_tests.sh` reported **2,025 tests passed** in 115.714 seconds, followed by **SMOKE OK**. The verification copy came from a Git archive of commit `853d942`.
- `node --test tests/*.test.mjs` reported **13 passed**. Ruff 0.8.6 passed on the complete exported tree. `bash -n deploy/install.sh` and `git diff --check` passed.
- The public viewer password is intentionally shared. A password-authenticated viewer has access to account information that the password-free demo session hides. Changing that advertised login requires an owner decision.
- Render shares rate buckets behind its proxy. In-memory limits reset on restart. The deployed interpreter patch level, proxy header behavior and TLS configuration were not verified against production.
- Raw archives are unencrypted. Operators with existing archives should review their permissions. The tests cover newly written files. They do not retroactively change an operator's files.
