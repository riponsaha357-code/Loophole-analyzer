# Website Security Loophole Analyzer

Lightweight internship project for **ZABINGO SOFTWARES**. Paste an authorized public website URL, run a fixed set of **read-only** configuration checks, view findings in Streamlit, and download an HTML report.

This is a **basic misconfiguration checker**. It does not prove a site is secure and is not a full vulnerability scanner or attack tool.

## Technology stack

- **Python** — scanner and UI
- **Streamlit** — web interface
- **requests** / **urllib3** — HTTP with connection pooling
- **BeautifulSoup** (`beautifulsoup4`) — HTML parsing for mixed content
- **Python `ssl` / `socket`** — certificate expiry inspection
- **Data storage** — dual persistence: **MySQL** (`mysql-connector-python`) with automatic fallback to local structured **JSON files** (`scans/`)
- **Reports** — multi-format export: **HTML** (interactive with badges), **CSV** (spreadsheet format), **PDF** (ReportLab), and **PPTX** (`python-pptx`)

## Safe testing boundaries and SSRF protections

Scan **only authorized / approved** sites. The scanner:

- Sends **read-only** GET/HEAD requests with a 5-second timeout and a size limit
- Does **not** brute-force, guess passwords, exploit SQLi, extract data, DoS, or upload/modify/delete files
- Rejects `localhost`, loopback, RFC1918 private ranges (`10/8`, `172.16–31/12`, `192.168/16`), link-local, and cloud metadata hosts
- **Resolves DNS** and blocks hosts that map to those addresses
- **Re-validates redirect** `Location` targets before following them
- Does not store secret values from `.env` (only indicators that a file looks exposed)

URL validation alone is not enough for SSRF; IP resolution and redirect checks are required.

## Installation and execution

1. Install [Python 3.10+](https://www.python.org/) and (optional) **MySQL** on `localhost:3306`.
2. From the project root:

```bash
pip install -r requirements.txt
python -m unittest test_scanner.py   # Run automated test suite
streamlit run app.py                 # Launch web UI
```

3. Open the Streamlit URL in the browser, enter an **authorized public** `https://` site, and click **Run Security Scan**.
4. Download **Download HTML Report** after a scan. History is stored in MySQL or local JSON files (`scans/`).
5. Pre-generated sample reports are provided in the `sample_reports/` directory.

All 15 checks run **in parallel** (`ThreadPoolExecutor`, max 15 workers) on a **shared `requests.Session`** with connection pooling.

## The 15 security checks

| Check | What it does |
| --- | --- |
| HTTPS Availability | HEAD then GET on 405/failure; confirms HTTPS responds (treats 200–399, 403, and 405 as reachable) |
| SSL Certificate | TLS on port 443; flags expired/untrusted certs or obsolete TLS (High) and warns on expiry within 30 days (Warning/Low) |
| Security Headers | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cache-Control |
| Cookie Security | `Set-Cookie` flags: `Secure`, `HttpOnly`, `SameSite` |
| Server Disclosure | Version leakage in `Server` / `X-Powered-By` |
| Directory Listing | Safe GET to `/images/`, `/uploads/`, `/static/` for listing markers |
| Sensitive Files | Safe GET to `/robots.txt`, `/.env`, `/.git/HEAD`, `/.htaccess` (no secret storage) |
| Mixed Content | HTTPS pages whose `<img>`, `<script>`, `<link>` use `http://` |
| JS Injection & XSS Protection | Inspects CSP `script-src` rules and inline script/eval advisories |
| URL Masking & Shortener Detection | Detects URL shorteners, brand spoofing/lookalike domains, and redirect mismatches |
| Image & Sticker Parameter Analysis | Checks query parameters and HTML references for risky external image/sticker URLs |
| CORS Misconfiguration | Read-only `Origin` probe checking `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials` |
| HTTP to HTTPS Redirect | Verifies plain `http://` requests redirect cleanly to `https://` |
| Dangerous HTTP Methods | Sends a safe `OPTIONS` probe to check for enabled methods (`TRACE`, `PUT`, `DELETE`, etc.) |
| Subresource Integrity (SRI) | Checks external third-party `<script>` tags for `integrity` attributes |

Each result has `check_name`, `status`, `severity`, `evidence`, and `remediation`. Timeouts, DNS failures, and TLS errors return **Error** (Info) — they are not treated as confirmed vulnerabilities.

## Known limitations

- Passive configuration auditing covers these 15 checks; it will miss deeper application-layer or authenticated vulnerabilities
- Header **presence** is checked; CSP/HSTS **policy quality** is not fully scored
- Directory and sensitive-file tests use a **small approved path list** only
- Mixed content looks at the first HTML response, not every linked page or JS-built URL
- Incomplete or failed network checks are **not** proof of a bug
- MySQL is optional; scans still run and fall back to local JSON storage if it is down

## Future scope

- Stronger header-value scoring and cookie classification
- Clearer skip vs error vs fail labels in the UI
- Allow-list of approved domains for intern testing
- Automated tests against a local fixture site
