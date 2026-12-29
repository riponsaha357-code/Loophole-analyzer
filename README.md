# Website Security Loophole Analyzer

Lightweight internship project for **ZABINGO SOFTWARES**. Paste an authorized public website URL, run a fixed set of **read-only** configuration checks, view findings in Streamlit, and download an HTML report.

This is a **basic misconfiguration checker**. It does not prove a site is secure and is not a full vulnerability scanner or attack tool.

## Technology stack

- **Python** — scanner and UI
- **Streamlit** — web interface
- **requests** / **urllib3** — HTTP with connection pooling
- **BeautifulSoup** (`beautifulsoup4`) — HTML parsing for mixed content
- **Python `ssl` / `socket`** — certificate expiry inspection
- **Data storage** — dual persistence: **MongoDB** with automatic fallback to local structured **JSON files** (`scans/`)
- **Reports** — multi-format export: **HTML** (interactive with badges), **CSV** (spreadsheet format), and **PDF** (ReportLab)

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

1. Install [Python 3.10+](https://www.python.org/) and (optional) [MongoDB](https://www.mongodb.com/) on `localhost:27017`.
2. From the project root:

```bash
pip install -r requirements.txt
python -m unittest test_scanner.py   # Run automated test suite
streamlit run app.py                 # Launch web UI
```

3. Open the Streamlit URL in the browser, enter an **authorized public** `https://` site, and click **Run Security Scan**.
4. Download **Download HTML Report** after a scan. History is stored in MongoDB or local JSON files (`scans/`).
5. Pre-generated sample reports are provided in the `sample_reports/` directory.

The eight checks run **in parallel** (`ThreadPoolExecutor`, max 8 workers) on a **shared `requests.Session`** with connection pooling. Repeating the **same URL within 5 minutes** returns Streamlit-cached results (`@st.cache_data(ttl=300)`).

## The eight security checks

| Check | What it does |
| --- | --- |
| HTTPS Availability | HEAD then GET on 405/failure; confirms HTTPS responds |
| SSL Certificate | TLS on port 443; flags expired certs (High) or expiry within 30 days (Medium) |
| Security Headers | CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
| Cookie Security | `Set-Cookie` flags: Secure, HttpOnly, SameSite |
| Server Disclosure | Version leakage in `Server` / `X-Powered-By` |
| Directory Listing | Safe GET to `/images/`, `/uploads/`, `/static/` for listing markers |
| Sensitive Files | Safe GET to `/robots.txt`, `/.env`, `/.git/HEAD` (no secret storage) |
| Mixed Content | HTTPS pages whose `<img>`, `<script>`, `<link>` use `http://` |

Each result has `check_name`, `status`, `severity`, `evidence`, and `remediation`. Timeouts, DNS failures, and TLS errors return **Error** (Info) — they are not treated as confirmed vulnerabilities.

## Known limitations

- First version only covers these eight checks; it will miss most real-world vulnerabilities
- Header **presence** is checked; CSP/HSTS **policy quality** is not fully scored
- Directory and sensitive-file tests use a **small approved path list** only
- Mixed content looks at the first HTML response, not every linked page or JS-built URL
- Incomplete or failed network checks are **not** proof of a bug
- MongoDB is optional; scans still run if it is down
- Cache can serve a 5-minute-old result for the same URL

## Future scope

- Optional PDF export (ReportLab)
- Stronger header-value scoring and cookie classification
- JSON/CSV export as specified for the initial spec alternative to MongoDB
- Clearer skip vs error vs fail labels in the UI
- Allow-list of approved domains for intern testing
- Automated tests against a local fixture site

## Screenshots 
<img width="1024" height="538" alt="image" src="https://github.com/user-attachments/assets/0a2b6208-ec6a-4bbc-8db0-bb2e48549bed" />
<img width="1024" height="470" alt="image" src="https://github.com/user-attachments/assets/5bd2df72-a87c-45b1-b1d1-3ea6a166a709" />
<img width="1024" height="563" alt="image" src="https://github.com/user-attachments/assets/434f4e26-ebdb-4c11-8857-e30d4b7d3e59" />
<img width="1024" height="176" alt="image" src="https://github.com/user-attachments/assets/c225bd23-433a-48c6-88bb-3167db40595b" />
