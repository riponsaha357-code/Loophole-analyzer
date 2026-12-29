# Project Presentation & Viva Guide: Website Security Loophole Analyzer
**Internship Project for ZABINGO SOFTWARES**

---

## 1. Project Overview & Objectives
* **Title:** Website Security Loophole Analyzer
* **Goal:** A lightweight, passive web security misconfiguration analyzer designed to evaluate public websites for common vulnerabilities without intrusive or harmful actions.
* **Core Philosophy:** Strictly read-only, non-invasive, safe testing boundaries with enterprise-grade SSRF (Server-Side Request Forgery) protection.

---

## 2. Architecture & Tech Stack
* **Language:** Python 3.10+
* **Web Interface:** Streamlit (clean UI with metrics, categorized expanders, and history tab)
* **Concurrency:** `ThreadPoolExecutor` running all 8 security checks in parallel with a shared `requests.Session` (HTTP connection pooling)
* **Storage:** Dual-mode persistence — **MongoDB** with automatic fallback to local structured **JSON files** (`scans/`)
* **Parsing & Crypto:** `BeautifulSoup4` for HTML DOM parsing; standard library `ssl` and `socket` for low-level TLS handshake inspection

---

## 3. The 8 Security Checks
1. **HTTPS Availability:** Verifies TLS transport using HEAD/GET probes; flags insecure HTTP URLs.
2. **SSL/TLS Certificate:** Examines certificate validity and flags expired certs (High) or certs expiring within 30 days (Medium).
3. **Security Headers:** Inspects for 5 critical defensive headers: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, and Referrer-Policy.
4. **Cookie Security:** Analyzes `Set-Cookie` directives for missing `Secure`, `HttpOnly`, and `SameSite` flags.
5. **Server Information Disclosure:** Flags technology banners (e.g. `Server: Apache/2.4.41`, `X-Powered-By: PHP/7.4.3`) exposing exact version numbers.
6. **Directory Listing:** Safely probes approved paths (`/images/`, `/uploads/`, `/static/`) for web server index directory leaks.
7. **Sensitive File Exposure:** Probes paths like `/.env` and `/.git/HEAD` with content-matching heuristics (without storing sensitive values).
8. **Mixed Content:** Parses HTML DOM on HTTPS pages to detect insecure `http://` subresources (`img`, `script`, `link`).

---

## 4. Safe Testing & SSRF Defenses (Mandatory Criteria)
* **Hostname & IP Filtering:** Rejects `localhost`, private RFC1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.1`), link-local, and cloud metadata (`169.254.169.254`).
* **DNS Resolution Check:** Resolves domain before connection; rejects if the IP maps to a private or blocked range.
* **Redirect Re-validation:** Evaluates every HTTP redirect hop against safety rules before following.
* **Safe Thresholds:** 5-second timeouts, 256 KB response body cap, and maximum 5 redirects.

---

## 5. Acceptance Criteria Checklist & Test Results
* **Automated Test Suite:** 10/10 unit tests passing (`python -m unittest test_scanner.py`).
* **Downloadable Reports:** Clean, self-contained HTML reports with severity badges and disclaimers.
* **Error Resilience:** Timeouts and unreachable domains produce structured `Error` (Info) findings rather than application crashes.

---

## 6. Key Learnings & Future Enhancements
* **Learnings:** Deepened knowledge of HTTP response security semantics, SSRF mitigation nuances, thread-safe network requests, and Streamlit state management.
* **Future Scope:** Adding PDF report generation via ReportLab, automated sub-page crawling, and CSP policy quality scoring (evaluating `unsafe-inline` or wildcards).
