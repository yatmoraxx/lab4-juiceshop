# Lab 4: Active Web Application Attack — OWASP Juice Shop

**Name:** Muhammad Hayat Bin Abdullah
**Class / ID:** 52215226009
**Course:** IKB21403 Vulnerability Analysis
**Date:** 5 December 2026

> **Scope & ethics:** All testing was performed against a **deliberately vulnerable
> training application (OWASP Juice Shop)** running on an **isolated local lab** that I
> control. No real applications, websites, or third-party systems were targeted. Attack
> surface was limited to the web service (HTTP). This work is for educational purposes only.

---

## 1. Target Setup (Victim)

| Item | Detail |
|---|---|
| Application | OWASP Juice Shop (intentionally vulnerable web app) |
| Deployment | Docker container on the local machine |
| Command | `sudo docker run -d -p 3000:3000 bkimminich/juice-shop` |
| URL | `http://127.0.0.1:3000` |
| Target IP | `127.0.0.1` (localhost) |
| Open port | `3000/tcp` (HTTP) |

![Docker setup](s1_docker_setup.png)
![Juice Shop running in browser](s2_juiceshop_browser.png)

## 2. Own Host (Attacker)

| Item | Detail |
|---|---|
| OS | Kali Linux (VirtualBox VM) |
| Interface | `eth1` (NAT) |
| Attacker IP | `10.0.3.15` |

![Attacker host - ip a](s3_attacker_ip.png)

---

## 3. Active Footprinting (Active Reconnaissance)

**Definition.** *Active* footprinting means directly interacting with the target to gather
information (sending packets, requests, or probes), unlike *passive* footprinting which
only uses public third-party sources. Six active footprinting activities were performed
against the Juice Shop target at `127.0.0.1:3000`.

### Activity 1 — Host Discovery (ping)

```bash
ping -c 4 127.0.0.1
```

**Finding:** Replies with `ttl=64` (Linux), 0% packet loss — target is alive.
**Explanation:** Confirms connectivity before scanning; TTL 64 is the Linux default,
matching the Juice Shop Linux container.

### Activity 2 — Port & Service Scan (Nmap)

```bash
sudo nmap -sV -p- 127.0.0.1
```

**Finding:**
```
PORT      STATE SERVICE VERSION
3000/tcp  open  ppp?            <- Juice Shop web app (Node.js)
38447/tcp open  http    Golang net/http server
```
**Explanation:** Port **3000** is the Juice Shop application. Nmap flagged it as
"unrecognized" because Juice Shop returns custom HTTP responses, but `-p-` (all 65535
ports) confirmed 3000 is open and is the main target.

![Activity 1 & 2 - ping + nmap](f1_ping_nmap.png)

### Activity 3 — Web Technology Fingerprinting (WhatWeb)

```bash
whatweb http://127.0.0.1:3000
```

**Finding:** `[200 OK] HTML5, Title[OWASP Juice Shop], Script[module],
UncommonHeaders[access-control-allow-origin, x-recruiting], X-Frame-Options[SAMEORIGIN]`
**Explanation:** Confirms the target is **OWASP Juice Shop**, a JavaScript (module)
single-page app. The permissive `access-control-allow-origin` and `x-recruiting` header
are early leads worth investigating.

![Activity 3 - whatweb](f2_whatweb.png)

### Activity 4 — Directory & Content Enumeration (Gobuster)

```bash
gobuster dir -u http://127.0.0.1:3000 -w /usr/share/wordlists/dirb/common.txt --exclude-length 9984
```

> **Note:** Juice Shop is a Single Page App that returns `200` (length 9984) for *every*
> path, triggering a "wildcard" warning. `--exclude-length 9984` filters out that default
> page so only real endpoints remain.

**Finding:**
```
/ftp          (Status: 200) [Size: 11327]   <- exposed file directory
/robots.txt   (Status: 200) [Size: 28]
/assets       (Status: 301) [--> /assets/]
/media        (Status: 301) [--> /media/]
/video        (Status: 200)
/api  /rest  /profile  /promotion  /restore ...  (Status: 500)
```
**Explanation:** Revealed real endpoints behind the SPA. `/ftp` (a browsable file
directory) and the `/api` / `/rest` routes are prime attack surfaces; the `500` responses
confirm those routes exist but reject malformed requests.

![Activity 4 - gobuster](f3_gobuster.png)

### Activity 5 — Web Vulnerability Scan (Nikto)

```bash
nikto -h http://127.0.0.1:3000
```

**Finding:**
- `Access-Control-Allow-Origin: *` — **permissive CORS** (any origin can read responses).
- Uncommon header `x-recruiting: /#/jobs`.
- `/robots.txt` contains 1 entry to review.

**Explanation:** The wildcard CORS policy is a real misconfiguration. (Nikto stopped early
at its error limit because the SPA returns `200` for every path; the findings above were
still captured.)

![Activity 5 - nikto](f4_nikto.png)

### Activity 6 — Manual Endpoint & File Probing (curl)

```bash
curl -I http://127.0.0.1:3000
curl http://127.0.0.1:3000/robots.txt
curl http://127.0.0.1:3000/ftp
```

**Finding:**
- Headers: `HTTP/1.1 200 OK`, `Access-Control-Allow-Origin: *`, `X-Frame-Options: SAMEORIGIN`, `X-Recruiting: /#/jobs`.
- `robots.txt`: `User-agent: *` / `Disallow: /ftp` — the app *tries* to hide `/ftp`.
- `/ftp` is still fully browsable and exposes sensitive files: `coupons_2013.md.bak`,
  `package.json.bak`, `package-lock.json.bak`, `incident-support.kdbx`,
  `suspicious_errors.yml`, `encrypt.pyc`, `eastere.gg`, `acquisitions.md`.

**Explanation:** A **Sensitive File Exposure** finding. Although `robots.txt` disallows
`/ftp`, that only asks crawlers to skip it — it gives no real protection, and the directory
(including `.bak` backups and a `.kdbx` password database) is directly downloadable.

![Activity 6 - curl headers + robots](f5_curl.png)
![Activity 6 - /ftp directory listing](f6_curl_ftp.png)

### Active Footprinting Summary

| # | Activity | Tool | Key finding |
|---|----------|------|-------------|
| 1 | Host discovery | ping | Host alive, TTL 64 (Linux) |
| 2 | Port & service scan | nmap | Port 3000 open (Juice Shop), 38447 open |
| 3 | Tech fingerprint | whatweb | OWASP Juice Shop, permissive CORS seen |
| 4 | Directory enumeration | gobuster | `/ftp`, `/api`, `/rest`, `/assets`, `/media` |
| 5 | Vulnerability scan | nikto | CORS `*`, x-recruiting header |
| 6 | Manual probing | curl | `/ftp` exposes `.bak` + `.kdbx` sensitive files |

---

## 4. Findings, Evidence & Analysis

### Finding 1 — Hidden Score Board exposed (Broken Access Control)

| Field | Detail |
|---|---|
| Method | Direct URL access to an undocumented admin page |
| URL | `http://127.0.0.1:3000/#/score-board` |
| Observation | The internal "Score Board" page loaded without any authentication. |
| Interpretation | A sensitive internal page is reachable by any anonymous user. It does **not** prove full compromise, but shows the app fails to hide/guard internal routes. |
| Confidence | Confirmed (page rendered directly) |
| Limitation | This is an intentional challenge page; in a real app the impact depends on what the hidden page exposes. |
| Mitigation | Enforce authentication/authorization on internal routes; do not rely on "hidden" URLs for security. |

![Score board](v1_scoreboard.png)

### Finding 2 — SQL Injection → Admin login bypass (Broken Authentication)

| Field | Detail |
|---|---|
| Method | SQL injection in the login form |
| Payload (Email) | `admin@juice-sh.op'--` |
| Password | any value (e.g. `test`) |
| Observation | Logged in as **admin@juice-sh.op** without the real password. Juice Shop confirmed the challenge *"Login Admin"* was solved. |
| Interpretation | The login query is built by string concatenation, so the `'--` comment truncates the password check. This is a critical authentication bypass. |
| Confidence | Confirmed (logged in as admin + success banner) |
| Limitation | Tested on a known-vulnerable app; the exact payload is app-specific. |
| Mitigation | Use **parameterized queries / prepared statements**; never concatenate user input into SQL; apply least-privilege DB accounts. |

![Login Admin success banner](v2_sqli_login.png)
![Logged in as admin](v3_logged_in_admin.png)

### Finding 3 — DOM-based Cross-Site Scripting (XSS)

| Field | Detail |
|---|---|
| Method | Injected an iframe payload into the search field |
| Payload | `` <iframe src="javascript:alert(`xss`)"> `` |
| URL | `http://127.0.0.1:3000/#/search?q=...` |
| Observation | A JavaScript `alert("xss")` pop-up executed in the browser. |
| Interpretation | User input is written into the DOM without sanitisation/encoding, allowing arbitrary script execution. In a real app this could steal sessions/cookies or perform actions as the victim. |
| Confidence | Confirmed (alert pop-up fired) |
| Limitation | This is a reflected/DOM XSS in a controlled field; stored XSS was not tested. |
| Mitigation | Output-encode all user input; sanitise HTML; apply a strict **Content-Security-Policy**. |

![XSS alert popup](v4_xss_popup.png)

### Finding 4 — Missing security headers (Security Misconfiguration)

| Field | Detail |
|---|---|
| Source | nikto (Activity 5) |
| Observation | Missing headers: `Content-Security-Policy`, `Strict-Transport-Security`, `Referrer-Policy`, `Permissions-Policy`. |
| Interpretation | Absence of these headers increases exposure to XSS, clickjacking, and information leakage. Not an exploit by itself, but weakens defence-in-depth. |
| Confidence | Confirmed (reported by nikto) |
| Limitation | Header presence does not guarantee correct configuration; manual review still needed. |
| Mitigation | Add the missing response headers (CSP, HSTS, Referrer-Policy, Permissions-Policy). |

*Evidence: see the nikto output in Activity 5 (`f4_nikto.png`).*

### Finding 5 — Permissive CORS & exposed paths (Information Disclosure)

| Field | Detail |
|---|---|
| Source | whatweb + nikto + curl (Activities 3, 5, 6) |
| Observation | `Access-Control-Allow-Origin: *` (any origin allowed); `/ftp` is browsable and exposes sensitive files (`.bak` backups, `incident-support.kdbx`); `x-recruiting` header points to `/#/jobs`. |
| Interpretation | A wildcard CORS policy can allow other sites to read responses; the exposed `/ftp` directory leaks real files (confirmed by curl in Activity 6). |
| Confidence | Confirmed (`/ftp` contents retrieved directly) |
| Limitation | `/ftp` is an intentional challenge folder in Juice Shop; in a real app this would be a serious data leak. |
| Mitigation | Restrict CORS to trusted origins; remove/lock down exposed directories. |

*Evidence: see the `/ftp` listing in Activity 6 (`f6_curl_ftp.png`).*

---

## 5. Threat Intelligence / Reputation Check

### VirusTotal

Searched `http://127.0.0.1:3000` on VirusTotal — **no detections / no community data**.

![VirusTotal](t1_virustotal.png)

*Interpretation:* `localhost` is not a public, internet-reachable host, so VirusTotal has
no scan data for it. This is **expected** for a local lab target and does **not** mean the
app is safe — it only means there is no public threat intel for a private address.

### AbuseIPDB

Checked `127.0.0.1` on AbuseIPDB — shows **2,191 reports** (categories: DDoS, Web App Attack, Brute-Force).

![AbuseIPDB](t2_abuseipdb.png)

*Interpretation:* `127.0.0.1` is **everyone's own loopback address**, so these "reports" are
bogus/test submissions, not real intelligence about *my* target. This is a good reminder that
reputation tools must be read in context — a loopback or shared address gives **meaningless**
results. For a real public target, AbuseIPDB/VirusTotal would give useful reputation data.

---

## 6. Limitations

- Testing was limited to the **web layer (HTTP, port 3000)** of a single, intentionally
  vulnerable application in an isolated lab.
- Findings reflect point-in-time results; some scanner output (nikto) may contain false positives.
- Reputation tools (VirusTotal, AbuseIPDB) returned no meaningful data because the target is a
  **local/loopback address**, not a public host.
- No destructive actions (data deletion, DoS) were performed.

## 7. Conclusion

The OWASP Juice Shop target was assessed at the web layer, starting with **six active
footprinting activities** (ping, nmap, whatweb, gobuster, nikto, curl) that mapped the
attack surface and exposed `/ftp`. Three vulnerabilities were then **confirmed by direct
exploitation** — an exposed internal Score Board (broken access control), a **SQL-injection
admin-login bypass** (broken authentication), and a **DOM-based XSS** — supported by scanner
findings of missing security headers and a permissive CORS policy. Each finding includes a
recommended mitigation. All work was performed ethically against an authorized, deliberately
vulnerable lab target.
