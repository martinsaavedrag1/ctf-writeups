# Surfer — Server-Side Request Forgery (SSRF)

## Overview
- **Platform:** TryHackMe
- **Room:** Surfer
- **Category:** Web / Server-Side Request Forgery (SSRF)
- **Difficulty:** Easy
- **OPSEC & Compliance:** All flags (`THM{REDACTED}`), internal IP addresses, session cookies, and direct task answers have been redacted in accordance with platform rules.

## 1. Enumeration & Discovery
- Inspected public discovery files (`/robots.txt`), identifying a disallowed backup path (`/backup/chat.txt`).
- Reviewed `/backup/chat.txt`, which surfaced operational context regarding an internal PDF export feature (`export2pdf`), an internal administrative service hosting restricted content, and weak credential habits.

## 2. Authentication & Application Mapping
- Authenticated into the web application login portal (`verify.php`) using weak credentials referenced in the leaked internal notes.
- Mapped the authenticated dashboard, identifying recent activity logs referencing `/internal/admin.php` and a PDF export endpoint (`export2pdf.php`) running on Apache/PHP with TCPDF.

## 3. SSRF Analysis (`export2pdf.php`)
- Captured the `POST` request to `/export2pdf.php` (`application/x-www-form-urlencoded`) containing the `url` parameter.
- Verified that the server-side PDF generator fetches the target URL from the server's own network context rather than the client browser.
- Issued an authenticated `POST` request via `curl` using the active session cookie (`Cookie: PHPSESSID=<REDACTED>`) to retrieve the generated PDF (`200 OK`, `application/pdf`).
- Inspected the decompressed PDF content stream to confirm server-side access to `http://127.0.0.1/internal/admin.php` and validate retrieval of the flag (`THM{REDACTED}`).

## 4. Impact & Defensive Remediation
- **Impact:** Passing user-controlled URLs to a server-side HTTP client allows access to local loopback (`127.0.0.1`) and internal services that rely solely on network boundary assumptions.
- **Remediation:**
  - Enforce an explicit allowlist of permitted schemes (`http`/`https`) and target hosts/domains.
  - Resolve hostnames server-side and block loopback (`127.0.0.0/8`, `::1`), link-local, and RFC1918 private address ranges prior to initiating requests.
  - Disable arbitrary HTTP redirects or re-validate every redirect target against the allowlist and IP block rules.
  - Require explicit authentication and authorization controls on administrative endpoints regardless of source IP.
