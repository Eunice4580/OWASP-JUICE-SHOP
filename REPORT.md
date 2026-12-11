# Penetration Test Report — OWASP Juice Shop

**Target:** OWASP Juice Shop (bkimminich/juice-shop), Docker image `bkimminich/juice-shop`, run locally on `http://localhost:3000`
**Tester:** Eunice Mwendwa
**Scope:** Local Docker instance, authorized self-testing lab only

## Executive Summary
Three chained vulnerabilities were identified that together allow an unauthenticated
attacker to bypass authentication as an administrator, reach privileged
administrative functionality, and exfiltrate the full list of registered users —
demonstrating a complete account-takeover-to-data-exfiltration chain.

## Finding 1: DOM-Based Cross-Site Scripting (XSS)
**Severity:** Medium
**OWASP Category:** A03:2021 – Injection

**Location:** Search feature, `q` parameter (`/#/search?q=`)

**Reproduction Steps:**
1. Navigate to `http://localhost:3000`.
2. Enter the following into the search bar: `<img src=x onerror=alert('XSS')>`
3. Observe a JavaScript alert box execute immediately.

**Evidence:** See `evidence/01-xss-alert.png`. DOM inspection confirmed the
payload was rendered as a live `<img>` element (`<b>och7331</b>` test case
also confirmed in DOM via `document.querySelectorAll`), not escaped text.

**Root Cause:** User-supplied search input is rendered into the DOM without
sanitization, allowing arbitrary HTML/JS injection.

**Remediation:** Sanitize all user input before DOM insertion (e.g. Angular's
`DomSanitizer` with strict settings, or a library like DOMPurify). Apply a
Content-Security-Policy header to restrict inline script execution as
defense-in-depth.

## Finding 2: SQL Injection — Authentication Bypass
**Severity:** Critical
**OWASP Category:** A03:2021 – Injection

**Location:** Login form, email field

**Reproduction Steps:**
1. Navigate to `/#/login`.
2. In the email field, enter: `' or 1=1--`
3. Enter any value in the password field.
4. Submit — the application logs in as the first user in the database
   (`admin@juice-sh.op`).

**Evidence:** See `evidence/02-admin-login.png`. Decoded JWT from
`localStorage` confirms authentication as `id: 1, email: "admin@juice-sh.op",
role: "admin"` (`evidence/03-jwt-decode.png`).

**Root Cause:** The login query concatenates user input directly into a SQL
statement instead of using parameterized queries, allowing the WHERE clause
to be manipulated.

**Remediation:** Use parameterized queries / an ORM with bound parameters for
all database access. Never concatenate user input into SQL strings.

**Additional observation:** The JWT payload also exposes the admin's
password hash (MD5) in plaintext within the token body. JWTs are only
base64-encoded, not encrypted, so any script with access to `localStorage`
(e.g. via Finding 1) can read it — this is a secondary exposure
(A02:2021 – Cryptographic Failures) that extends the XSS impact.

## Finding 3: Broken Access Control — Admin Panel Exposure
**Severity:** High
**OWASP Category:** A01:2021 – Broken Access Control

**Location:** `/#/administration`

**Reproduction Steps:**
1. Using the admin session from Finding 2, navigate to
   `http://localhost:3000/#/administration`.
2. Observe the full registered user table and customer feedback data load
   with no additional authorization check.

**Evidence:** See `evidence/04-admin-panel.png` and
`evidence/05-api-response.png` (raw API response).

**Root Cause:** Authorization is enforced only via client-side routing, not
on the backend API endpoint(s) serving this data.

**Remediation:** Enforce role checks server-side on every API endpoint,
independent of the frontend route guard. Apply least-privilege principles
and audit all `/api/` and `/rest/` routes for missing authorization checks.

## Business Impact
Chained together, these three findings allow any unauthenticated visitor to:
(1) bypass login entirely via SQL injection and assume the administrator's
identity, (2) use that session to reach administrative functionality with no
further access control, and (3) extract the full list of registered user
emails and feedback data. In a production system holding real customer data,
this chain alone constitutes a full data breach with no attacker
authentication required beyond a single crafted login request — demonstrating
how an injection flaw with "critical" severity in isolation becomes
catastrophic once combined with a broken access-control layer downstream.
