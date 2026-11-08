# MobileWeb Shield: Progressive Web App Security Suite
**Class 2, Group 17 | Proposal 32 | Domain: Mobile and Web Security**

A mobile-first, installable Progressive Web Application (PWA) with a Python FastAPI backend and a SQLite data store. It demonstrates **secure offline storage, zero-trust session management, an integrity-checked cache and update policy, remote session revocation, emergency device-loss response, and a tamper-evident audit trail with AI explanations**.

Every security decision (allow/deny, anomaly score, conflict resolution, or verification result) returns explicit rule identifiers, threshold parameters, and engine versions, ensuring complete audit reproducibility.

---

## Team Allocation (Group 17)
- **Member A (Backend, Database & Authentication):** Chishti Shaheer (`ChishtiShaheer`)
- **Member B (Security Engine & Evaluation Fixtures):** Bissam Iftikhar (`bissamiftikhar`)
- **Member C (Frontend PWA, UI Design & QA Testing):** Ali Aznawar (`Ali-Aznawar`)

---

## 1. Quick Start Guide

### Prerequisites
- Python 3.10+ (tested on Python 3.14.9)
- Modern web browser (Chrome, Chromium, Firefox, Edge, or Zen Browser)
- (Optional) Docker & Docker Compose

### 3-Step Setup
```bash
# 1. Setup virtual environment, dependencies, and environment files
python scripts/setup.py

# 2. Start the Backend API (Terminal 1 - http://127.0.0.1:8000)
python scripts/run.py backend

# 3. Start the Frontend Reverse-Proxy Server (Terminal 2 - http://127.0.0.1:5173)
python scripts/run.py frontend
```
Navigate to **http://127.0.0.1:5173** in your browser.

> [!NOTE]
> The frontend server on port 5173 acts as a same-origin reverse proxy for `/api` to port 8000. This ensures `HttpOnly`, `SameSite=Strict` session cookies function seamlessly without cross-origin complications.

### Running Automated Tests
```bash
python scripts/run.py test
```
Executes all **36 automated tests** (~40s), generates `docs/eval_metrics.json`, and records full results in `docs/test_log.txt`.

### Docker Deployment (Optional)
```bash
docker compose up --build
```
Publishes only the frontend port (5173); the internal backend (8000) remains isolated in the internal bridge network.

---

## 2. Seeded Accounts & Role-Based Access Control (RBAC)

| Role | Username | Seeded Password | Permissions & Capabilities |
|---|---|---|---|
| **Administrator** | `admin` | `Admin#Shield2026` | Full system access: configure risk thresholds, inspect tamper-evident audit logs, verify hash chain, export sanitized CSV, invoke AI explanations, manage notes, and terminate any user's sessions. |
| **Analyst (Operator)** | `analyst` | `Analyst#Shield2026` | Operational workflow: client-side encrypted vault, offline note queue, version conflict resolution, stolen session anomaly simulation, and cache integrity verification. |
| **Restricted Viewer** | `viewer` | `Viewer#Shield2026` | End-user inspection: login, own session review, and read-only aggregate system report (`/api/report`). Strictly denied access to notes and audit logs (HTTP 403). |

---

## 3. Layered Security Architecture

The suite strictly adheres to a 5-layer separation of concerns:
```
+-------------------------------------------------------------------------+
| Layer 1: Presentation & Client PWA (frontend/)                          |
| HTML5, Responsive CSS, Web Crypto (AES-GCM-256), Service Worker, LocalQ |
+------------------------------------+------------------------------------+
                                     | Same-origin reverse proxy (/api)
+------------------------------------v------------------------------------+
| Layer 2: API & Service Layer (backend/app/main.py)                      |
| FastAPI, Bcrypt auth, RBAC, CSRF validation, rate limiting, safe errors |
+------------------+----------------------------------+-------------------+
                   |                                  |
+------------------v---------------+  +---------------v-------------------+
| Layer 3: Security Engine         |  | Layer 4: Repository Layer         |
| (backend/app/security_engine.py) |  | (backend/app/db.py)               |
| Pure, independently testable     |  | Parameterized SQLite, triggers    |
| XSS rules, risk heuristics,      |  | enforcing append-only audit trail |
| conflict policy, cache check     |  | with cryptographic hash chain     |
+----------------------------------+  +-----------------------------------+
                   |
+------------------v------------------------------------------------------+
| Layer 5: Test Fixtures & AI Assistance                                  |
| (tests/fixtures/samples.json, backend/app/explain.py)                   |
| Curated adversarial/benign payloads, optional Gemini 2.5 Flash fallback |
+-------------------------------------------------------------------------+
```

### 7-Stage Working Sequence
1. **Installable PWA (FR-1):** Validates device context, registers service worker with cache integrity, and provides standalone offline capability.
2. **Secure Login (FR-2):** Enforces bcrypt password validation with constant-time dummy hashing, rate-limiting lockout, and issues zero-trust sessions with CSRF tokens.
3. **Encrypted Local Notes (FR-3):** Client encrypts data using PBKDF2 (310,000 iterations) and AES-GCM-256. Passphrase never touches the network; server stores ciphertext only.
4. **Offline Queue (FR-4):** Queues operations during connectivity loss and syncs using optimistic concurrency control with automatic conflict detection.
5. **Cache/Update Policy (FR-5):** Enforces SHA-256 allowlist verification against the server manifest before caching any asset; `/api` is strictly never cached.
6. **Remote Session Revocation (FR-6):** Evaluates anomaly scoring on IP/UA shifts; provides single-session termination, automatic revocation on password change, and emergency device-loss response.
7. **Audit View (FR-7):** Displays append-only, hash-chained security events with explainable rule details, AI/rule-based explanations, and formula-injection-safe CSV export.

---

## 4. User and Administrator Walkthrough Guide

### For the Operator / Analyst:
1. **Accessing the Vault:** Sign in as `analyst`. Click the **Vault** tab.
2. **Encrypting a Note:** Enter a strong local passphrase (e.g. `MyVaultSecret!`), a public tag (`Meeting Q4`), and sensitive note text. Click **Save note (queued)**.
3. **Offline Operation:** In browser DevTools > Network, select **Offline**. Create and edit notes. Notice the **Pending queue** counter increments. Re-enable network; click **Sync now** or wait for the automatic flush.
4. **Handling Conflicts:** If a note was modified concurrently on another device, MobileWeb Shield identifies the version mismatch, marks the note with `CONFLICT`, preserves the server copy, and presents an *Overwrite server with mine* override option.
5. **Session Risk Simulation:** Open the **Tools** tab. Run *Stolen-session simulation* to observe how deviations in simulated User-Agent or IP address trigger heuristic scoring (`FLAG` or `REVOKE`).

### For the Administrator:
1. **Risk Policy Configuration:** Sign in as `admin`. Open the **Audit Trail** tab. The current risk threshold is shown as soon as you sign in. Change it (e.g. `50`) and click **Save threshold**, then confirm. All changes are recorded in the audit log.
2. **Inspecting Audit Events:** Click **Load audit log**. Filter events by Action (`LOGIN`, `NOTE_SYNC`) or Outcome (`OK`, `DENIED`, `WARN`).
3. **Verifying Tamper-Evidence:** Click **Verify chain**. The system walks the SHA-256 hash chain and confirms that zero records have been altered, inserted, or removed.
4. **Explaining Events:** Click **Explain** next to any audit entry. MobileWeb Shield uses Gemini (or the built-in deterministic rule engine fallback) to deliver a clear 4-sentence summary of the security event.
5. **Exporting Data:** Click **Export CSV**. The server streams an audit export sanitized against spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`).
6. **Emergency Device Revocation:** In the **Sessions** tab, click **I lost a device: revoke ALL my sessions** to immediately purge all active tokens across all devices.

> [!NOTE]
> **High-impact actions use two-step confirmation.** Device-loss revocation, single-session revocation, note deletion, *Overwrite server with mine*, password change, and risk-threshold changes all require a second click on the red **Confirm: …?** button within 5 seconds. Pressing `Esc`, moving focus away, or waiting cancels the action. No browser dialogs are used.

---

## 5. Reproducible 10–15 Minute Demonstration Script

| Step | Action | Expected Demonstration Behavior |
|:---:|---|---|
| **1** | Log in as `analyst` | Session established, CSRF token issued, status announces "Logged in". |
| **2** | Save encrypted note | Passphrase derives AES-GCM-256 key; ciphertext synced; DB inspection verifies plaintext is absent. |
| **3** | Test XSS rejection (T4) | Enter tag `<script>alert(1)</script>`. Server rejects with `XSS_DETECTED` and rule indicators. |
| **4** | Test offline queue (T1) | Toggle DevTools *Offline*. Save note -> queue = 1. Toggle *Online* -> auto-sync completes. |
| **5** | Test cache integrity (T3) | Under Tools, verify `/app.js` with fake hash `deadbeef` -> `DENY (HASH_MISMATCH)`. |
| **6** | Test stolen session (T2) | Simulate abnormal User-Agent in Tools -> score exceeds threshold -> session auto-revoked. |
| **7** | Emergency device loss (T5) | Click *I lost a device* once -> button arms as *Confirm: revoke ALL sessions and sign out?* (press `Esc` to show cancel). Click again -> all analyst sessions terminated; report viewer remains unaffected. |
| **8** | Admin audit & verify (FR-7) | Log in as `admin`. Open audit trail, click *Verify chain* -> `valid: true`. Click *Export CSV*. |

---

## 6. Security Controls & Mitigations Summary

- **Authentication:** Bcrypt password hashing (12 work factor) with timing-equalized dummy verification.
- **Session Protection:** Random 256-bit cryptographically secure tokens stored hashed (SHA-256), `HttpOnly`, `SameSite=Strict` cookies, idle timeouts.
- **CSRF Defense:** Cryptographic CSRF tokens validated via constant-time comparison on all state-changing endpoints.
- **Input Validation & Sanitization:** Server-side Pydantic models, body limit capped at 128 KB, 50 ops/sync ceiling, stable HTTP status codes (401, 403, 413, 422, 429).
- **Defense in Depth:** Zero DOM sinks (`innerHTML`, `eval(`) in client code, strict CSP (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`.
- **Database Hardening:** 100% parameterized queries; SQLite triggers preventing UPDATE or DELETE on audit logs.
- **High-Impact Action Confirmation:** Server-side authorization plus a client-side two-step confirmation (arm, then confirm within 5s) on device-loss revocation, session revocation, note deletion, conflict overwrite, password change, and threshold changes.
- **Export Safety:** Leading formula triggers (`=`, `+`, `-`, `@`, `\t`, `\r`) stripped from user-controlled export columns.

---

## 7. Limitations and Ethics Statement
- **Educational / Demonstration Scope:** Designed as an educational security suite running locally. Production deployment requires TLS termination (`COOKIE_SECURE=1`), distributed rate limiting (e.g. Redis), and external database replication.
- **Cryptographic Boundary:** Passphrase loss results in permanent, unrecoverable data loss by mathematical design (no server backdoor).
- **Inert Test Payloads:** All evaluation strings in `tests/fixtures/samples.json` are benign and non-destructive, strictly executed against the local test harness.
- **Privacy Preservation:** Gemini AI audit explanations receive strictly pre-redacted metadata; secrets, passwords, and raw session tokens are never transmitted to external APIs.

---

## 8. Troubleshooting & Maintenance
- **Backend Unavailable (HTTP 502):** Ensure the backend is running on port 8000 before accessing port 5173.
- **Port Conflict:** Modify `FRONTEND_PORT` or `BACKEND_URL` in `.env` if ports 5173 or 8000 are in use.
- **Reset Database:** Stop servers and remove `data/mobileweb.db*`. Restarting the backend automatically re-seeds default roles and settings.
- **PWA Service Worker Reset:** Open browser DevTools > Application > Service Workers > click **Unregister**, or press `Ctrl + Shift + R` to fetch clean assets.
