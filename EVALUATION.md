# Evaluation Plan and Results

**Project:** Proposal 32 — MobileWeb Shield: Progressive Web App Security Suite  
**Assignment:** Class 2, Group 17 | **Domain:** Mobile and Web Security  
**Team Allocation:**
- **Member A (Backend, Data & Authentication):** Chishti Shaheer
- **Member B (Security Engine & Evaluation Fixtures):** Bissam Iftikhar
- **Member C (Frontend, Reporting & QA Testing):** Ali Aznawar

---

## 1. How to Run Evaluation
```bash
python scripts/setup.py && python scripts/run.py test
```
Running the test suite executes all 36 automated unit and integration tests, measures engine latency, computes detection rates, and writes `docs/eval_metrics.json`. To capture raw test execution logs for the submission report:
```bash
python scripts/run.py test > docs/test_log.txt
```

---

## 2. Acceptance Criteria Verification
| Criterion | Target | How Verified | Status |
|---|---|---|---|
| Functional requirements FR-1..FR-7 demonstrable | All 7 | Automated test suite + interactive 10-15m demo walkthrough | **PASSED (7/7)** |
| Automated test pass rate | >= 80% | `pytest` full test suite (36/36 passing) | **PASSED (100%)** |
| Unresolved critical defects | 0 | Automated suites for CSRF, XSS, IDOR, SQLi, and secret exposure | **ZERO DEFECTS** |
| Rule-based security metrics | Coverage, FP, FN, latency | `tests/test_engine_metrics.py` -> `docs/eval_metrics.json` | **PASSED** |
| High-impact actions require authorization and confirmation | 6 actions | Server-side RBAC/ownership tests + `test_ui_high_impact_actions_require_confirmation` + manual demo step 7 | **PASSED** |
| Evidence mapping | 100% of claims | Every claim mapped to an automated test and log line | **VERIFIED** |

---

## 3. Mandatory Evaluation Cases (T1 - T6, T-final)

| ID | Scenario | Input | Expected Result | Evidence (Test / Verification) | Status |
|---|---|---|---|---|---|
| **T1** | **Offline/Online Conflict** | Edit from stale `base_version=1` after server moved to `v2`; replay identical `op_id` | `conflict` response with server copy preserved; replay yields `duplicate` without re-insert; DB stores ciphertext only | `test_T1_conflict_duplicate_and_ciphertext_only`, `test_note_sync_duplicate_idempotency` | **PASS** |
| **T2** | **Stolen Session Simulation** | Valid session cookie replayed with simulated abnormal User-Agent and IP | Anomaly score (80) >= threshold (50) -> immediate `REVOKE`; subsequent requests receive 401 `SESSION_REVOKED`; event audited | `test_T2_stolen_session` | **PASS** |
| **T3** | **Cache Poisoning Defenses** | Tampered hash, unlisted asset path, or `/api/*` path presented to cache verification | `DENY` decision (`HASH_MISMATCH`, `PATH_NOT_ALLOWLISTED`, `API_NEVER_CACHED`); legitimate SHA-256 yields `ALLOW` | `test_T3_cache_poisoning`, `test_cache_rules_unit`, `test_service_worker_cache_invalidation_logic` | **PASS** |
| **T4** | **XSS Injection Defenses** | 10 malicious tags (`<script>`, `onerror=`, `javascript:`, `data:text/html`, `vbscript:`, CSS `expression`, `<iframe>`, `<svg onload>`, entity bypass) + 9 benign tags | All malicious payloads rejected with exact indicator rule names; benign strings accepted; zero DOM sinks (`innerHTML`/`eval`) in client code; strict CSP enforced | `test_T4_xss_rejected_and_headers`, `test_xss_rule_metrics`, `test_xss_extended_vectors`, `test_xss_injection_evasion_rules`, `test_ui_client_js_safety` | **PASS** |
| **T5** | **Device Loss Response** | User initiates self-service device loss revocation; unauthorized user attempts cross-account revocation | All active sessions of target user immediately invalidated (HTTP 401); other users' sessions remain intact; cross-account revocation blocked with HTTP 403 | `test_T5_device_loss`, `test_remote_revocation_by_admin`, `test_session_isolation_and_revocation` | **PASS** |
| **T6** | **Responsive Accessibility** | Static HTML/CSS verification, responsive media queries, accessibility attributes | Valid `lang="en"`, `viewport`, `class="skip"`, labels for all form inputs/textareas, ARIA live regions, `:focus-visible` styles, >= 44px touch targets, `@media (prefers-reduced-motion)` | `test_T6_accessibility_static`, `test_ui_css_tokens_and_accessibility`, `test_ui_html_structure_and_forms` + manual checklist | **PASS** |
| **T-final** | **Stress, Misuse, and Restart Recovery** | Malformed JSON, oversized ciphertext (>128 KB), missing tokens, repeated submissions, server reboot | Controlled 422/413/401 responses with stable error codes; zero stack traces exposed; state successfully persists across server restart | `test_Tfinal_malformed_oversized_unauth_repeat_restart` | **PASS** |

---

## 4. Accessibility & Responsive Checklist (T6 Manual Audit)
- [x] **Keyboard navigation:** Full Tab and Shift+Tab traversal through all navigation tabs, input fields, and action buttons with high-contrast focus rings (`:focus-visible`).
- [x] **Skip link:** Hidden `.skip` link appears on first focus, directly bypassing the top navigation bar to `#main`.
- [x] **Mobile responsive (360px – 1020px):** Single-column fluid card layout on mobile; horizontal overflow prevented; audit table scrolls cleanly within its dedicated viewport.
- [x] **Form accessibility:** 100% of `<input>` and `<textarea>` elements are programmatically paired with explicit `<label for="...">` tags.
- [x] **Dynamic screen reader announcements:** Status banner leverages `role="status"` and `aria-live="polite"` for non-disruptive feedback.
- [x] **Reduced motion:** `@media (prefers-reduced-motion: reduce)` disables all CSS transitions and animations for users sensitive to motion.

---

## 5. Automated Test Inventory (36 Tests Total)

### Engine & Rule Metrics (`tests/test_engine_metrics.py`)
1. `test_xss_rule_metrics` — Validates 0 false positives, 0 false negatives, latency < 5ms.
2. `test_password_policy` — Verifies policy requirements (length, uppercase, lowercase, digit) and strength scoring.
3. `test_xss_extended_vectors` — Verifies detection of data URIs, VBScript, and CSS expression evasion vectors.
4. `test_cache_rules_unit` — Verifies unit logic for allowlist, hash comparison, and API cache prohibition.

### Mandatory Evaluation & Core Flows (`tests/test_evaluation.py`)
5. `test_fr1_pwa_installable_files` — PWA manifest, required icons (192, 512), and service worker presence.
6. `test_fr2_login_good_bad_and_logout` — Bcrypt authentication, credential verification, and session logout.
7. `test_login_rate_limit` — Brute-force protection with per-(IP, username) lockout and HTTP 429 response.
8. `test_T1_conflict_duplicate_and_ciphertext_only` — Concurrency conflict detection, idempotency, and ciphertext-only DB storage.
9. `test_note_delete_and_ownership` — Strict user ownership enforcement on note deletion.
10. `test_T2_stolen_session` — Stolen session anomaly scoring and automatic revocation.
11. `test_T3_cache_poisoning` — SHA-256 cache verification against manifest.
12. `test_T4_xss_rejected_and_headers` — Server-side XSS detection across all attack vectors.
13. `test_T5_device_loss` — Device loss emergency revocation flow.
14. `test_remote_revocation_by_admin` — Administrative remote session termination.
15. `test_T6_accessibility_static` — HTML/CSS accessibility and touch target validation.
16. `test_authorization_and_generic_denial` — RBAC enforcement and generic denial messages for restricted viewer.
17. `test_csrf_enforced` — CSRF token requirement on all state-changing requests.
18. `test_admin_config_change_traceable` — Administrative threshold configuration updates and audit traceability.
19. `test_audit_append_only_and_tamper_evident` — SQLite triggers preventing UPDATE/DELETE and hash chain verification.
20. `test_explain_fallback_without_key` — Offline rule-based audit event explanation.
21. `test_password_change_policy_and_session_revocation` — Password rotation with automatic revocation of concurrent sessions.
22. `test_audit_filtering` — Filtering audit events by action and outcome.
23. `test_Tfinal_malformed_oversized_unauth_repeat_restart` — Boundary limits, payload size constraints, and database re-initialization resilience.

### UI, Security & Isolation Enhancements (`tests/test_ui_and_security_enhancements.py`)
24. `test_ui_css_tokens_and_accessibility` — Validates modern CSS custom properties and accessibility rules.
25. `test_ui_html_structure_and_forms` — Enforces programmatic label pairing on all form inputs and password meter markup.
26. `test_ui_client_js_safety` — Verifies total absence of dangerous DOM sinks (`innerHTML`, `eval(`).
27. `test_password_policy_edge_cases` — Validates boundary lengths (9 vs 10 chars) and specific missing character classes.
28. `test_xss_injection_evasion_rules` — Tests complex evasion strings including SVG onload, JavaScript URIs, and data URIs.
29. `test_audit_log_filtering` — Validates combined action + outcome query filtering.
30. `test_csv_export_formula_injection_defense` — Tests neutralization of spreadsheet formula injection characters (`=+-@\t\r`).
31. `test_session_isolation_and_revocation` — Verifies cross-user session isolation and immediate 401 on revoked sessions.
32. `test_service_worker_cache_invalidation_logic` — Validates PWA service worker versioning and legacy cache purging.
33. `test_dashboard_tab_navigation_markup` — Validates tab navigation markup and module filter attributes.
34. `test_rate_limiter_multiple_ip_isolation` — Ensures IP-specific rate limiting prevents collateral lockouts across different clients.
35. `test_ui_high_impact_actions_require_confirmation` — Verifies two-step confirmation (no blocking browser dialogs) on device-loss, session revoke, note delete, conflict overwrite, password change, and threshold change.
36. `test_ui_admin_threshold_loaded_on_login` — Ensures the admin's current risk threshold is loaded immediately after login (not only after a page reload) and cleared on logout.

---

## 6. Quantitative Security Engine Metrics

Measured automatically via `tests/test_engine_metrics.py` and recorded in `docs/eval_metrics.json`:

| Metric | Result | Target Benchmark | Pass/Fail |
|---|---|---|---|
| **Total Test Count** | **36 / 36 passing** | >= 80% passing | **PASS (100%)** |
| **XSS Detection Rate** | **100% (10 / 10)** | 100% on malicious samples | **PASS** |
| **False Positive Rate** | **0% (0 / 9)** | 0% on benign samples | **PASS** |
| **False Negative Rate** | **0% (0 / 10)** | 0% on malicious samples | **PASS** |
| **Average Decision Latency** | **< 0.01 ms (~0.0057 ms)** | < 5.0 ms | **PASS (99.8% under budget)** |
| **Active Detection Rules** | **8 signature regexes** | Multi-vector coverage | **PASS** |
| **Audit Hash Chain Integrity** | **Tamper-Evident** | Zero silent modifications permitted | **PASS** |

---

## 7. Known Limitations & Responsible Disclosure
1. **Signature-Based Rule Engine:** The text scanner relies on curated regular expressions. In a production enterprise deployment, defense-in-depth requires contextual encoding (e.g. DOMPurify) and Content Security Policy enforcement (which MobileWeb Shield implements via `script-src 'self'`).
2. **In-Memory Rate Limiting:** The login rate limiter is kept in application memory for zero external dependencies. In multi-instance server deployments, this would be backed by Redis or an API gateway.
3. **Session Risk Heuristics:** Stolen-session detection evaluates User-Agent hash changes and IP migrations. While highly effective against casual session hijacking, sophisticated attackers on the same network subnet require hardware-backed WebAuthn device binding.
4. **Advisory AI Explanations:** Gemini 2.5 Flash explanations are strictly informative for security reviewers; authorization and allow/deny decisions remain 100% deterministic and enforced by the core Python security engine.
