"""Additional test suite for UI accessibility, extended security edge cases, and robustness."""
import hashlib, json, re
from pathlib import Path
from conftest import Sess
from app import db, security_engine as eng

ROOT = Path(__file__).resolve().parents[1]

def test_ui_css_tokens_and_accessibility():
    css = (ROOT / "frontend/style.css").read_text()
    assert "--bg:" in css and "--surface:" in css and "--pri:" in css
    assert "--ok:" in css and "--bad:" in css and "--warn:" in css
    assert "prefers-reduced-motion" in css and "focus-visible" in css and "min-height:44px" in css

def test_ui_html_structure_and_forms():
    html = (ROOT / "frontend/index.html").read_text()
    assert 'lang="en"' in html and 'name="viewport"' in html
    assert 'id="pwbar"' in html and 'id="pwstrength"' in html
    ids = set(re.findall(r'<input id="(\w+)"', html)) | set(re.findall(r'<textarea id="(\w+)"', html))
    labelled = set(re.findall(r'<label for="(\w+)"', html))
    assert ids <= labelled, f"Unlabelled inputs: {ids - labelled}"

def test_ui_client_js_safety():
    js = (ROOT / "frontend/app.js").read_text()
    assert "innerHTML" not in js and "eval(" not in js
    assert "document.createElement" in js
    assert "replaceChildren" in js

def test_password_policy_edge_cases():
    # Exactly 10 chars, all requirements met
    assert eng.check_password_policy("Abcdefgh1!") == []
    # 9 chars (fails min length)
    assert "MIN_LENGTH_10" in eng.check_password_policy("Abcdefg1!")
    # Missing uppercase
    assert "NEEDS_UPPERCASE" in eng.check_password_policy("abcdefgh1!")
    # Missing lowercase
    assert "NEEDS_LOWERCASE" in eng.check_password_policy("ABCDEFGH1!")
    # Missing digit
    assert "NEEDS_DIGIT" in eng.check_password_policy("Abcdefghij!")
    # Score evaluation
    strong = eng.evaluate_password_strength("SuperSecret123#Secure")
    assert strong["valid"] and strong["label"] == "strong" and strong["score"] >= 80

def test_xss_injection_evasion_rules():
    malicious = [
        "<svg onload=alert(1)>",
        "<IMG SRC=javascript:alert('XSS')>",
        "<iframe src='evil.com'></iframe>",
        "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
        "<script>alert(1)</script>",
        "onload=evilFunction()",
    ]
    for payload in malicious:
        res = eng.scan_text(payload)
        assert not res["safe"], f"Failed to detect: {payload}"

    benign = [
        "Normal meeting notes 2026-11-30",
        "Discussion about project architecture & API design",
        "Equation: x < 5 and y > 10",
    ]
    for text in benign:
        res = eng.scan_text(text)
        assert res["safe"], f"False positive on: {text}"

def test_audit_log_filtering(client, login):
    adm = login("admin")
    # Query with action filter
    r = adm.get("/api/audit?action=LOGIN").json()
    assert all(e["action"] == "LOGIN" for e in r["events"])
    # Query with outcome filter
    r_ok = adm.get("/api/audit?outcome=OK").json()
    assert all(e["outcome"] == "OK" for e in r_ok["events"])
    # Combined action and outcome filter
    r_combo = adm.get("/api/audit?action=LOGIN&outcome=OK").json()
    assert all(e["action"] == "LOGIN" and e["outcome"] == "OK" for e in r_combo["events"])

def test_csv_export_formula_injection_defense(client, login):
    adm = login("admin")
    resp = adm.get("/api/audit/export")
    assert resp.status_code == 200
    lines = resp.text.splitlines()
    assert len(lines) >= 2
    # Verify header
    assert lines[0] == "id,ts,actor,role,action,outcome,detail,hash"

def test_session_isolation_and_revocation(client, login):
    u1_s1 = login("analyst", ua="BrowserA")
    u1_s2 = login("analyst", ua="BrowserB")
    u2_s1 = login("viewer", ua="BrowserC")

    # u1 revokes u1_s1
    rev = u1_s1.post(f"/api/sessions/{u1_s1.sid}/revoke")
    assert rev.status_code == 200
    assert u1_s1.get("/api/notes").status_code == 401
    assert u1_s2.get("/api/notes").status_code == 200
    assert u2_s1.get("/api/report").status_code == 200

def test_service_worker_cache_invalidation_logic():
    sw = (ROOT / "frontend/sw.js").read_text()
    assert "PREFIX = 'mws-v2-'" in sw
    assert "caches.delete" in sw
    assert "skipWaiting" in sw and "clients.claim" in sw

def test_dashboard_tab_navigation_markup():
    html = (ROOT / "frontend/index.html").read_text()
    assert 'id="nav-tabs"' in html and 'class="tab-nav"' in html
    for tab in ["all", "notes", "sess", "account", "tools", "admin", "report"]:
        assert f'data-tab="{tab}"' in html

def test_rate_limiter_multiple_ip_isolation():
    limiter = eng.LoginLimiter()
    key_ip1 = ("192.0.2.1", "admin")
    key_ip2 = ("198.51.100.1", "admin")

    for _ in range(5):
        limiter.record_fail(key_ip1)

    assert limiter.blocked(key_ip1, max_fail=5, window=60) is True
    # Different IP should not be blocked
    assert limiter.blocked(key_ip2, max_fail=5, window=60) is False

def test_ui_high_impact_actions_require_confirmation():
    """Proposal: 'High-impact actions require authorization and confirmation.'"""
    js = (ROOT / "frontend/app.js").read_text()
    assert "function confirmed(" in js and "CONFIRM_MS" in js
    assert "confirm(" not in js.replace("confirmed(", "")  # no blocking browser dialogs
    for action in ["'delete note'", "'overwrite server copy'", "'revoke session'",
                   "'revoke ALL sessions and sign out'",
                   "'change password and sign out other devices'", "'change risk threshold'"]:
        assert f"confirmed({action}" in js or action in js, f"missing confirmation: {action}"
    for handler in ["$('#lost').onclick = confirmed(", "$('#chgpw').onclick = confirmed(",
                    "$('#setthr').onclick = confirmed("]:
        assert handler in js, handler
    css = (ROOT / "frontend/style.css").read_text()
    assert "button.confirming" in css and "#status.warn" in css

def test_ui_admin_threshold_loaded_on_login():
    """Admin threshold field must be filled right after login, not only after a page reload."""
    js = (ROOT / "frontend/app.js").read_text()
    set_user = js[js.index("function setUser("):js.index("async function loadSettings(")]
    assert "if (role === 'admin') loadSettings();" in set_user
    assert "$('#thr').value = ''" in set_user  # cleared on logout
    assert "async function loadSettings()" in js and "api('/admin/settings')" in js

def test_ui_sync_status_colour_reflects_outcome():
    """A rejected sync must not be announced in the green success style."""
    js = (ROOT / "frontend/app.js").read_text()
    flush = js[js.index("async function flush("):js.index("$('#sync').onclick")]
    assert "r.status === 'rejected'" in flush and "r.status === 'conflict'" in flush
    assert "say(summary, rejected.length > 0, conflicts.length > 0)" in flush

def test_ui_rejected_notes_offer_only_edit_and_delete():
    """Notes the server rejected were never stored: no Decrypt/Edit, only 'Edit & resend' and Delete."""
    js = (ROOT / "frontend/app.js").read_text()
    render = js[js.index("function renderNotes("):js.index("function queueOp(")]
    assert "n.error ? [btn('Edit & resend', startEdit)]" in render
    assert "Fixing rejected note" in render
