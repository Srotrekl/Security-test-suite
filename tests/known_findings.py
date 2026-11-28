"""Known findings in the pinned Juice Shop version.

Juice Shop is vulnerable on purpose, so these tests are expected to fail. Each one
is marked ``xfail(strict=True)`` in ``tests/conftest.py``:

* the finding is still present: reported as XFAIL, the run stays green
* the behaviour changed (the test passes): the run fails and the entry needs review
* the test breaks for another reason (timeout, connection error): the run fails

Keys are pytest node IDs.
"""

from __future__ import annotations

_AUTH = "tests/api/test_authentication.py::"
_IDOR = "tests/api/test_idor.py::"
_RATE = "tests/api/test_rate_limiting.py::TestRateLimiting::"
_HEAD = "tests/api/test_security_headers.py::TestSecurityHeaders::"
_SQLI = "tests/api/test_sql_injection.py::"
_XSS = "tests/api/test_xss.py::TestStoredXSS::"
_DOM = "tests/ui/test_dom_xss.py::TestDOMXSS::"

_ENDPOINTS = ["/", "/rest/products/search?q=test", "/api/Users/", "/rest/user/login"]
_WEAK_PASSWORDS = ["123", "password", "1234", "abc", "a"]

KNOWN_FINDINGS: dict[str, str] = {
    **{
        f"{_AUTH}TestWeakPasswords::test_registration_rejects_weak_password['{password}']": (
            "Weak password accepted at registration"
        )
        for password in _WEAK_PASSWORDS
    },
    f"{_AUTH}TestBruteForce::test_brute_force_no_lockout": (
        "No lockout or 429 after 20 failed logins"
    ),
    f"{_AUTH}TestJWTManipulation::test_jwt_none_algorithm": (
        "Unsigned JWT (alg=none) accepted on a protected endpoint"
    ),
    f"{_AUTH}TestSessionManagement::test_default_credentials[admin@juice-sh.op0]": (
        "Seeded admin credentials work"
    ),
    f"{_AUTH}TestSessionManagement::test_default_credentials[jim@juice-sh.op]": (
        "Seeded user credentials work"
    ),
    "tests/api/test_cors.py::TestCORSMisconfiguration::test_cors_preflight_methods": (
        "CORS preflight allows DELETE"
    ),
    f"{_IDOR}TestIDOROrders::test_access_other_users_basket": (
        "IDOR: another user's basket is readable"
    ),
    f"{_IDOR}TestIDORUserProfile::test_view_other_user_profile": (
        "IDOR: another user's profile is readable"
    ),
    f"{_RATE}test_login_rate_limit": "No 429 within 50 login requests",
    f"{_RATE}test_registration_rate_limit": "No 429 within 30 registrations",
    f"{_RATE}test_password_reset_rate_limit": (
        "No 429 within 20 password reset requests (the limit starts later, around 100)"
    ),
    f"{_RATE}test_product_search_rate_limit": "No 429 within 100 search requests",
    **{
        f"{_HEAD}test_content_security_policy[{endpoint}]": "Content-Security-Policy missing"
        for endpoint in _ENDPOINTS
    },
    **{
        f"{_HEAD}test_strict_transport_security[{endpoint}]": (
            "Strict-Transport-Security missing (target runs over plain HTTP)"
        )
        for endpoint in _ENDPOINTS
    },
    f"{_SQLI}TestSQLInjectionLogin::test_sql_injection_login_bypass[' OR 1=1--]": (
        "SQL injection bypasses login"
    ),
    f"{_SQLI}TestSQLInjectionLogin::test_sql_injection_login_bypass[' OR 1=1/*]": (
        "SQL injection bypasses login"
    ),
    f"{_SQLI}TestSQLInjectionLogin::test_sql_injection_login_admin_bypass": (
        "SQL injection logs in as admin"
    ),
    f"{_SQLI}TestSQLInjectionLogin::test_sql_injection_login_returns_error_message": (
        "Database error details leaked"
    ),
    f"{_SQLI}TestSQLInjectionSearch::test_sql_injection_search_endpoint"
    "[qwert')) UNION SELECT id,email,password,]": "UNION injection in product search",
    f"{_SQLI}TestSQLInjectionSearch::test_search_union_extracts_user_data": (
        "UNION injection extracts user data"
    ),
    f"{_XSS}test_xss_stored_in_product_review[<script>document.location='htt]": (
        "Script payload stored unchanged in a product review"
    ),
    f"{_XSS}test_xss_stored_in_username": "HTML payload stored in the user email field",
    "tests/ui/test_clickjacking.py::TestClickjacking::test_csp_frame_ancestors_directive": (
        "CSP frame-ancestors missing"
    ),
    f"{_DOM}test_xss_payload_not_rendered_in_dom[<iframe src=\"javascript:alert('xss']": (
        "DOM XSS: iframe payload rendered unescaped"
    ),
    f"{_DOM}test_xss_payload_not_rendered_in_dom[<script>alert('xss')</script>]": (
        "DOM XSS: script payload rendered unescaped"
    ),
    f"{_DOM}test_xss_script_execution_detected": "DOM XSS: injected JavaScript executes",
    f"{_DOM}test_search_result_encodes_special_characters": "Search term not encoded in results",
    "tests/ui/test_sensitive_data_exposure.py::TestJavaScriptSecrets"
    "::test_no_secrets_in_js_bundles": (
        "Secret-like strings in JavaScript bundles (pattern match, needs manual review)"
    ),
}
