from __future__ import annotations

import http.cookiejar
import base64
import hashlib
import json
import re
import threading
import unittest
import urllib.error
import urllib.request

from prooflayer.foundation.auth import AuthService, InMemoryAuthStore
from prooflayer.foundation.auth_http import AuthHTTPAPI
from prooflayer.foundation.browser_ui import browser_login_response
from prooflayer.foundation.tenant import TenantContext
from prooflayer.foundation_runtime import FoundationHTTPServer


TENANT = TenantContext("11111111-1111-4111-8111-111111111111")


class TenantDirectory:
    def resolve_active_tenant(self, slug: str) -> TenantContext | None:
        return TENANT if slug == "local-validation" else None


class FoundationBrowserLoginTests(unittest.TestCase):
    def setUp(self) -> None:
        store = InMemoryAuthStore()
        self.auth = AuthService(store)
        self.auth.register_local_user(
            TENANT, "owner@example.test", "owner-password-long-enough", display_name="Local Owner"
        )
        api = AuthHTTPAPI(self.auth, TenantDirectory(), cookie_secure=False)
        self.api = api
        self.server = FoundationHTTPServer(("127.0.0.1", 0), api)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, path: str, method: str = "GET", payload: dict | None = None):
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {} if payload is None else {"Content-Type": "application/json"}
        request = urllib.request.Request(
            self.base + path, data=body, headers=headers, method=method
        )
        try:
            response = self.opener.open(request, timeout=3)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers, exc.read()
        with response:
            return response.status, response.headers, response.read()

    def test_login_page_routes_and_security_headers(self) -> None:
        for path in ("/", "/login"):
            with self.subTest(path=path):
                status, headers, body = self.request(path)
                self.assertEqual(200, status)
                self.assertIn("text/html", headers.get("Content-Type", ""))
                self.assertEqual("no-store", headers.get("Cache-Control"))
                self.assertIn("default-src 'none'", headers.get("Content-Security-Policy", ""))
                self.assertIn("script-src 'sha256-", headers.get("Content-Security-Policy", ""))
                self.assertNotIn("unsafe-inline", headers.get("Content-Security-Policy", ""))
                self.assertEqual("DENY", headers.get("X-Frame-Options"))
                page = body.decode("utf-8")
                self.assertIn('name="tenant_slug"', page)
                self.assertIn('autocomplete="current-password"', page)
                self.assertIn("[hidden] { display: none !important; }", page)
                self.assertIn('id="workspace-dashboard" hidden', page)
                self.assertIn('id="login-panel"', page)
                self.assertIn("loginPanel.hidden = true", page)
                self.assertIn('id="account-tenant"', page)
                self.assertIn('dashboard.hidden = false', page)
                self.assertIn('tenantNode.textContent = user.tenant_id || ""', page)
                self.assertIn('fetch("/v1/contracts"', page)
                self.assertIn('description.textContent = contract.description', page)
                self.assertIn('id="contract-list"', page)
                self.assertIn('id="contract-details"', page)
                self.assertIn('id="billing-status"', page)
                self.assertIn('id="billing-cancel-button"', page)
                self.assertIn('id="billing-renew-form"', page)
                self.assertIn('/v1/billing/subscription', page)
                self.assertIn('/v1/billing/subscription/cancel', page)
                self.assertIn('/v1/billing/subscription/renew', page)
                self.assertIn('/v1/billing/subscription/past-due', page)
                self.assertIn('"Idempotency-Key"', page)
                self.assertIn('عرض التفاصيل وسجل الأحداث', page)
                self.assertIn('fetch(`/v1/contracts/detail?${query.toString()}`', page)
                self.assertIn('detailsButton.addEventListener("click", () => loadContractDetail(contract.contractId))', page)
                self.assertIn('hash.textContent = event.hash', page)
                self.assertNotIn("innerHTML", page)
                self.assertIn("/v1/auth/login", page)
                self.assertIn("/v1/auth/me", page)
                self.assertIn("/v1/auth/logout", page)
                self.assertNotIn("/v1/auth/bootstrap", page)
                self.assertNotIn('id="organization-signup-form"', page)
                self.assertNotIn("localStorage", page)
                self.assertNotIn("sessionStorage", page)
                self.assertNotIn('src="http', page)
                for tag, directive in (("style", "style-src"), ("script", "script-src")):
                    match = re.search(rf"<{tag}>(.*?)</{tag}>", page, re.DOTALL)
                    self.assertIsNotNone(match)
                    digest = base64.b64encode(
                        hashlib.sha256(match.group(1).encode("utf-8")).digest()
                    ).decode("ascii")
                    self.assertIn(f"{directive} 'sha256-{digest}'", headers["Content-Security-Policy"])

    def test_opt_in_signup_form_is_rendered_and_uses_same_origin_route(self) -> None:
        self.api.organization_signup_enabled = True
        status, headers, body = self.request("/")
        self.assertEqual(200, status)
        page = body.decode("utf-8")
        self.assertIn('id="signup-toggle"', page)
        self.assertIn('id="organization-signup-form"', page)
        self.assertIn('name="organization_name"', page)
        self.assertIn('name="tenant_slug"', page)
        self.assertIn('minlength="12"', page)
        self.assertIn('/v1/auth/register-organization', page)
        script = re.search(r"<script>(.*?)</script>", page, re.DOTALL)
        self.assertIsNotNone(script)
        digest = base64.b64encode(
            hashlib.sha256(script.group(1).encode("utf-8")).digest()
        ).decode("ascii")
        self.assertIn(f"script-src 'sha256-{digest}'", headers["Content-Security-Policy"])

    def test_same_origin_login_session_and_logout_flow(self) -> None:
        status, _, _ = self.request(
            "/v1/auth/login",
            "POST",
            {
                "tenant_slug": "local-validation",
                "email": "owner@example.test",
                "password": "owner-password-long-enough",
            },
        )
        self.assertEqual(200, status)
        self.assertEqual(1, len(list(self.jar)))

        status, _, body = self.request("/v1/auth/me")
        self.assertEqual(200, status)
        user = json.loads(body)["user"]
        self.assertEqual("owner@example.test", user["email"])
        self.assertEqual("11111111-1111-4111-8111-111111111111", user["tenant_id"])

        status, headers, _ = self.request("/v1/auth/logout", "POST", {})
        self.assertEqual(204, status)
        self.assertIn("Max-Age=0", headers.get("Set-Cookie", ""))
        status, _, _ = self.request("/v1/auth/me")
        self.assertEqual(401, status)


class FoundationBrowserPageRenderTests(unittest.TestCase):
    def test_billing_controls_are_rendered_without_inline_unsafe_policy(self) -> None:
        response = browser_login_response()
        page = response.body.decode("utf-8")
        csp = dict(response.headers)["Content-Security-Policy"]

        self.assertIn('id="billing-status"', page)
        self.assertIn('id="billing-cancel-button"', page)
        self.assertIn('id="billing-renew-form"', page)
        self.assertIn('/v1/billing/subscription"', page)
        self.assertIn('/v1/billing/subscription/cancel', page)
        self.assertIn('/v1/billing/subscription/renew', page)
        self.assertIn('/v1/billing/subscription/past-due', page)
        self.assertIn('"Idempotency-Key"', page)
        self.assertIn("minimumStartMs", page)
        self.assertIn("بعد نهاية الفترة الحالية بدقيقة", page)
        self.assertIn("loadBilling();", page)
        self.assertNotIn("innerHTML", page)
        self.assertIn("default-src 'none'", csp)
        self.assertNotIn("unsafe-inline", csp)


if __name__ == "__main__":
    unittest.main()
