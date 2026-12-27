import secrets
import unittest

import CryptScale
from CryptScale import app, hash_admin_password, verify_admin_password

_TEST_ADMIN_PASSWORD = secrets.token_urlsafe(16)
_TEST_ADMIN_HASH = hash_admin_password(_TEST_ADMIN_PASSWORD)


class TestCryptScaleSecurity(unittest.TestCase):
    def setUp(self):
        self._orig_user = CryptScale.ADMIN_USERNAME
        self._orig_hash = CryptScale.ADMIN_PASSWORD_HASH
        CryptScale.ADMIN_USERNAME = "admin"
        CryptScale.ADMIN_PASSWORD_HASH = _TEST_ADMIN_HASH
        self.app = app
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def tearDown(self):
        CryptScale.ADMIN_USERNAME = self._orig_user
        CryptScale.ADMIN_PASSWORD_HASH = self._orig_hash

    def test_security_headers_present(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn("Content-Security-Policy", response.headers)
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("1; mode=block", response.headers.get("X-XSS-Protection", ""))
        self.assertEqual(response.headers.get("Referrer-Policy"), "strict-origin-when-cross-origin")
        self.assertNotIn("Server", response.headers)

    def test_debug_mode_off_by_default(self):
        self.assertFalse(self.app.debug)

    def test_password_hashing_bcrypt(self):
        self.assertTrue(_TEST_ADMIN_HASH.startswith(("$2b$", "$2a$", "$2y$")))
        self.assertTrue(verify_admin_password(_TEST_ADMIN_HASH, _TEST_ADMIN_PASSWORD))
        self.assertFalse(verify_admin_password(_TEST_ADMIN_HASH, "wrong-password"))

    def test_admin_routes_protected_against_unauthorized(self):
        res_dash = self.client.get("/admin/dashboard")
        self.assertEqual(res_dash.status_code, 302)
        self.assertIn("/admin/login", res_dash.location)
        self.assertIn("no-store", res_dash.headers.get("Cache-Control", ""))

        res_api = self.client.get("/admin/api/status")
        self.assertEqual(res_api.status_code, 401)
        data = res_api.get_json()
        self.assertIn("Unauthorized", data.get("error", ""))

    def test_admin_login_csrf_auth_and_open_redirect_protection(self):
        fail_res = self.client.post("/admin/login", data={"username": "admin", "password": _TEST_ADMIN_PASSWORD})
        self.assertEqual(fail_res.status_code, 400)

        with self.client:
            get_res = self.client.get("/admin/login")
            self.assertEqual(get_res.status_code, 200)
            with self.client.session_transaction() as sess:
                token = sess.get("_csrf_token")
            self.assertIsNotNone(token)

            post_res = self.client.post(
                "/admin/login?next=//evil.example/steal",
                data={"username": "admin", "password": _TEST_ADMIN_PASSWORD, "csrf_token": token},
                follow_redirects=False,
            )
            self.assertEqual(post_res.status_code, 302)
            self.assertIn("/admin/dashboard", post_res.location)

            dash_res = self.client.get("/admin/dashboard")
            self.assertEqual(dash_res.status_code, 200)
            self.assertIn(b"SECURITY DASHBOARD", dash_res.data)

            api_res = self.client.get("/admin/api/status")
            self.assertEqual(api_res.status_code, 200)
            api_data = api_res.get_json()
            self.assertEqual(api_data["security"]["debug_mode"], False)
            self.assertEqual(api_data["security"]["rate_limiting"], True)
            self.assertEqual(api_data["security"]["password_hashing"], "bcrypt")

            logout_res = self.client.get("/admin/logout", follow_redirects=False)
            self.assertEqual(logout_res.status_code, 302)

            dash_after = self.client.get("/admin/dashboard")
            self.assertEqual(dash_after.status_code, 302)

    def test_api_check_sanitization_and_type_validation(self):
        res = self.client.post("/api/check", json={"password": "TestPassword123!\x00extra"})
        self.assertEqual(res.status_code, 200)
        self.assertIn("no-store", res.headers.get("Cache-Control", ""))
        data = res.get_json()
        self.assertIn("score", data)
        self.assertIn("entropy", data)

        bad_json = self.client.post("/api/check", json=["not", "a", "dict"])
        self.assertEqual(bad_json.status_code, 400)

        bad_type = self.client.post("/api/check", json={"password": {"nested": "bad"}})
        self.assertEqual(bad_type.status_code, 400)

    def test_api_generate_clamping(self):
        res = self.client.post("/api/generate", json={"length": 100})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["length"], 20)

    def test_cors_headers(self):
        res = self.client.options(
            "/api/check",
            headers={"Origin": "http://127.0.0.1:5001", "Access-Control-Request-Method": "POST"},
        )
        self.assertIn("Access-Control-Allow-Origin", res.headers)
        self.assertEqual(res.headers.get("Access-Control-Allow-Origin"), "http://127.0.0.1:5001")

    def test_rate_limiting_admin_login(self):
        client = self.app.test_client()
        for _ in range(5):
            client.get("/admin/login")
        exceeded_res = client.get("/admin/login")
        self.assertEqual(exceeded_res.status_code, 429)


if __name__ == "__main__":
    unittest.main()
