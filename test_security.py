import unittest

from CryptScale import app


class TestCryptScaleSecurity(unittest.TestCase):
    def setUp(self):
        self.app = app
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()

    def test_home_renders_directly_without_auth_wall(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"CRYPTSCALE", response.data)
        self.assertNotIn("Set-Cookie", response.headers)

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

    def test_exposed_env_blocked(self):
        res = self.client.get("/.env")
        self.assertEqual(res.status_code, 302)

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

    def test_rate_limiting_api_hibp(self):
        client = self.app.test_client()
        for _ in range(15):
            client.post("/api/hibp", json={"password": ""})
        exceeded_res = client.post("/api/hibp", json={"password": ""})
        self.assertEqual(exceeded_res.status_code, 429)


if __name__ == "__main__":
    unittest.main()
