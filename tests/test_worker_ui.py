import importlib.util
import os
import tempfile
import unittest
from pathlib import Path


class WorkerUiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.TemporaryDirectory()
        cls.env_keys = ("DATABASE_URL", "SQLITE_PATH", "ADMIN_USERNAME", "ADMIN_PASSWORD", "PUBLIC_BASE_URL")
        cls.original_env = {key: os.environ.get(key) for key in cls.env_keys}
        os.environ.pop("DATABASE_URL", None)
        os.environ["SQLITE_PATH"] = str(Path(cls.temp_dir.name) / "ui-test.db")
        os.environ["ADMIN_USERNAME"] = "ui-test-admin"
        os.environ["ADMIN_PASSWORD"] = os.urandom(24).hex()
        os.environ["PUBLIC_BASE_URL"] = "https://skblast.test"
        module_path = Path(__file__).resolve().parents[1] / "app.py"
        spec = importlib.util.spec_from_file_location("skblast_ui_test_app", module_path)
        cls.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.module)
        for key, value in cls.original_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        cls.client = cls.module.app.test_client()
        cls.worker_id = 700001
        cls.module.query(
            "INSERT INTO users (id,username,password_hash,role,created_at,own_referral_code) VALUES (?,?,?,?,?,?)",
            (cls.worker_id, "ui-worker", "unused", "worker", cls.module.now(), "SKTEST700001"),
        )
        cls.module.query(
            "INSERT INTO senders (user_id,display_name,phone,consent) VALUES (?,?,?,1)",
            (cls.worker_id, "ui-worker", "+628****7890"),
        )
        cls.module.query(
            "INSERT INTO wa_sessions (id,user_id,label,phone,created_at) VALUES (?,?,?,?,?)",
            (700002, cls.worker_id, "QR Test", "+628****7890", cls.module.now()),
        )

    @classmethod
    def tearDownClass(cls):
        cls.client = None
        cls.module = None
        import gc
        gc.collect()
        cls.temp_dir.cleanup()

    def setUp(self):
        with self.client.session_transaction() as sess:
            sess.clear()
            sess["uid"] = self.worker_id
            sess["role"] = "worker"
            sess["ui_lang"] = "id"

    def test_worker_navigation_matches_product_sections(self):
        response = self.client.get("/dashboard")
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        for label in ("Dashboard", "Perangkat", "Penarikan", "Afiliasi", "Akun"):
            self.assertIn(label, html)
        self.assertIn('class="worker-bottom-nav"', html)

    def test_device_management_is_visible_without_selecting_a_tariff(self):
        response = self.client.get("/sender")
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Tautkan perangkat", html)
        self.assertIn("Daftar perangkat", html)
        self.assertIn("wa-connect-btn", html)
        self.assertIn("Lihat QR", html)
        self.assertIn('class="wa-qr-modal"', html)
        self.assertIn("data-qr-refresh=", html)
        self.assertIn('id="wa-qr-modal-700002"', html)
        self.assertIn("Pilih tarif terlebih dahulu", html)

    def test_affiliate_page_uses_existing_referral_data(self):
        response = self.client.get("/afiliasi")
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("SKTEST700001", html)
        self.assertIn("Link referral", html)
        self.assertIn("https://skblast.test/register?ref=SKTEST700001", html)

    def test_affiliate_url_ignores_untrusted_request_host(self):
        attacker_client = self.module.app.test_client()
        with attacker_client.session_transaction(base_url="http://attacker.invalid") as sess:
            sess["uid"] = self.worker_id
            sess["role"] = "worker"
            sess["ui_lang"] = "id"
        response = attacker_client.get("/afiliasi", base_url="http://attacker.invalid")
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("https://skblast.test/register?ref=SKTEST700001", html)
        self.assertNotIn("attacker.invalid", html)

    def test_test_database_environment_is_restored(self):
        for key, value in self.original_env.items():
            self.assertEqual(os.environ.get(key), value)

    def test_admin_sidebar_remains_available(self):
        with self.client.session_transaction() as sess:
            sess["uid"] = 1
            sess["role"] = "admin"
        response = self.client.get("/dashboard")
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('class="navlinks sk-sidebar"', html)
        self.assertNotIn('class="worker-bottom-nav"', html)


if __name__ == "__main__":
    unittest.main()