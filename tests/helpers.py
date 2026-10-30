"""Shared test helpers. Each test gets a fresh copy of a seeded template database (fast, isolated)."""
import atexit
import os
import warnings
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.app import create_app  # noqa: E402
from backend.authentication import security  # noqa: E402
from backend.database import connect  # noqa: E402
from backend.services.ingest import DEMO_ADMIN_DEFAULT, DEMO_ANALYST_DEFAULT, seed_database  # noqa: E402

warnings.simplefilter("ignore", ResourceWarning)      # Flask test client leaves static-file handles to the GC
FAST_HASH = "pbkdf2:sha256:1000"          # production default is 600,000 iterations
ADMIN_PW, ANALYST_PW = DEMO_ADMIN_DEFAULT, DEMO_ANALYST_DEFAULT
_TMP = tempfile.mkdtemp(prefix="socassist-tests-")
atexit.register(shutil.rmtree, _TMP, True)
_TEMPLATE = os.path.join(_TMP, "template.db")


def template_db():
    if not os.path.exists(_TEMPLATE):
        db = connect(_TEMPLATE)
        seed_database(db, ROOT / "data", hash_method=FAST_HASH)
        db.close()
    return _TEMPLATE


class ApiClient:
    """Flask test client that handles the CSRF token like the browser UI does."""

    def __init__(self, app):
        self.http = app.test_client()
        self.csrf = None

    def token(self):
        if not self.csrf:
            self.csrf = self.http.get("/api/auth/csrf").get_json()["csrf_token"]
        return self.csrf

    def request(self, method, path, json=None, headers=None, **kw):
        headers = dict(headers or {})
        if method not in ("GET", "HEAD", "OPTIONS"):
            headers.setdefault("X-CSRF-Token", self.token())
        return self.http.open(path, method=method, json=json, headers=headers, **kw)

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, json=None, **kw):
        return self.request("POST", path, json={} if json is None else json, **kw)

    def put(self, path, json=None, **kw):
        return self.request("PUT", path, json={} if json is None else json, **kw)

    def delete(self, path, **kw):
        return self.request("DELETE", path, **kw)

    def login(self, username, password):
        resp = self.request("POST", "/api/auth/login", json={"username": username, "password": password})
        if resp.status_code == 200:
            self.csrf = resp.get_json()["csrf_token"]
        return resp


class AppTestCase(unittest.TestCase):
    def setUp(self):
        warnings.simplefilter("ignore", ResourceWarning)     # runner resets filters; Flask test client leaves file handles to the GC
        security.clear_all_failures()
        self.db_path = os.path.join(_TMP, f"{self.id().split('.')[-1]}_{id(self)}.db")
        shutil.copy(template_db(), self.db_path)
        self.app = create_app({"DATABASE": self.db_path, "SECRET_KEY": "unit-test-secret-key-0123456789abcdef",
                               "PASSWORD_HASH_METHOD": FAST_HASH, "AUTO_SEED": False, "TESTING": True})

    def tearDown(self):
        for suffix in ("", "-journal"):
            try:
                os.remove(self.db_path + suffix)
            except OSError:
                pass

    # -- clients ----------------------------------------------------------------------------
    def client(self, username=None, password=None):
        c = ApiClient(self.app)
        if username:
            resp = c.login(username, password)
            assert resp.status_code == 200, resp.get_json()
        return c

    @property
    def admin(self):
        return self.client("admin", ADMIN_PW)

    @property
    def a1(self):
        return self.client("analyst1", ANALYST_PW)

    @property
    def a2(self):
        return self.client("analyst2", ANALYST_PW)

    @property
    def anon(self):
        return self.client()

    def db(self):
        return connect(self.db_path)

    def open_case(self, client, alert_id="ALT-1001"):
        resp = client.post("/api/investigations", {"alert_id": alert_id})
        self.assertIn(resp.status_code, (200, 201), resp.get_json())
        return resp.get_json()["investigation"]["case_id"]
