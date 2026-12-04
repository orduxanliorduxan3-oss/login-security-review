import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from secure.app import create_app as create_secure  # noqa: E402
from vulnerable.app import create_app as create_vulnerable  # noqa: E402


@pytest.fixture
def vuln_app(tmp_path):
    app = create_vulnerable(db_path=str(tmp_path / "vuln.db"))
    app.config["TESTING"] = True
    app.init_db()
    return app


@pytest.fixture
def vuln(vuln_app):
    return vuln_app.test_client()


def _https_client(app, ip="127.0.0.1"):
    client = app.test_client()
    client.environ_base.update({"wsgi.url_scheme": "https", "REMOTE_ADDR": ip})
    return client


@pytest.fixture
def secure_app(tmp_path):
    app = create_secure(db_path=str(tmp_path / "secure.db"), testing=True)
    app.init_db()
    return app


@pytest.fixture
def secure(secure_app):
    # Secure cookie-lər yalnız HTTPS-də göndərildiyi üçün test klienti https istifadə edir.
    return _https_client(secure_app)


@pytest.fixture
def secure_client_factory(secure_app):
    def make(ip="127.0.0.1"):
        return _https_client(secure_app, ip)
    return make
