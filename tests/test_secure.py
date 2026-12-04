"""
Eyni hücumların düzəldilmiş versiyada BLOKLANDIĞINI sübut edən testlər.
"""
import re
import sqlite3

import pytest
from flask import Flask
from flask.sessions import SecureCookieSessionInterface

from secure.app import validate_password_policy
from secure.throttle import (
    ACCOUNT_FREE_ATTEMPTS,
    ACCOUNT_MAX_LOCK_SECONDS,
    IP_MAX_FAILURES,
    LoginThrottle,
)

GOOD = {"aysel": "Gunes-Isigi-2026!", "admin": "Adm!n-Strong-Passw0rd", "murad": "Murad#Secure#Login"}


def csrf(client):
    html = client.get("/").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(client, username, password, token=None):
    token = token or csrf(client)
    return client.post("/login", data={"username": username, "password": password, "csrf_token": token})


# [FIX-1] SQL Injection
@pytest.mark.parametrize("username,password", [
    ("admin' --", "x"),
    ("x", "' OR '1'='1"),
    ("'", "x"),
    ("admin'; DROP TABLE users; --", "x"),
])
def test_sqli_blocked(secure, secure_app, username, password):
    resp = login(secure, username, password)
    assert resp.status_code == 401
    with secure.session_transaction() as s:
        assert "user" not in s
    # Cədvəl hələ də yerindədir
    db = sqlite3.connect(secure_app.config["DATABASE"])
    assert db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 3


# [FIX-2] Şifrələr hash-lənib
def test_passwords_hashed(secure_app):
    db = sqlite3.connect(secure_app.config["DATABASE"])
    h = db.execute("SELECT password_hash FROM users WHERE username='admin'").fetchone()[0]
    assert h.startswith("scrypt:")
    assert GOOD["admin"] not in h


def test_password_policy():
    with pytest.raises(ValueError):
        validate_password_policy("short")
    with pytest.raises(ValueError):
        validate_password_policy("12345678")
    validate_password_policy("Uzun-ve-Guclu-Sifre-1")


def test_valid_login_works(secure):
    assert login(secure, "aysel", GOOD["aysel"]).status_code == 302
    with secure.session_transaction() as s:
        assert s["user"] == "aysel"


# [FIX-3] Brute-force qoruması
def test_account_lock_after_failures(secure):
    for i in range(ACCOUNT_FREE_ATTEMPTS):
        assert login(secure, "aysel", f"wrong{i}").status_code == 401
    # İndi doğru şifrə belə qəbul olunmur — hesab müvəqqəti kilidlidir.
    resp = login(secure, "aysel", GOOD["aysel"])
    assert resp.status_code == 429
    assert int(resp.headers["Retry-After"]) > 0


def test_ip_rate_limit_against_password_spraying(secure_client_factory):
    attacker = secure_client_factory(ip="10.0.0.66")
    # Hər hesaba yalnız 1 cəhd (hesab kilidi işə düşmür), amma IP limiti tutur.
    for i in range(IP_MAX_FAILURES):
        assert login(attacker, f"user{i}", "Summer2026!").status_code == 401
    assert login(attacker, "murad", GOOD["murad"]).status_code == 429
    # Başqa IP-dən olan normal istifadəçiyə təsir etmir.
    assert login(secure_client_factory(ip="10.0.0.5"), "murad", GOOD["murad"]).status_code == 302


def test_trusted_device_not_locked_out_by_attacker(secure_client_factory):
    owner = secure_client_factory(ip="10.0.0.5")
    assert login(owner, "aysel", GOOD["aysel"]).status_code == 302  # cihaz "tanınır"
    owner.post("/logout", data={"csrf_token": csrf(owner)})

    attacker = secure_client_factory(ip="10.0.0.66")
    for i in range(ACCOUNT_FREE_ATTEMPTS):
        login(attacker, "aysel", f"guess{i}")
    assert login(attacker, "aysel", GOOD["aysel"]).status_code == 429  # hücumçu kilidləndi

    # Real istifadəçi öz cihazından normal daxil olur — UX pozulmur.
    assert login(owner, "aysel", GOOD["aysel"]).status_code == 302


def test_throttle_progressive_and_temporary():
    now = [1000.0]
    t = LoginThrottle(clock=lambda: now[0])
    for _ in range(ACCOUNT_FREE_ATTEMPTS):
        t.register_failure("aysel", "1.1.1.1")
    first = t.check("aysel", "2.2.2.2")
    assert 0 < first <= 31

    now[0] += 31
    assert t.check("aysel", "2.2.2.2") == 0  # kilid müvəqqətidir
    t.register_failure("aysel", "2.2.2.2")
    assert t.check("aysel", "3.3.3.3") > first  # növbəti kilid daha uzundur (60s)

    for _ in range(30):
        t.register_failure("aysel", f"9.9.9.{_}")
    assert t.check("aysel", "4.4.4.4") <= ACCOUNT_MAX_LOCK_SECONDS + 1  # yuxarı hədd


def test_1000_attempts_per_minute_scenario():
    """Kiçik düşünmə hissəsi: dəqiqədə 1000 cəhd -> neçəsi həqiqətən yoxlanılır?"""
    now = [0.0]
    t = LoginThrottle(clock=lambda: now[0])
    checked = 0
    for i in range(1000):
        now[0] = i * 0.06  # 60 saniyəyə 1000 cəhd, hər dəfə fərqli IP (botnet)
        ip = f"10.{i // 256}.{i % 256}.1"
        if t.check("aysel", ip) == 0:
            checked += 1
            t.register_failure("aysel", ip)
    assert checked <= 7  # 1000 cəhddən yalnız bir neçəsi şifrə yoxlamasına çatır


# [FIX-4] XSS
def test_xss_escaped(secure):
    payload = "<script>alert(document.cookie)</script>"
    body = login(secure, payload, "x").get_data(as_text=True)
    assert payload not in body
    assert "&lt;script&gt;" in body


# [FIX-5] User enumeration
def test_same_response_for_existing_and_missing_user(secure_client_factory):
    a = login(secure_client_factory("10.1.1.1"), "aysel", "wrong")
    b = login(secure_client_factory("10.1.1.2"), "yoxdur", "wrong")
    assert a.status_code == b.status_code == 401
    msg = "İstifadəçi adı və ya şifrə yanlışdır."
    assert msg in a.get_data(as_text=True) and msg in b.get_data(as_text=True)


# [FIX-6] Session təhlükəsizliyi
def test_forged_session_rejected(secure_app):
    # Hücumçu zəif versiyadakı məlum açarla ("secret123") cookie saxtalaşdırır.
    attacker_app = Flask("attacker")
    attacker_app.secret_key = "secret123"
    forged = SecureCookieSessionInterface().get_signing_serializer(attacker_app).dumps(
        {"user": "hacker", "role": "admin"}
    )
    client = secure_app.test_client()
    client.set_cookie("session", forged)
    body = client.get("/").get_data(as_text=True)
    assert "Rol: admin" not in body
    assert "Daxil ol" in body  # imza yoxlanmadı -> sessiya rədd edildi


def test_cookie_flags(secure):
    resp = login(secure, "aysel", GOOD["aysel"])
    cookies = resp.headers.getlist("Set-Cookie")
    session_cookie = next(c for c in cookies if c.startswith("session="))
    for flag in ("HttpOnly", "Secure", "SameSite=Lax"):
        assert flag in session_cookie


def test_session_regenerated_on_login(secure):
    before = csrf(secure)
    login(secure, "aysel", GOOD["aysel"], token=before)
    with secure.session_transaction() as s:
        assert s.get("_csrf") != before  # köhnə sessiya məlumatı silinib


# [FIX-7] CSRF
def test_csrf_required(secure):
    secure.get("/")
    resp = secure.post("/login", data={"username": "aysel", "password": GOOD["aysel"]})
    assert resp.status_code == 400
    resp = secure.post("/login", data={"username": "aysel", "password": GOOD["aysel"], "csrf_token": "fake"})
    assert resp.status_code == 400


# [FIX-9] Təhlükəsizlik başlıqları
def test_security_headers(secure):
    resp = secure.get("/")
    assert "frame-ancestors 'none'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Frame-Options"] == "DENY"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert "max-age" in resp.headers["Strict-Transport-Security"]
