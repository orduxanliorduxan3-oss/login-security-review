"""
DÜZƏLDİLMİŞ (secure) login tətbiqi.

Hər düzəliş "# [FIX-x]" ilə işarələnib; nömrələr vulnerable/app.py-dakı [VULN-x] ilə uyğundur.

İşə salmaq:
    python secure/app.py        ->  https://127.0.0.1:5001  (self-signed sertifikat)
"""
import os
import secrets
import sqlite3
from datetime import timedelta

from flask import Flask, abort, g, redirect, render_template, request, session, url_for
from itsdangerous import BadSignature, URLSafeSerializer
from werkzeug.security import check_password_hash, generate_password_hash

try:  # həm "python secure/app.py", həm də "import secure.app" işləsin
    from .throttle import LoginThrottle
except ImportError:  # pragma: no cover
    from throttle import LoginThrottle

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEVICE_COOKIE = "trusted_device"
MIN_PASSWORD_LENGTH = 12
COMMON_PASSWORDS = {"123456", "password", "qwerty123", "admin2024", "sunshine", "111111", "12345678"}

# [FIX-5] Mövcud olmayan istifadəçi üçün də hash yoxlanır ki, cavab vaxtı fərqlənməsin
#         (timing ilə user enumeration-ın qarşısı).
_DUMMY_HASH = generate_password_hash("dummy-password-for-timing")


def validate_password_policy(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Şifrə ən azı {MIN_PASSWORD_LENGTH} simvol olmalıdır.")
    if password.lower() in COMMON_PASSWORDS:
        raise ValueError("Bu şifrə çox yayğındır, başqasını seçin.")


def create_app(db_path=None, testing=False):
    app = Flask(__name__)

    # [FIX-6] Gizli açar koddan çıxarılıb: mühit dəyişənindən və ya təsadüfi 256-bit.
    app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
    app.config["DATABASE"] = db_path or os.path.join(BASE_DIR, "users.db")
    app.config["TESTING"] = testing
    # [FIX-6] Təhlükəsiz cookie bayraqları
    app.config.update(
        SESSION_COOKIE_HTTPONLY=True,     # JavaScript cookie-ni oxuya bilmir (XSS ilə oğurlanmır)
        SESSION_COOKIE_SECURE=True,       # yalnız HTTPS üzərindən göndərilir
        SESSION_COOKIE_SAMESITE="Lax",    # başqa saytdan gələn POST-larda göndərilmir
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    )

    throttle = LoginThrottle()
    app.throttle = throttle
    device_signer = URLSafeSerializer(app.config["SECRET_KEY"], salt="trusted-device")

    # ---------- DB ----------
    def get_db():
        if "db" not in g:
            g.db = sqlite3.connect(app.config["DATABASE"])
            g.db.row_factory = sqlite3.Row
        return g.db

    @app.teardown_appcontext
    def close_db(_exc):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    def create_user(username, password, role="user", db=None):
        validate_password_policy(password)
        own = db is None
        db = db or sqlite3.connect(app.config["DATABASE"])
        # [FIX-2] Şifrə açıq saxlanmır: scrypt (duzlu, yavaş hash). Alternativ: Argon2id / bcrypt.
        db.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, generate_password_hash(password), role),
        )
        db.commit()
        if own:
            db.close()

    def init_db(seed=True):
        db = sqlite3.connect(app.config["DATABASE"])
        db.executescript(
            """
            DROP TABLE IF EXISTS users;
            CREATE TABLE users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT UNIQUE NOT NULL COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role          TEXT NOT NULL DEFAULT 'user'
            );
            """
        )
        if seed:
            create_user("admin", "Adm!n-Strong-Passw0rd", "admin", db)
            create_user("aysel", "Gunes-Isigi-2026!", "user", db)
            create_user("murad", "Murad#Secure#Login", "user", db)
        db.close()

    app.init_db = init_db
    app.create_user = create_user

    # ---------- CSRF ----------
    # [FIX-7] Hər sessiya üçün təsadüfi CSRF token; hər POST-da yoxlanılır.
    def csrf_token():
        if "_csrf" not in session:
            session["_csrf"] = secrets.token_urlsafe(32)
        return session["_csrf"]

    app.jinja_env.globals["csrf_token"] = csrf_token

    @app.before_request
    def verify_csrf():
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            expected = session.get("_csrf", "")
            if not expected or not secrets.compare_digest(sent, expected):
                abort(400, description="CSRF token yanlışdır.")

    # ---------- Trusted device ----------
    def device_id_for(username):
        raw = request.cookies.get(DEVICE_COOKIE)
        if not raw:
            return None
        try:
            data = device_signer.loads(raw)
        except BadSignature:
            return None
        if data.get("u", "").lower() != username.strip().lower():
            return None
        return data.get("d")

    # ---------- Routes ----------
    @app.route("/")
    def index():
        if "user" in session:
            return render_template("dashboard.html", user=session["user"], role=session["role"])
        return render_template("login.html", message=None, username="")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return redirect(url_for("index"))

        username = request.form.get("username", "").strip()[:64]
        password = request.form.get("password", "")[:256]
        ip = request.remote_addr or "unknown"
        device_id = device_id_for(username)

        # [FIX-3] Brute-force qoruması: kilid yoxlaması şifrə yoxlamasından ƏVVƏL edilir.
        wait = throttle.check(username, ip, device_id)
        if wait:
            resp = app.make_response((
                render_template(
                    "login.html",
                    message=f"Çox sayda uğursuz cəhd. {wait} saniyə sonra yenidən yoxlayın.",
                    username=username,
                ),
                429,
            ))
            resp.headers["Retry-After"] = str(wait)
            return resp

        # [FIX-1] Parametrləşdirilmiş sorğu: istifadəçi girişi SQL kodu kimi icra oluna bilməz.
        user = get_db().execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()

        # [FIX-2]/[FIX-5] Hash müqayisəsi (sabit vaxtlı); istifadəçi yoxdursa belə dummy hash yoxlanır.
        valid = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)
        if user and valid:
            throttle.register_success(username, device_id)
            # [FIX-6] Session fixation-a qarşı: köhnə sessiya silinir, yenisi yaradılır.
            session.clear()
            session.permanent = True
            session["user"] = user["username"]
            session["role"] = user["role"]
            resp = redirect(url_for("index"))
            # Bu brauzeri "tanınmış cihaz" kimi qeyd et (imzalı cookie, 90 gün).
            token = device_signer.dumps({"u": user["username"], "d": device_id or secrets.token_hex(16)})
            resp.set_cookie(DEVICE_COOKIE, token, max_age=90 * 24 * 3600,
                            httponly=True, secure=True, samesite="Lax")
            return resp

        throttle.register_failure(username, ip, device_id)
        # [FIX-5] Həmişə eyni ümumi mesaj — istifadəçi adının mövcudluğu bəlli olmur.
        # [FIX-4] username şablonda avtomatik escape olunur (|safe yoxdur).
        return render_template(
            "login.html", message="İstifadəçi adı və ya şifrə yanlışdır.", username=username
        ), 401

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("index"))

    @app.errorhandler(500)
    def server_error(_e):
        # Daxili xəta detalları istifadəçiyə göstərilmir.
        return "Daxili xəta baş verdi.", 500

    # [FIX-9] Təhlükəsizlik başlıqları
    @app.after_request
    def security_headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; frame-ancestors 'none'; form-action 'self'"
        )
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    return app


if __name__ == "__main__":
    app = create_app()
    if not os.path.exists(app.config["DATABASE"]):
        app.init_db()
    # [FIX-8] debug=False.
    # [FIX-9] HTTPS: lokal test üçün self-signed sertifikat ("adhoc").
    #         Production-da: Nginx/Caddy + Let's Encrypt, HTTP -> HTTPS yönləndirmə.
    cert = os.path.join(BASE_DIR, "cert.pem")
    key = os.path.join(BASE_DIR, "key.pem")
    ssl_ctx = (cert, key) if os.path.exists(cert) and os.path.exists(key) else "adhoc"
    app.run(host="127.0.0.1", port=5001, debug=False, ssl_context=ssl_ctx)
