"""
ZƏİF (vulnerable) login tətbiqi — YALNIZ lokal təhsil/test məqsədi üçün.

Bu fayldakı kod qəsdən təhlükəsiz YAZILMAYIB. Hər zəiflik "# [VULN-x]" ilə işarələnib.
Heç vaxt internetə açıq serverdə işə salmayın.

İşə salmaq:
    python vulnerable/app.py         ->  http://127.0.0.1:5000
"""
import os
import sqlite3

from flask import Flask, g, make_response, redirect, render_template_string, request, session

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

PAGE = """
<!doctype html>
<html lang="az">
<head><meta charset="utf-8"><title>Login (zəif versiya)</title></head>
<body style="font-family:sans-serif;max-width:420px;margin:60px auto">
  <h2>Daxil ol</h2>
  {% if message %}
    <!-- [VULN-4] |safe => istifadəçi girişi HTML kimi render olunur (XSS) -->
    <p style="color:#b00">{{ message|safe }}</p>
  {% endif %}
  <!-- [VULN-7] CSRF token yoxdur -->
  <form method="post" action="/login">
    <input name="username" placeholder="İstifadəçi adı" value="{{ username|safe }}"><br><br>
    <input name="password" type="password" placeholder="Şifrə"><br><br>
    <button type="submit">Daxil ol</button>
  </form>
</body>
</html>
"""

DASHBOARD = """
<!doctype html>
<html lang="az"><head><meta charset="utf-8"><title>Panel</title></head>
<body style="font-family:sans-serif;max-width:420px;margin:60px auto">
  <h2>Xoş gəldin, {{ user }}!</h2>
  <p>Rol: {{ role }}</p>
  <a href="/logout">Çıxış</a>
</body></html>
"""


def create_app(db_path=None):
    app = Flask(__name__)
    # [VULN-6] Kodun içində yazılmış, zəif və hamıya məlum gizli açar.
    #          Bu açarı bilən hər kəs öz session cookie-sini (məs. role=admin) saxtalaşdıra bilər.
    app.config["SECRET_KEY"] = "secret123"
    app.config["DATABASE"] = db_path or os.path.join(BASE_DIR, "users.db")
    # [VULN-6] Cookie bayraqları: Secure yoxdur (HTTP üzərindən də göndərilir).
    app.config["SESSION_COOKIE_SECURE"] = False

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

    def init_db():
        db = sqlite3.connect(app.config["DATABASE"])
        db.executescript(
            """
            DROP TABLE IF EXISTS users;
            CREATE TABLE users (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,          -- [VULN-2] şifrə açıq mətn kimi saxlanılır
                role     TEXT NOT NULL DEFAULT 'user'
            );
            """
        )
        db.executemany(
            "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
            [
                ("admin", "admin2024", "admin"),
                ("aysel", "sunshine", "user"),
                ("murad", "Qwerty123", "user"),
            ],
        )
        db.commit()
        db.close()

    app.init_db = init_db

    @app.route("/")
    def index():
        if "user" in session:
            return render_template_string(DASHBOARD, user=session["user"], role=session.get("role"))
        return render_template_string(PAGE, message=request.args.get("msg", ""), username="")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return redirect("/")

        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # [VULN-1] SQL Injection: istifadəçi girişi birbaşa SQL sətrinə yapışdırılır.
        query = (
            "SELECT * FROM users WHERE username = '" + username +
            "' AND password = '" + password + "'"
        )
        try:
            user = get_db().execute(query).fetchone()
        except sqlite3.Error as e:
            # Verilənlər bazası xətası istifadəçiyə göstərilir (məlumat sızması)
            return render_template_string(PAGE, message=f"DB xətası: {e}", username=username), 500

        # [VULN-3] Cəhd sayına heç bir məhdudiyyət yoxdur (brute-force mümkündür).
        if user:
            # [VULN-6] Session fixation-a qarşı session yenilənmir.
            session["user"] = user["username"]
            session["role"] = user["role"]
            return redirect("/")

        # [VULN-5] İstifadəçi adı mövcud olub-olmamasına görə fərqli mesaj (user enumeration).
        exists = get_db().execute(
            "SELECT 1 FROM users WHERE username = ?", (username,)
        ).fetchone()
        if exists:
            msg = "Şifrə yanlışdır."
        else:
            # [VULN-4] İstifadəçi adı escape olunmadan mesaja yazılır (reflected XSS).
            msg = f"<b>{username}</b> adlı istifadəçi tapılmadı."
        return render_template_string(PAGE, message=msg, username=username), 401

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect("/")

    # [VULN-9] Heç bir təhlükəsizlik başlığı (CSP, X-Frame-Options, HSTS ...) əlavə olunmur.
    return app


if __name__ == "__main__":
    app = create_app()
    app.init_db()
    # [VULN-8] debug=True: Werkzeug debugger səhv anında brauzerdə Python konsolu açır.
    # [VULN-9] HTTPS yoxdur — şifrə şəbəkədə açıq mətn kimi gedir.
    app.run(host="127.0.0.1", port=5000, debug=True)
