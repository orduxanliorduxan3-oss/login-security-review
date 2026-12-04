# Login Page Security Review

**NV ProjectLab — Cybersecurity Interview Task**

Bu layihədə sadə bir login sisteminin təhlükəsizlik analizi aparılıb. İki versiya var:

| Qovluq | Təsvir |
|---|---|
| [`vulnerable/`](vulnerable/app.py) | Qəsdən zəif yazılmış login (Flask + SQLite). Hər zəiflik kodda `[VULN-x]` ilə işarələnib. |
| [`secure/`](secure/app.py) | Eyni tətbiqin düzəldilmiş versiyası. Hər düzəliş `[FIX-x]` ilə işarələnib. |
| [`tests/`](tests/) | Hər zəifliyin zəif versiyada **işlədiyini** və düzəldilmiş versiyada **bloklandığını** sübut edən avtomatik testlər (30 test). |

> **Qayda:** Bütün testlər yalnız lokal mühitdə (`127.0.0.1`) və Flask test klientində aparılıb. Heç bir real sayta və ya sistemə sorğu göndərilməyib.

---

## 1. Layihə haqqında

Məqsəd hücum etmək deyil — login səhifəsində tipik zəiflikləri görmək, risk səviyyəsini düzgün qiymətləndirmək və praktik həll yolu göstərməkdir. Bunun üçün minimal login tətbiqi yazdım, onu analiz etdim, **9 zəiflik** tapdım, hər biri üçün proof-of-concept test yazdım və sonra hamısını düzəldilmiş versiyada aradan qaldırdım.

## 2. Test mühiti

| | |
|---|---|
| Dil / framework | Python 3.13, Flask 3.1, Werkzeug 3.1 |
| Verilənlər bazası | SQLite (lokal fayl) |
| Test alətləri | `pytest`, `curl`, Browser DevTools |
| Əməliyyat sistemi | Linux (Windows/macOS-da da işləyir) |

### Quraşdırma

```bash
git clone https://github.com/orduxanliorduxan3-oss/login-security-review.git
cd login-security-review
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### İşə salma

```bash
# Zəif versiya (HTTP)
python vulnerable/app.py           # http://127.0.0.1:5000

# Düzəldilmiş versiya (HTTPS, self-signed sertifikat)
python secure/app.py               # https://127.0.0.1:5001
```

Test istifadəçiləri:

| İstifadəçi | Zəif versiyada şifrə | Düzəldilmiş versiyada şifrə |
|---|---|---|
| admin | `admin2024` | `Adm!n-Strong-Passw0rd` |
| aysel | `sunshine` | `Gunes-Isigi-2026!` |
| murad | `Qwerty123` | `Murad#Secure#Login` |

### Testləri işlətmək

```bash
python -m pytest -v
```

```
tests/test_vulnerable.py  — 11 test: hücumlar zəif versiyada UĞURLU olur
tests/test_secure.py      — 19 test: eyni hücumlar düzəldilmiş versiyada BLOKLANIR
============================== 30 passed ==============================
```

---

## 3. Tapılan zəifliklər — xülasə

| # | Zəiflik | Risk | Həll |
|---|---|---|---|
| 1 | SQL Injection | **Critical** | Parametrləşdirilmiş sorğu |
| 2 | Şifrələrin açıq mətn kimi saxlanması | **High** | scrypt / Argon2id hash |
| 3 | Brute-force qorumasının olmaması | **High** | Mütərəqqi kilid + IP limiti + tanınmış cihaz |
| 4 | Reflected XSS | **High** | Avtomatik escape, `\|safe`-in silinməsi, CSP |
| 5 | İstifadəçi adlarının aşkarlanması (user enumeration) | **Medium** | Eyni mesaj, eyni status, sabit vaxt |
| 6 | Zəif `SECRET_KEY` və təhlükəsiz olmayan session | **High** | Təsadüfi açar, `HttpOnly/Secure/SameSite`, session yenilənməsi |
| 7 | CSRF qorumasının olmaması | **Medium** | CSRF token |
| 8 | Debug rejimi aktiv | **Critical** (əgər serverə çıxarsa) | `debug=False`, ümumi xəta səhifəsi |
| 9 | HTTPS və təhlükəsizlik başlıqlarının olmaması | **High** | TLS, HSTS, CSP, X-Frame-Options |

Risk səviyyəsi **təsir × ehtimal** prinsipi ilə (OWASP Risk Rating Methodology-ə uyğun) qiymətləndirilib.

---

## 4. Zəifliklərin ətraflı izahı və həlli

### 4.1 SQL Injection — 🔴 Critical

**Nədir?** İstifadəçinin daxil etdiyi mətn birbaşa SQL sorğusuna yapışdırılır. Hücumçu xüsusi simvollarla sorğunun məntiqini dəyişə bilir.

**Zəif kod** (`vulnerable/app.py`):
```python
query = ("SELECT * FROM users WHERE username = '" + username +
         "' AND password = '" + password + "'")
user = get_db().execute(query).fetchone()
```

**Proof of concept:** istifadəçi adı `admin' --`, şifrə istənilən:
```sql
SELECT * FROM users WHERE username = 'admin' --' AND password = '...'
```
`--` SQL-də şərhdir, şifrə yoxlaması tamamilə ləğv olunur → **admin kimi şifrəsiz giriş**.
Həmçinin şifrə sahəsinə `' OR '1'='1` yazmaq da bazadakı ilk istifadəçi kimi daxil olmağa imkan verir. `'` simvolu isə DB xəta mesajını ekrana çıxarır (məlumat sızması).

```bash
$ curl -d "username=admin' --&password=x" http://127.0.0.1:5000/login
302 -> /          # uğurlu giriş
```

**Niyə Critical:** autentifikasiya tam keçilir, admin hüquqları əldə olunur, bütün bazanın oxunması/silinməsi mümkündür; istismarı çox asandır.

**Həll** (`secure/app.py`):
```python
user = get_db().execute(
    "SELECT id, username, password_hash, role FROM users WHERE username = ?",
    (username,),
).fetchone()
```
`?` yer tutucusu ilə verilən dəyər həmişə **data** kimi ötürülür, heç vaxt SQL kodu kimi icra olunmur. Əlavə olaraq: şifrə SQL-də müqayisə olunmur (hash tətbiqdə yoxlanır), DB xətaları istifadəçiyə göstərilmir.

---

### 4.2 Şifrələrin açıq (hash-siz) saxlanması — 🟠 High

**Nədir?** `users.password` sütununda şifrələr olduğu kimi saxlanılır (`admin2024`). Baza sızarsa (SQLi, backup, daxili işçi), bütün şifrələr dərhal oxunur; insanlar eyni şifrəni başqa saytlarda da işlətdiyi üçün zərər tətbiqdən kənara çıxır (credential stuffing).

**Həll:**
```python
from werkzeug.security import generate_password_hash, check_password_hash

# Qeydiyyat
password_hash = generate_password_hash(password)   # scrypt, təsadüfi duz (salt) ilə
# Giriş
check_password_hash(user["password_hash"], password)  # sabit vaxtlı müqayisə
```
Bazada saxlanan dəyər: `scrypt:32768:8:1$<salt>$<hash>`. scrypt **yavaş** və **yaddaş tələb edən** alqoritmdir — GPU ilə milyardlarla təxmin etmək praktik deyil. Alternativ: **Argon2id** (OWASP-ın birinci tövsiyəsi) və ya bcrypt. MD5/SHA-1/SHA-256 kimi sürətli hash-lər şifrə üçün **yararsızdır**.

Əlavə olaraq minimal şifrə siyasəti əlavə olundu: ən azı 12 simvol və yayğın şifrələrin qadağası (`validate_password_policy`).

---

### 4.3 Brute-force qorumasının olmaması — 🟠 High

**Nədir?** Eyni hesaba limitsiz şifrə cəhdi etmək olur. Test `test_no_brute_force_protection` 200 uğursuz cəhddən sonra da doğru şifrənin qəbul olunduğunu göstərir. `sunshine`, `Qwerty123` kimi şifrələr hər lüğətin ilk yüzlüyündədir — saniyələr içində tapılır.

**Həll:** 3 qatlı qoruma (`secure/throttle.py`) — ətraflı izah [6-cı bölmədə](#6-brute-force-üçün-düşündüyüm-həll).

```python
wait = throttle.check(username, ip, device_id)   # şifrə yoxlanmazdan ƏVVƏL
if wait:
    return render_template(..., message=f"... {wait} saniyə sonra yenidən yoxlayın."), 429
```

---

### 4.4 Reflected XSS — 🟠 High

**Nədir?** Mövcud olmayan istifadəçi adı xəta mesajına escape olunmadan yazılır və şablonda `|safe` ilə render edilir:
```python
msg = f"<b>{username}</b> adlı istifadəçi tapılmadı."
```
```html
<p>{{ message|safe }}</p>
```
İstifadəçi adı kimi `<script>alert(document.cookie)</script>` göndərildikdə skript brauzerdə icra olunur. Hücumçu bunu qurbanın brauzerində avtomatik POST göndərən səhifə ilə istismar edə bilər: session cookie oğurlanması (cookie `HttpOnly` deyil), saxta login forması ilə şifrə toplanması və s.

**Həll:**
- `|safe` silindi — Jinja2 avtomatik escape edir: `<script>` → `&lt;script&gt;`.
- İstifadəçi girişi HTML-ə heç vaxt əl ilə birləşdirilmir.
- **Content-Security-Policy** (`script-src 'self'`) — escape bir yerdə unudulsa belə, inline skript icra olunmur (dərin müdafiə).
- Session cookie `HttpOnly` — JavaScript ilə oxuna bilmir.

---

### 4.5 İstifadəçi adlarının aşkarlanması (User Enumeration) — 🟡 Medium

**Nədir?** Mövcud istifadəçi üçün "Şifrə yanlışdır", mövcud olmayan üçün "... tapılmadı" mesajı qaytarılır. Hücumçu əvvəlcə hansı adların mövcud olduğunu müəyyən edir, sonra brute-force-u yalnız onlara yönəldir.

**Həll:**
```python
# İstifadəçi yoxdursa belə dummy hash yoxlanır — cavab vaxtı da fərqlənmir
valid = check_password_hash(user["password_hash"] if user else _DUMMY_HASH, password)
...
return render_template("login.html", message="İstifadəçi adı və ya şifrə yanlışdır."), 401
```
Hər iki halda eyni mesaj, eyni HTTP status (401) və təxminən eyni cavab vaxtı.

---

### 4.6 Zəif `SECRET_KEY` və təhlükəsiz olmayan session — 🟠 High

**Nədir?**
- `SECRET_KEY = "secret123"` koddadır. Flask session-u imzalı cookie-də saxlayır; açarı bilən hər kəs `{"user": "hacker", "role": "admin"}` cookie-si yaradıb **admin** ola bilər (`test_session_forgery_with_known_secret` bunu sübut edir).
- Cookie-də `Secure`, `SameSite` bayraqları yoxdur.
- Girişdən sonra session yenilənmir (session fixation riski).

**Həll:**
```python
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)
...
session.clear()          # girişdə köhnə sessiya silinir
session["user"] = ...
```

---

### 4.7 CSRF qorumasının olmaması — 🟡 Medium

**Nədir?** Login (və logout) formasında CSRF token yoxdur. Başqa sayt istifadəçinin brauzerindən bu tətbiqə gizli POST göndərə bilər. Login CSRF-də qurban hücumçunun hesabına daxil edilir və daxil etdiyi məlumatlar hücumçuya gedir; logout GET ilə olduğu üçün `<img src="/logout">` ilə istifadəçini çıxarmaq olur.

**Həll:** hər sessiyaya təsadüfi token, hər POST-da `secrets.compare_digest` ilə yoxlama; logout yalnız POST + token; əlavə olaraq `SameSite=Lax` cookie.
```html
<input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
```
(Production-da `Flask-WTF` / `CSRFProtect` istifadə etmək olar.)

---

### 4.8 Debug rejimi aktiv — 🔴 Critical (serverə çıxarsa)

**Nədir?** `app.run(debug=True)`. Xəta baş verdikdə Werkzeug debugger brauzerdə interaktiv Python konsolu açır — PIN zəif qorunarsa, bu birbaşa **serverdə kod icrası (RCE)** deməkdir. Bundan əlavə stack trace, fayl yolları və konfiqurasiya sızır.

**Həll:** `debug=False`, ümumi `500` səhifəsi (`errorhandler(500)`), production-da Gunicorn/uWSGI kimi WSGI server.

---

### 4.9 HTTPS və təhlükəsizlik başlıqlarının olmaması — 🟠 High

**Nədir?** Tətbiq HTTP üzərindən işləyir — eyni Wi-Fi şəbəkəsindəki hücumçu şifrəni və session cookie-ni açıq mətn kimi görür (man-in-the-middle). CSP, X-Frame-Options kimi başlıqlar olmadığı üçün XSS-in təsiri böyükdür və səhifə başqa sayta iframe ilə yerləşdirilə bilər (clickjacking).

**Həll:**
- Lokal: `ssl_context="adhoc"` (self-signed) — `https://127.0.0.1:5001`.
- Production: Nginx/Caddy arxasında Let's Encrypt sertifikatı, HTTP → HTTPS yönləndirmə.
- Başlıqlar:
```python
resp.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; frame-ancestors 'none'; ..."
resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
resp.headers["X-Frame-Options"] = "DENY"
resp.headers["X-Content-Type-Options"] = "nosniff"
resp.headers["Referrer-Policy"] = "no-referrer"
resp.headers["Cache-Control"] = "no-store"
```

---

## 5. Düzəldilmiş versiya

Tam kod: [`secure/app.py`](secure/app.py), [`secure/throttle.py`](secure/throttle.py), [`secure/templates/`](secure/templates/).

Real serverdə yoxlama (`curl`):
```text
--- ZƏİF VERSİYA
SQLi (admin' --)        -> 302  (giriş uğurlu)

--- DÜZƏLDİLMİŞ VERSİYA
SQLi (admin' --)        -> 401
cəhd 1..5 (yanlış şifrə) -> 401
cəhd 6                   -> 429 Too Many Requests  (Retry-After başlığı ilə)
Content-Security-Policy, Strict-Transport-Security, X-Frame-Options  -> mövcuddur
```

---

## 6. Brute-force üçün düşündüyüm həll

> *Sual: Hücumçu eyni hesaba dəqiqədə 1000 dəfə şifrə yoxlayırsa, bunun qarşısını necə alardınız? İstifadəçi təcrübəsini pozmadan necə qoruyardınız?*

### Problem
Sadə həllərin hər birinin zəif tərəfi var:
- **Yalnız IP limiti** — hücumçu botnet və ya proxy ilə hər cəhdi fərqli IP-dən edir.
- **Yalnız daimi hesab kilidi** (məs. 5 səhvdən sonra bloklama) — hücumçu istənilən istifadəçini qəsdən kilidləyə bilər (DoS); real istifadəçi əziyyət çəkir.

### Seçdiyim yanaşma: 3 qat

**1. Hesab üzrə mütərəqqi (eksponensial) müvəqqəti kilid**
- İlk 5 uğursuz cəhd — sərbəst (insan səhv yazır, normaldır).
- Sonra: 30 san → 60 san → 2 dəq → 4 dəq → … → maksimum 15 dəq.
- Kilid **müvəqqətidir** və uğurlu girişdən sonra sıfırlanır.
- Kilid yoxlaması şifrə yoxlamasından **əvvəl** olur — kilidli vaxtda doğru şifrə belə qəbul edilmir, yəni hücumçu cavabdan heç nə öyrənmir.

**2. IP üzrə limit** — bir IP 60 saniyədə 20-dən çox uğursuz cəhd edə bilməz. Bu, bir şifrəni minlərlə hesabda yoxlamağa (**password spraying**) qarşıdır.

**3. "Tanınmış cihaz" (device cookie) — UX-in qorunması**
İstifadəçi uğurla daxil olduqda brauzerə imzalı `trusted_device` cookie yazılır (HttpOnly, Secure, 90 gün). Bu cihazdan gələn cəhdlərin **ayrı sayğacı** olur. Nəticə: hücumçu `aysel` hesabını tanınmayan mənbələrdən kilidləsə də, Aysel öz noutbukundan heç bir maneə görmədən daxil olur. (OWASP "Device Cookies" tövsiyəsi.) Bunu `test_trusted_device_not_locked_out_by_attacker` testi sübut edir.

### Rəqəmlərlə: dəqiqədə 1000 cəhd
`test_1000_attempts_per_minute_scenario` testi 60 saniyədə, hər biri **fərqli IP-dən** 1000 cəhdi simulyasiya edir:

| Vaxt | Hücumçunun cəhdləri | Şifrə yoxlamasına çatan |
|---|---|---|
| İlk 60 saniyə | 1 000 | **6** |
| İlk 15 dəqiqə | 15 000 | 9 |
| Hər növbəti saat | 60 000 | 4 |

Yəni dəqiqədə 1000 cəhd edən hücum ildə təxminən 35 000 real yoxlamaya enir (ildə ~525 milyon əvəzinə); 12+ simvollu, yayğın olmayan şifrə (siyasət tələb edir) bu sürətlə praktik olaraq tapılmır.

### Real istifadəçi nə hiss edir?
- Normal halda — **heç nə**. Gecikmə, CAPTCHA, əlavə addım yoxdur.
- Şifrəni 5 dəfə səhv yazsa — qısa (30 san) gözləmə və aydın mesaj: *"N saniyə sonra yenidən yoxlayın"*, HTTP `Retry-After` başlığı ilə.
- Hücum altında olsa belə — öz cihazından normal daxil olur.

### Production üçün əlavələr (bu demoda yoxdur)
- Sayğaclar **Redis**-də (`INCR` + `EXPIRE`) — bir neçə server prosesi arasında paylaşılsın; demo yaddaşda saxlayır.
- 3 uğursuz cəhddən sonra yalnız tanınmayan cihazlar üçün **CAPTCHA** (Cloudflare Turnstile / hCaptcha) — insan üçün bir klik, bot üçün baha.
- Uğursuz cəhdlər barədə istifadəçiyə **email bildirişi** və **MFA** (TOTP / passkey) — şifrə tapılsa belə hesab qorunur.
- Sızmış şifrələrin yoxlanması (Have I Been Pwned *k-anonymity* API).
- Monitorinq/alert: bir hesaba və ya IP-dən anomal cəhd sayı → SIEM / log.
- WAF / reverse proxy səviyyəsində ümumi rate limit (Nginx `limit_req`).

---

## 7. Layihənin strukturu

```
login-security-review/
├── README.md
├── requirements.txt
├── vulnerable/
│   └── app.py              # zəif versiya  [VULN-1..9]
├── secure/
│   ├── app.py              # düzəldilmiş versiya  [FIX-1..9]
│   ├── throttle.py         # brute-force qoruması
│   └── templates/
│       ├── login.html
│       └── dashboard.html
├── tests/
│   ├── conftest.py
│   ├── test_vulnerable.py  # PoC: hücumlar işləyir
│   └── test_secure.py      # hücumlar bloklanır
└── docs/
    └── report.pdf          # bu README-nin PDF versiyası
```

## 8. İstinadlar

- OWASP Top 10 (2021): A01 Broken Access Control, A02 Cryptographic Failures, A03 Injection, A05 Security Misconfiguration, A07 Identification and Authentication Failures
- OWASP Cheat Sheets: Authentication, Password Storage, SQL Injection Prevention, Cross Site Scripting Prevention, CSRF Prevention, Session Management
- OWASP — Slow Down Online Guessing Attacks with Device Cookies
- NIST SP 800-63B — Digital Identity Guidelines (Authentication)
