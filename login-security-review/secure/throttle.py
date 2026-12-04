"""
Brute-force qoruması (login throttling).

Üç qat:
  1. Hesab üzrə (per-account) mütərəqqi kilid:
       5 uğursuz cəhddən sonra hesab müvəqqəti kilidlənir: 30s, 60s, 120s, ... (maks. 15 dəq).
       Kilid MÜVƏQQƏTİDİR — hücumçu real istifadəçinin hesabını həmişəlik bağlaya bilmir.
  2. IP üzrə (per-IP) limit:
       Bir IP 60 saniyədə 20-dən çox uğursuz cəhd edə bilməz (password spraying-ə qarşı:
       hücumçu bir şifrəni minlərlə hesabda yoxlayanda).
  3. "Tanınmış cihaz" (trusted device) istisnası:
       İstifadəçi əvvəllər uğurla daxil olduğu brauzerdən gəlirsə, onun sayğacı ayrıdır.
       Beləliklə hücumçu hesabı kilidləsə də, real istifadəçi öz cihazından normal daxil olur
       (OWASP "Device Cookies" yanaşması).

Demo üçün yaddaşda (in-memory) saxlanılır. Production-da eyni məntiq Redis-də
(INCR + EXPIRE) saxlanmalıdır ki, bir neçə server prosesi arasında paylaşılsın.
"""
import threading
import time
from dataclasses import dataclass, field

ACCOUNT_FREE_ATTEMPTS = 5          # kilidsiz icazə verilən ardıcıl uğursuz cəhd
ACCOUNT_BASE_LOCK_SECONDS = 30     # ilk kilid müddəti
ACCOUNT_MAX_LOCK_SECONDS = 15 * 60 # kilidin yuxarı həddi
IP_WINDOW_SECONDS = 60
IP_MAX_FAILURES = 20


@dataclass
class _AccountState:
    failures: int = 0
    locked_until: float = 0.0


@dataclass
class _IpState:
    failures: list = field(default_factory=list)  # uğursuz cəhdlərin vaxt damğaları


class LoginThrottle:
    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._lock = threading.Lock()
        self._accounts: dict[str, _AccountState] = {}
        self._ips: dict[str, _IpState] = {}

    @staticmethod
    def _account_key(username: str, device_id: str | None) -> str:
        # Tanınmış cihazın öz sayğacı olur, digər bütün mənbələr ümumi sayğacı paylaşır.
        base = username.strip().lower()
        return f"{base}|device:{device_id}" if device_id else f"{base}|untrusted"

    def check(self, username: str, ip: str, device_id: str | None = None) -> int:
        """Cəhdə icazə varsa 0, yoxdursa neçə saniyə gözləmək lazım olduğunu qaytarır."""
        now = self._clock()
        with self._lock:
            ip_state = self._ips.get(ip)
            if ip_state:
                ip_state.failures = [t for t in ip_state.failures if now - t < IP_WINDOW_SECONDS]
                if len(ip_state.failures) >= IP_MAX_FAILURES:
                    return int(IP_WINDOW_SECONDS - (now - ip_state.failures[0])) + 1

            acc = self._accounts.get(self._account_key(username, device_id))
            if acc and acc.locked_until > now:
                return int(acc.locked_until - now) + 1
        return 0

    def register_failure(self, username: str, ip: str, device_id: str | None = None) -> None:
        now = self._clock()
        with self._lock:
            self._ips.setdefault(ip, _IpState()).failures.append(now)

            acc = self._accounts.setdefault(self._account_key(username, device_id), _AccountState())
            acc.failures += 1
            if acc.failures >= ACCOUNT_FREE_ATTEMPTS:
                exponent = acc.failures - ACCOUNT_FREE_ATTEMPTS
                lock = min(ACCOUNT_BASE_LOCK_SECONDS * (2 ** exponent), ACCOUNT_MAX_LOCK_SECONDS)
                acc.locked_until = now + lock

    def register_success(self, username: str, device_id: str | None = None) -> None:
        # Yalnız bu mənbənin sayğacı sıfırlanır. Tanınmış cihazdan uğurlu giriş
        # hücumçunun (untrusted) sayğacını sıfırlamır — əks halda hücum davam edə bilərdi.
        with self._lock:
            self._accounts.pop(self._account_key(username, device_id), None)
