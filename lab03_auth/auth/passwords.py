"""Зберігання та перевірка паролів — КАРКАС для лабораторної роботи 3.

Здобувач реалізує функцію зберігання за KDF свого варіанта
(Argon2id / scrypt / bcrypt / PBKDF2), додає «перець» і перевірку за сталий час.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os


PEPPER = os.environ.get("AUTH_PEPPER", "").encode()
PBKDF2_ITERATIONS = 600_000 
PBKDF2_DKLEN = 32


# ВРАЗЛИВИЙ зразок (для порівняння у звіті) — НЕ використовувати:
def hash_password_insecure(password: str) -> str:
    # ВРАЗЛИВО: швидка хеш-функція без солі — вразлива до райдужних таблиць.
    return hashlib.sha256(password.encode()).hexdigest()


def hash_password(password: str) -> str:
    """БЕЗПЕЧНО: реалізуйте зберігання за KDF свого варіанта.

    Вимоги:
      – унікальна випадкова сіль на кожен пароль (>= 16 байтів);
      – «перець» із секретного сховища (тут — змінна середовища PEPPER);
      – параметри KDF за чинними рекомендаціями (RFC 9106 для Argon2id).
    """
    salt = os.urandom(16)
    data = _peppered(password.encode("utf-8"))
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        data,
        salt,
        PBKDF2_ITERATIONS,
        dklen=PBKDF2_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(dk).decode("ascii")
    return f"pbkdf2-sha256${PBKDF2_ITERATIONS}${salt_b64}${dk_b64}"


def verify_password(stored: str, password: str) -> bool:
    """Перевірка пароля. Порівняння тегів — лише за сталий час (hmac.compare_digest)."""
    try:
        algo, iter_str, salt_b64, dk_b64 = stored.split("$", 3)
        if algo != "pbkdf2-sha256":
            return False
        iterations = int(iter_str)
        if iterations <= 0:
            return False
        salt = base64.b64decode(salt_b64.encode("ascii"), validate=True)
        expected = base64.b64decode(dk_b64.encode("ascii"), validate=True)
    except (ValueError, TypeError):
        return False

    data = _peppered(password.encode("utf-8"))
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        data,
        salt,
        iterations,
        dklen=len(expected),
    )
    return hmac.compare_digest(dk, expected)


def _peppered(data: bytes) -> bytes:
    return hmac.new(PEPPER, data, hashlib.sha256).digest() if PEPPER else data