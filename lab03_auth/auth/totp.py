import hashlib
import hmac
import struct
import time
from typing import Callable


def _digest_fn(algorithm: str) -> Callable:
    algo = algorithm.lower()
    if algo == "sha1":
        return hashlib.sha1
    if algo == "sha256":
        return hashlib.sha256
    if algo == "sha512":
        return hashlib.sha512
    raise ValueError(f"Непідтримуваний алгоритм HMAC: {algorithm}")


def hotp(
    secret: bytes,
    counter: int,
    digits: int = 6,
    algorithm: str = "sha1",
) -> str:
    if counter < 0:
        raise ValueError("Лічильник HOTP не може бути від'ємним")
    if not (1 <= digits <= 10):
        raise ValueError("Кількість цифр коду має бути в межах 1..10")

    digest_mod = _digest_fn(algorithm)
    msg = struct.pack(">Q", counter)
    mac = hmac.new(secret, msg, digest_mod).digest()

    offset = mac[-1] & 0x0F
    binary_code = (
        ((mac[offset] & 0x7F) << 24)
        | ((mac[offset + 1] & 0xFF) << 16)
        | ((mac[offset + 2] & 0xFF) << 8)
        | (mac[offset + 3] & 0xFF)
    )
    otp_int = binary_code % (10**digits)
    return str(otp_int).zfill(digits)


def totp(
    secret: bytes,
    at: int | float | None = None,
    step: int = 30,
    digits: int = 6,
    t0: int = 0,
    algorithm: str = "sha1",
) -> str:
    if step <= 0:
        raise ValueError("Крок часу step має бути додатним")
    timestamp = int(time.time()) if at is None else int(at)
    if timestamp < t0:
        raise ValueError("Час не може бути меншим за початковий момент t0")

    counter = (timestamp - t0) // step
    return hotp(secret=secret, counter=counter, digits=digits, algorithm=algorithm)


def verify_totp(
    secret: bytes,
    code: str,
    at: int | float | None = None,
    step: int = 30,
    digits: int = 6,
    window: int = 1,
    t0: int = 0,
    algorithm: str = "sha1",
) -> bool:
    timestamp = int(time.time()) if at is None else int(at)
    if timestamp < t0 or window < 0:
        return False
    center_counter = (timestamp - t0) // step
    for delta in range(-window, window + 1):
        candidate_counter = center_counter + delta
        if candidate_counter < 0:
            continue
        expected = hotp(
            secret=secret,
            counter=candidate_counter,
            digits=digits,
            algorithm=algorithm,
        )
        if hmac.compare_digest(expected, code):
            return True
    return False


# ТЕСТОВИЙ КЛЮЧ — не використовувати поза стендом
RFC6238_TEST_SECRET = b"12345678901234567890"

if __name__ == "__main__":
    if totp(RFC6238_TEST_SECRET, at=59, step=30, digits=6) == "287082":
        print("Контрольний вектор TOTP (T=59) пройдено успішно: 287082")
    print("Повторна перевірка TOTP (T=0) з тим же кодом:", 
          verify_totp(RFC6238_TEST_SECRET, "287082", at=0, step=30, digits=6))
    print("Повторна перевірка TOTP (T=89) з тим же кодом:", 
          verify_totp(RFC6238_TEST_SECRET, "287082", at=89, step=30, digits=6))
    print("Повторна перевірка TOTP (T=90) з тим же кодом:", 
          verify_totp(RFC6238_TEST_SECRET, "287082", at=90, step=30, digits=6))
    print("Повторна перевірка TOTP (T=0) з тим же кодом і вікном 0:", 
          verify_totp(RFC6238_TEST_SECRET, "287082", window=0, at=0, step=30, digits=6))
    print("Повторна перевірка TOTP (T=89) з тим же кодом і вікном 0:", 
          verify_totp(RFC6238_TEST_SECRET, "287082", window=0, at=89, step=30, digits=6))
    print("Повторна перевірка TOTP (T=59) з тим же кодом і вікном 0:", 
          verify_totp(RFC6238_TEST_SECRET, "287082", window=0, at=59, step=30, digits=6))