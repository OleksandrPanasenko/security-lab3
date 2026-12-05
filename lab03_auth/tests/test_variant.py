
from auth.anderson import entropy_bits, min_length, required_space
from auth.lockout import AccountIPLockout
from auth.passwords import (
    hash_password,
    hash_password_insecure,
    verify_password,
)
from auth.totp import RFC6238_TEST_SECRET, hotp, totp, verify_totp
import pytest


def test_anderson_variant_15_values():
    g = required_space(rate_per_minute=5.0, period_days=90, max_probability=1e-7)
    assert g == pytest.approx(6.48e12)

    assert min_length(g, 26) == 10
    assert round(entropy_bits(26, 10), 1) == 47.0

    assert min_length(g, 62) == 8
    assert round(entropy_bits(62, 8), 1) == 47.6

    assert min_length(g, 95) == 7
    assert round(entropy_bits(95, 7), 1) == 46.0


def test_hash_and_verify_password_roundtrip():
    token = hash_password("correct horse battery staple")
    assert token.startswith("pbkdf2-sha256$")
    assert verify_password(token, "correct horse battery staple") is True


def test_hash_password_unique_salt():
    h1 = hash_password("same-password")
    h2 = hash_password("same-password")
    assert h1 != h2
    assert verify_password(h1, "same-password") is True
    assert verify_password(h2, "same-password") is True


def test_verify_password_rejects_wrong_password_and_tampered_hash():
    token = hash_password("secret-pass-123")
    assert verify_password(token, "wrong-pass") is False

    parts = token.split("$")
    parts[-1] = "A" + parts[-1][1:]
    tampered = "$".join(parts)
    assert verify_password(tampered, "secret-pass-123") is False


def test_insecure_sha256_reveals_duplicates_unlike_salted_kdf():
    a = hash_password_insecure("password123")
    b = hash_password_insecure("password123")
    assert a == b
    assert hash_password("password123") != hash_password("password123")


def test_lockout_boundary_and_expiration_for_account_and_ip():
    guard = AccountIPLockout(max_attempts=5, lockout_seconds=300.0)
    t = 1_000.0

    for _ in range(4):
        guard.record_attempt("alice", "192.0.2.10", ok=False, now=t)
        t += 1.0
        assert guard.is_allowed("alice", "192.0.2.10", now=t) is True

    # 5-та невдала спроба досягає межі ліміту та блокує пару (account, ip)
    guard.record_attempt("alice", "192.0.2.10", ok=False, now=t)
    assert guard.is_allowed("alice", "192.0.2.10", now=t + 1.0) is False
    assert guard.is_allowed("alice", "192.0.2.10", now=t + 299.9) is False

    # Після спливання інтервалу блокування доступ відновлюється
    assert guard.is_allowed("alice", "192.0.2.10", now=t + 300.0) is True


def test_lockout_is_scoped_by_account_and_ip_pair():
    guard = AccountIPLockout(max_attempts=3, lockout_seconds=120.0)
    t = 500.0

    for _ in range(3):
        guard.record_attempt("bob", "10.0.0.1", ok=False, now=t)

    assert guard.is_allowed("bob", "10.0.0.1", now=t + 5.0) is False
    # Інший IP для того самого акаунта та інший акаунт з того самого IP не заблоковані
    assert guard.is_allowed("bob", "10.0.0.2", now=t + 5.0) is True
    assert guard.is_allowed("charlie", "10.0.0.1", now=t + 5.0) is True


def test_totp_rfc6238_test_vector():
    # ТЕСТОВИЙ КЛЮЧ — не використовувати поза стендом
    assert totp(RFC6238_TEST_SECRET, at=59, step=30, digits=6) == "287082"


def test_hotp_rfc4226_test_vectors():
    # ТЕСТОВИЙ КЛЮЧ — не використовувати поза стендом
    assert hotp(RFC6238_TEST_SECRET, counter=0, digits=6) == "755224"
    assert hotp(RFC6238_TEST_SECRET, counter=1, digits=6) == "287082"


def test_verify_totp_within_and_outside_window():
    # ТЕСТОВИЙ КЛЮЧ — не використовувати поза стендом
    assert verify_totp(RFC6238_TEST_SECRET, "287082", at=59, step=30, digits=6, window=0) is True
    assert verify_totp(RFC6238_TEST_SECRET, "287082", at=75, step=30, digits=6, window=1) is True
    assert verify_totp(RFC6238_TEST_SECRET, "287082", at=120, step=30, digits=6, window=0) is False