from dataclasses import dataclass

DEFAULT_MAX_ATTEMPTS = 5
DEFAULT_LOCKOUT_SECONDS = 300.0


@dataclass
class _AttemptState:
    failed_count: int = 0
    locked_until: float | None = None


class AccountIPLockout:
    def __init__(
        self,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        lockout_seconds: float = DEFAULT_LOCKOUT_SECONDS,
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts має бути >= 1")
        if lockout_seconds <= 0:
            raise ValueError("lockout_seconds має бути > 0")
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        self._states: dict[tuple[str, str], _AttemptState] = {}

    def _refresh_lock(self, key: tuple[str, str], now: float) -> _AttemptState:
        state = self._states.setdefault(key, _AttemptState())
        if state.locked_until is not None and now >= state.locked_until:
            state.failed_count = 0
            state.locked_until = None
        return state

    def is_allowed(self, account: str, ip: str, now: float) -> bool:
        key = (account, ip)
        state = self._refresh_lock(key, now)
        return state.locked_until is None

    def record_attempt(self, account: str, ip: str, ok: bool, now: float) -> None:
        key = (account, ip)
        state = self._refresh_lock(key, now)
        if state.locked_until is not None:
            return
        if ok:
            state.failed_count = 0
            state.locked_until = None
            return
        state.failed_count += 1
        if state.failed_count >= self.max_attempts:
            state.locked_until = now + self.lockout_seconds


_default_lockout = AccountIPLockout()


def record_attempt(
    account: str, ok: bool, now: float, ip: str = "127.0.0.1"
) -> None:
    _default_lockout.record_attempt(account=account, ip=ip, ok=ok, now=now)


def is_allowed(account: str, now: float, ip: str = "127.0.0.1") -> bool:
    return _default_lockout.is_allowed(account=account, ip=ip, now=now)