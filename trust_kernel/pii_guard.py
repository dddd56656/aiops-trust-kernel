"""Deterministic PII & Secret scrubber with in-memory TTL-bounded reversible vault.

Pattern ordering runs strictly most-specific -> least-specific so longer credentials or
18-digit China Resident ID cards are never partially consumed by narrower patterns:
1. ``bearer_token`` (``Bearer <token>``)
2. ``api_key`` (``sk-...``, ``ghp_/gho_/ghu_/ghs_/ghr_...``, ``github_pat_...``, ``AKIA...``, ``AIza...``, ``xox[baprs]-...``)
3. ``email``
4. ``id_card`` (18-digit China Resident ID; optional strict mod-11 checksum filter)
5. ``bank_card`` (16-19 digit or 4-4-4-4[+1-3] grouped card; optional strict Luhn filter)
6. ``phone`` (China mobile with optional ``+86`` and separators)

Raw secrets inside ``ReversibleVault`` live strictly in process memory, expire via TTL,
and are NEVER printed in ``__repr__``, ``__str__``, or audit summaries.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
import re
import secrets
import threading
import time
from typing import Any

_ID_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_ID_CHECK_CODES = "10X98765432"


def is_valid_china_id_checksum(id_str: str) -> bool:
    """Validate 18-digit China Resident ID card ISO 7064 Mod 11-2 check digit."""
    raw = id_str.strip().upper()
    if len(raw) != 18 or not raw[:17].isdigit():
        return False
    total = sum(int(raw[i]) * _ID_WEIGHTS[i] for i in range(17))
    return _ID_CHECK_CODES[total % 11] == raw[17]


def is_valid_luhn(card_str: str) -> bool:
    """Validate numeric bank card number using the Luhn mod-10 checksum."""
    digits = re.sub(r"[\s\-]", "", card_str)
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    reverse = digits[::-1]
    for idx, ch in enumerate(reverse):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        checksum += n
    return checksum % 10 == 0


_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]{8,}=*)")

_API_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(?:"
    r"sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{12,}"
    r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}"
    r"|github_pat_[A-Za-z0-9_]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_\-]{25,}"
    r"|xox[baprs]-[0-9A-Za-z\-]{12,}"
    r")(?![A-Za-z0-9_\-])"
)

_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"
    r"(?![A-Za-z0-9\-])"
)

_ID_CARD_RE = re.compile(
    r"(?<!\d)"
    r"[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]"
    r"(?![0-9A-Za-z])"
)

_BANK_CARD_RE = re.compile(
    r"(?<!\d)"
    r"(?:\d{4}[ \-]\d{4}[ \-]\d{4}[ \-]\d{4}(?:[ \-]\d{1,3})?|\d{16,19})"
    r"(?!\d)"
)

_PHONE_RE = re.compile(
    r"(?<!\d)"
    r"(?:\+?86[\-\s]?)?1[3-9]\d(?:[\-\s]?\d{4}){2}"
    r"(?!\d)"
)

_PLACEHOLDER_TOKEN_RE = re.compile(r"\[[A-Z_]+_\d+\]")


class ReversibleVault:
    """In-memory-only, thread-safe, TTL-bounded placeholder -> original-value vault.

    Never writes to disk and never discloses stored raw values in ``__repr__`` / ``__str__``.
    """

    def __init__(
        self,
        *,
        ttl_seconds: float = 300.0,
        max_entries: int = 10_000,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be > 0")
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self.ttl_seconds = float(ttl_seconds)
        self.max_entries = int(max_entries)
        self._clock = clock
        self._lock = threading.Lock()
        # scope_id -> (expires_at, placeholder -> raw_value, raw_value -> placeholder)
        self._scopes: dict[str, tuple[float, dict[str, str], dict[str, str]]] = {}
        self._total_entries = 0

    def _purge_expired_locked(self, now: float) -> int:
        expired = [sid for sid, (exp, _, _) in self._scopes.items() if exp <= now]
        removed = 0
        for sid in expired:
            _, fwd, _ = self._scopes.pop(sid)
            removed += len(fwd)
        self._total_entries -= removed
        return removed

    def _evict_if_full_locked(self) -> None:
        while self._total_entries >= self.max_entries and self._scopes:
            oldest_sid = min(self._scopes.items(), key=lambda item: item[1][0])[0]
            _, fwd, _ = self._scopes.pop(oldest_sid)
            self._total_entries -= len(fwd)

    def put_or_get_placeholder(self, scope_id: str, tag: str, raw_value: str) -> str:
        """Store ``raw_value`` deterministically inside ``scope_id`` and return its placeholder."""
        now = self._clock()
        with self._lock:
            self._purge_expired_locked(now)
            entry = self._scopes.get(scope_id)
            if entry is None:
                fwd: dict[str, str] = {}
                rev: dict[str, str] = {}
                exp = now + self.ttl_seconds
                self._scopes[scope_id] = (exp, fwd, rev)
            else:
                exp, fwd, rev = entry

            existing = rev.get(raw_value)
            if existing is not None:
                return existing

            if self._total_entries >= self.max_entries:
                self._evict_if_full_locked()
                # Re-ensure current scope still exists after eviction
                entry = self._scopes.get(scope_id)
                if entry is None:
                    fwd = {}
                    rev = {}
                    self._scopes[scope_id] = (now + self.ttl_seconds, fwd, rev)
                else:
                    _, fwd, rev = entry

            prefix = f"[{tag}_"
            seq = sum(1 for ph in fwd if ph.startswith(prefix)) + 1
            placeholder = f"[{tag}_{seq}]"
            fwd[placeholder] = raw_value
            rev[raw_value] = placeholder
            self._total_entries += 1
            return placeholder

    def restore(self, text: str, scope_id: str, *, strict: bool = False) -> str:
        """Restore placeholders for ``scope_id`` inside a trusted boundary."""
        now = self._clock()
        with self._lock:
            self._purge_expired_locked(now)
            entry = self._scopes.get(scope_id)
            if entry is None:
                if strict:
                    raise KeyError(f"Vault scope '{scope_id}' missing or expired")
                return text
            mapping = dict(entry[1])

        def _repl(match: re.Match[str]) -> str:
            token = match.group(0)
            return mapping.get(token, token)

        return _PLACEHOLDER_TOKEN_RE.sub(_repl, text)

    def purge_expired(self) -> int:
        with self._lock:
            return self._purge_expired_locked(self._clock())

    def clear_scope(self, scope_id: str) -> bool:
        with self._lock:
            entry = self._scopes.pop(scope_id, None)
            if entry is None:
                return False
            self._total_entries -= len(entry[1])
            return True

    def clear(self) -> None:
        with self._lock:
            self._scopes.clear()
            self._total_entries = 0

    def stats(self) -> dict[str, int | float]:
        with self._lock:
            self._purge_expired_locked(self._clock())
            return {
                "active_scopes": len(self._scopes),
                "stored_entries": self._total_entries,
                "max_entries": self.max_entries,
                "ttl_seconds": self.ttl_seconds,
            }

    def __repr__(self) -> str:
        st = self.stats()
        return (
            f"ReversibleVault(active_scopes={st['active_scopes']}, "
            f"stored_entries={st['stored_entries']}, ttl_seconds={st['ttl_seconds']})"
        )

    __str__ = __repr__


@dataclass(frozen=True)
class RedactionResult:
    """Result of deterministic PII scrubbing (audit summary contains zero raw secrets)."""

    text: str
    counts: dict[str, int] = field(default_factory=dict)
    vault_scope_id: str | None = None

    @property
    def total_redacted(self) -> int:
        return sum(self.counts.values())

    @property
    def had_redactions(self) -> bool:
        return self.total_redacted > 0

    def audit_summary(self) -> dict[str, Any]:
        """Return safe, loggable redaction metadata containing zero raw PII values."""
        return {
            "total_redacted": self.total_redacted,
            "counts_by_type": dict(sorted(self.counts.items())),
            "reversible": self.vault_scope_id is not None,
            "vault_scope_id": self.vault_scope_id,
        }


class PIIScrubber:
    """Deterministic regex PII/secret scrubber with optional in-memory ``ReversibleVault``."""

    def __init__(
        self,
        *,
        strict_id_checksum: bool = False,
        strict_luhn: bool = False,
    ) -> None:
        self.strict_id_checksum = bool(strict_id_checksum)
        self.strict_luhn = bool(strict_luhn)

    def scrub(
        self,
        text: str,
        *,
        vault: ReversibleVault | None = None,
        scope_id: str | None = None,
    ) -> RedactionResult:
        cleaned = text or ""
        counts: dict[str, int] = {}
        active_scope: str | None = None
        if vault is not None:
            active_scope = scope_id or f"pii_{secrets.token_hex(8)}"

        def _make_placeholder(tag: str, raw_val: str) -> str:
            if vault is not None and active_scope is not None:
                return vault.put_or_get_placeholder(active_scope, tag, raw_val)
            return f"[{tag}]"

        # 1. Bearer tokens (preserve "Bearer " prefix, mask token value)
        def _repl_bearer(match: re.Match[str]) -> str:
            prefix, token = match.group(1), match.group(2)
            counts["bearer_token"] = counts.get("bearer_token", 0) + 1
            return f"{prefix}{_make_placeholder('BEARER_TOKEN', token)}"

        cleaned = _BEARER_RE.sub(_repl_bearer, cleaned)

        # 2. API keys (sk-..., ghp_..., github_pat_..., AKIA..., AIza..., xoxb-...)
        def _repl_api_key(match: re.Match[str]) -> str:
            counts["api_key"] = counts.get("api_key", 0) + 1
            return _make_placeholder("API_KEY", match.group(0))

        cleaned = _API_KEY_RE.sub(_repl_api_key, cleaned)

        # 3. Email addresses
        def _repl_email(match: re.Match[str]) -> str:
            counts["email"] = counts.get("email", 0) + 1
            return _make_placeholder("EMAIL", match.group(0))

        cleaned = _EMAIL_RE.sub(_repl_email, cleaned)

        # 4. China 18-digit Resident ID card (must precede bank_card & phone)
        def _repl_id_card(match: re.Match[str]) -> str:
            val = match.group(0)
            if self.strict_id_checksum and not is_valid_china_id_checksum(val):
                return val
            counts["id_card"] = counts.get("id_card", 0) + 1
            return _make_placeholder("ID_CARD", val)

        cleaned = _ID_CARD_RE.sub(_repl_id_card, cleaned)

        # 5. Bank card numbers (16-19 digits or 4-4-4-4[+1-3] grouped)
        def _repl_bank_card(match: re.Match[str]) -> str:
            val = match.group(0)
            if self.strict_luhn and not is_valid_luhn(val):
                return val
            counts["bank_card"] = counts.get("bank_card", 0) + 1
            return _make_placeholder("BANK_CARD", val)

        cleaned = _BANK_CARD_RE.sub(_repl_bank_card, cleaned)

        # 6. Mobile phone numbers (China + optional +86 / separators)
        def _repl_phone(match: re.Match[str]) -> str:
            counts["phone"] = counts.get("phone", 0) + 1
            return _make_placeholder("PHONE", match.group(0))

        cleaned = _PHONE_RE.sub(_repl_phone, cleaned)

        return RedactionResult(text=cleaned, counts=counts, vault_scope_id=active_scope)


_DEFAULT_SCRUBBER = PIIScrubber()


def scrub_pii(
    text: str,
    *,
    vault: ReversibleVault | None = None,
    scope_id: str | None = None,
    strict_id_checksum: bool = False,
    strict_luhn: bool = False,
) -> RedactionResult:
    """Scrub PII and credentials from ``text`` using deterministic ordered rules."""
    scrubber = (
        _DEFAULT_SCRUBBER
        if (not strict_id_checksum and not strict_luhn)
        else PIIScrubber(strict_id_checksum=strict_id_checksum, strict_luhn=strict_luhn)
    )
    return scrubber.scrub(text, vault=vault, scope_id=scope_id)


def restore_pii(text: str, vault: ReversibleVault, scope_id: str, *, strict: bool = False) -> str:
    """Restore placeholders in ``text`` from an in-memory ``ReversibleVault``."""
    return vault.restore(text, scope_id, strict=strict)


def scrub_mapping(
    data: Any,
    *,
    scrubber: PIIScrubber | None = None,
    vault: ReversibleVault | None = None,
    scope_id: str | None = None,
    skip_keys: frozenset[str] = frozenset(),
) -> tuple[Any, dict[str, int]]:
    """Recursively scrub all string values inside nested dicts/lists/tuples."""
    active_scrubber = scrubber if scrubber is not None else _DEFAULT_SCRUBBER
    active_scope = scope_id or (f"pii_{secrets.token_hex(8)}" if vault is not None else None)
    totals: dict[str, int] = {}

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            res = active_scrubber.scrub(node, vault=vault, scope_id=active_scope)
            for k, v in res.counts.items():
                totals[k] = totals.get(k, 0) + v
            return res.text
        if isinstance(node, Mapping):
            out: dict[Any, Any] = {}
            for k, v in node.items():
                if isinstance(k, str) and k in skip_keys:
                    out[k] = v
                else:
                    out[k] = _walk(v)
            return out
        if isinstance(node, list):
            return [_walk(x) for x in node]
        if isinstance(node, tuple):
            return tuple(_walk(x) for x in node)
        return node

    return _walk(data), totals
