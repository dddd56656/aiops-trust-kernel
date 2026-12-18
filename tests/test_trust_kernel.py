"""Comprehensive unit, 20-thread concurrency stress, 200-transition SCD2 fuzz, and latency benchmark tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import contextlib
import contextvars
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import math
from pathlib import Path
import random
import tempfile
import threading
import time
import unittest
import urllib.request

from trust_kernel import (
    AuditLog,
    AuthenticationError,
    AuthorizationError,
    Bulkhead,
    BulkheadFullError,
    CircuitBreaker,
    CircuitBreakerOpenError,
    IdempotencyConflictError,
    IdempotencyStore,
    InvalidTokenError,
    KernelDB,
    MetricsHandlerMixin,
    MetricsRegistry,
    OPEN_END_TS,
    OptimisticLockError,
    OutboxError,
    PIIScrubber,
    RBACPolicy,
    RateLimitExceededError,
    ReversibleVault,
    SCD2ConflictError,
    SCD2Engine,
    SessionManager,
    TokenBucketLimiter,
    TokenExpiredError,
    TokenRevokedError,
    Tracer,
    TransactionalOutbox,
    b64url_encode,
    compute_backoff_seconds,
    create_metrics_wsgi_app,
    decode_jwt,
    encode_jwt,
    evaluate_access,
    format_traceparent,
    generate_span_id,
    generate_trace_id,
    hash_password,
    is_valid_china_id_checksum,
    is_valid_luhn,
    optimistic_update,
    parse_traceparent,
    parse_traceparent_strict,
    restore_pii,
    retry,
    scrub_mapping,
    scrub_pii,
    sign_feishu_bot_v2,
    sign_feishu_event_v2,
    sign_hmac_webhook,
    verify_feishu_bot_v2,
    verify_feishu_event_v2,
    verify_hmac_webhook,
    verify_password,
)
from trust_kernel.cli import main as cli_main, run_audit_demo, run_demo
from trust_kernel.crypto_auth import ReplayWindowCache
from trust_kernel.scd2 import audit_scd2_table


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self._lock = threading.Lock()
        self._now = float(start)

    def __call__(self) -> float:
        with self._lock:
            return self._now

    def advance(self, seconds: float) -> None:
        with self._lock:
            self._now += float(seconds)


def _pct(values: list[float], p: float) -> float:
    ordered = sorted(values)
    pos = (len(ordered) - 1) * (p / 100.0)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (pos - lo)


class TestCryptoAuth(unittest.TestCase):
    def test_pbkdf2_hashing_and_verification(self) -> None:
        encoded = hash_password("S3cur3!Pass#2026", iterations=20_000)
        self.assertTrue(encoded.startswith("pbkdf2_sha256$20000$"))
        self.assertTrue(verify_password("S3cur3!Pass#2026", encoded))
        self.assertFalse(verify_password("wrong-password", encoded))
        self.assertFalse(verify_password("x", "not-a-valid-hash"))
        self.assertFalse(verify_password("x", "pbkdf2_sha256$0$aa$bb"))
        with self.assertRaises(ValueError):
            hash_password("", iterations=20_000)
        with self.assertRaises(ValueError):
            hash_password("abc", iterations=100)

    def test_jwt_strict_validation(self) -> None:
        secret = "unit-test-hs256-secret-key-2026"
        now = 1_700_000_000.0
        payload = {
            "iss": "kernel-test",
            "typ": "access",
            "jti": "jti_1",
            "sub": "u1",
            "nbf": now - 5,
            "exp": now + 60,
        }
        token = encode_jwt(payload, secret)
        decoded = decode_jwt(token, secret, now=now, expected_type="access", issuer="kernel-test")
        self.assertEqual(decoded["sub"], "u1")

        # alg=none rejected
        none_header = b64url_encode(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
        _, p_b64, _ = token.split(".")
        with self.assertRaises(InvalidTokenError):
            decode_jwt(f"{none_header}.{p_b64}.", secret, now=now)

        # Wrong alg rejected
        hs512_header = b64url_encode(json.dumps({"alg": "HS512", "typ": "JWT"}).encode("utf-8"))
        with self.assertRaises(InvalidTokenError):
            decode_jwt(f"{hs512_header}.{p_b64}.sig", secret, now=now)

        # Tampered payload rejected
        forged_payload = b64url_encode(json.dumps({**payload, "sub": "admin"}).encode("utf-8"))
        h_b64, _, s_b64 = token.split(".")
        with self.assertRaises(InvalidTokenError):
            decode_jwt(f"{h_b64}.{forged_payload}.{s_b64}", secret, now=now)

        # Expired rejected
        with self.assertRaises(TokenExpiredError):
            decode_jwt(token, secret, now=now + 61)

        # Not yet valid (nbf) rejected
        with self.assertRaises(InvalidTokenError):
            decode_jwt(token, secret, now=now - 10)

        # Issuer & typ mismatch rejected
        with self.assertRaises(InvalidTokenError):
            decode_jwt(token, secret, now=now, issuer="other-iss")
        with self.assertRaises(InvalidTokenError):
            decode_jwt(token, secret, now=now, expected_type="refresh")

        # Revoked jti rejected
        with self.assertRaises(TokenRevokedError):
            decode_jwt(token, secret, now=now, revoked_checker=lambda j: j == "jti_1")

    def test_refresh_rotation_and_replay_revokes_entire_family(self) -> None:
        with KernelDB(":memory:") as db:
            sessions = SessionManager(
                db,
                jwt_secret="session-secret-0123456789abcdef",
                pbkdf2_iterations=10_000,
            )
            sessions.register_user("alice", "Pw#2026!", tenant_id="t-a", department="ops", roles=("dept_operator",))
            with self.assertRaises(AuthenticationError):
                sessions.authenticate("alice", "bad-pw")

            p1 = sessions.authenticate("alice", "Pw#2026!", now=1000.0)
            self.assertEqual(sessions.active_family_tokens(p1.family_id), 1)
            p2 = sessions.rotate_refresh_token(p1.refresh_token, now=1010.0)
            self.assertEqual(p1.family_id, p2.family_id)
            self.assertEqual(sessions.active_family_tokens(p2.family_id), 1)

            # Replaying old token p1 revokes p2 (entire family) and commits BEFORE raising!
            with self.assertRaises(TokenRevokedError):
                sessions.rotate_refresh_token(p1.refresh_token, now=1020.0)
            self.assertEqual(sessions.active_family_tokens(p2.family_id), 0)

            with self.assertRaises(TokenRevokedError):
                sessions.rotate_refresh_token(p2.refresh_token, now=1030.0)

            alerts = sessions.audit_log.list_events(event_type="auth.refresh_replay_revoked_family")
            self.assertGreaterEqual(len(alerts), 1)

    def test_concurrent_refresh_replay_race_20_threads(self) -> None:
        with KernelDB(":memory:") as db:
            sessions = SessionManager(
                db,
                jwt_secret="race-secret-0123456789abcdef",
                pbkdf2_iterations=10_000,
            )
            sessions.register_user("bob", "Pw#2026!", tenant_id="t-a", roles=("viewer",))
            p1 = sessions.authenticate("bob", "Pw#2026!")
            barrier = threading.Barrier(20)

            def _attempt(_: int) -> str:
                barrier.wait()
                try:
                    sessions.rotate_refresh_token(p1.refresh_token)
                    return "rotated"
                except TokenRevokedError:
                    return "revoked"

            with ThreadPoolExecutor(max_workers=20) as pool:
                outcomes = list(pool.map(_attempt, range(20)))
            self.assertEqual(outcomes.count("rotated"), 1)
            self.assertEqual(outcomes.count("revoked"), 19)
            self.assertEqual(sessions.active_family_tokens(p1.family_id), 0)

    def test_hmac_and_feishu_v2_webhooks(self) -> None:
        body = b'{"alert":"cpu_high","value":96.5}'
        ts = 1_700_000_000
        secret = "wh-secret-2026"
        nonce_cache = ReplayWindowCache()

        sig = sign_hmac_webhook(body, str(ts), "n-1", secret)
        self.assertEqual(verify_hmac_webhook(body, str(ts), "n-1", secret, sig, now=ts + 10, nonce_cache=nonce_cache), (True, "ok"))
        # Nonce replay blocked
        self.assertEqual(verify_hmac_webhook(body, str(ts), "n-1", secret, sig, now=ts + 12, nonce_cache=nonce_cache), (False, "nonce_replayed"))
        # Tamper blocked
        self.assertEqual(verify_hmac_webhook(body + b" ", str(ts), "n-2", secret, sig, now=ts), (False, "signature_mismatch"))
        # Timestamp skew blocked
        self.assertEqual(verify_hmac_webhook(body, str(ts), "n-3", secret, sig, now=ts + 500, max_skew_sec=300), (False, "timestamp_skew_exceeded"))

        fsig = sign_feishu_bot_v2(str(ts), secret)
        self.assertEqual(verify_feishu_bot_v2(str(ts), secret, fsig, now=ts + 5), (True, "ok"))
        self.assertEqual(verify_feishu_bot_v2(str(ts), secret, fsig, now=ts + 400), (False, "timestamp_skew_exceeded"))

        esig = sign_feishu_event_v2(str(ts), "en-1", "enc-key", body)
        self.assertEqual(verify_feishu_event_v2(str(ts), "en-1", "enc-key", body, esig, now=ts, nonce_cache=nonce_cache), (True, "ok"))
        self.assertEqual(verify_feishu_event_v2(str(ts), "en-1", "enc-key", body, esig, now=ts, nonce_cache=nonce_cache), (False, "nonce_replayed"))

    def test_multitenant_rbac(self) -> None:
        rbac = RBACPolicy()
        admin_claims = {"roles": ["platform_admin"], "tenant_id": "t-a", "department": "root"}
        op_claims = {"roles": ["dept_operator"], "tenant_id": "t-a", "department": "fleet"}
        ext_claims = {"roles": ["external_client"], "tenant_id": "t-a", "department": "partner"}

        self.assertTrue(rbac.check(admin_claims, "outbox:replay", target_tenant="t-b").allowed)
        self.assertTrue(rbac.check(op_claims, "outbox:write", target_tenant="t-a").allowed)
        self.assertEqual(rbac.check(op_claims, "outbox:write", target_tenant="t-b").reason, "cross_tenant_denied")
        self.assertEqual(
            rbac.check(op_claims, "outbox:write", target_tenant="t-a", target_department="billing", enforce_department=True).reason,
            "cross_department_denied",
        )
        with self.assertRaises(AuthorizationError):
            rbac.require(ext_claims, "orders:write", target_tenant="t-a")

        # Wildcard permission matrix
        wildcard = evaluate_access(["custom"], "orders:cancel", role_matrix={"custom": ["orders:*"]})
        self.assertTrue(wildcard.allowed)


class TestPIIGuard(unittest.TestCase):
    def test_all_secret_and_pii_types_priority_and_checksums(self) -> None:
        # Valid China ID checksum example: 11010519491231002X (classic GB 11643 sample)
        self.assertTrue(is_valid_china_id_checksum("11010519491231002X"))
        self.assertFalse(is_valid_china_id_checksum("110105194912310020"))
        self.assertTrue(is_valid_luhn("4111 1111 1111 1111"))
        self.assertFalse(is_valid_luhn("4111 1111 1111 1112"))

        sample = (
            "auth='Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456.sig_xyz' "
            "openai=sk-proj-0123456789abcdefGHJK "
            "gh=ghp_0123456789abcdefGHJK "
            "pat=github_pat_0123456789_abcdefGHJK "
            "aws=AKIAIOSFODNN7EXAMPLE "
            "gcp=AIzaSyA1234567890_abcdefghijklmno "
            "slack=xoxb-123456789012-abcdef "
            "mail=alice.wang@example.org "
            "id=11010519491231002X "
            "card=6222-0212-3456-7890-123 "
            "tel=+86 138-0013-8000 "
            "ts=20261218123456"
        )
        res = scrub_pii(sample)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", res.text)
        self.assertNotIn("sk-proj-0123456789", res.text)
        self.assertNotIn("ghp_0123456789", res.text)
        self.assertNotIn("github_pat_0123456789", res.text)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", res.text)
        self.assertNotIn("AIzaSyA1234567890", res.text)
        self.assertNotIn("xoxb-123456789012", res.text)
        self.assertNotIn("alice.wang@example.org", res.text)
        self.assertNotIn("11010519491231002X", res.text)
        self.assertNotIn("6222-0212-3456-7890-123", res.text)
        self.assertNotIn("138-0013-8000", res.text)
        self.assertIn("20261218123456", res.text)  # non-PII timestamp preserved!
        self.assertEqual(res.counts["id_card"], 1)  # ID card NOT consumed by bank_card/phone
        self.assertEqual(res.counts["bank_card"], 1)
        self.assertEqual(res.counts["phone"], 1)
        self.assertEqual(res.counts["email"], 1)
        self.assertEqual(res.counts["bearer_token"], 1)
        self.assertEqual(res.counts["api_key"], 6)

        # Audit summary contains zero raw secrets
        summary_str = json.dumps(res.audit_summary())
        self.assertNotIn("alice.wang@example.org", summary_str)
        self.assertNotIn("138-0013-8000", summary_str)

    def test_reversible_vault_dedup_ttl_eviction_and_no_leak(self) -> None:
        clock = _FakeClock()
        vault = ReversibleVault(ttl_seconds=30.0, max_entries=3, clock=clock)
        scrubber = PIIScrubber()
        text = "Contact a@b.com and a@b.com, call 13912345678"
        res = scrubber.scrub(text, vault=vault, scope_id="scope-1")
        # Duplicate email maps deterministically to same placeholder
        self.assertEqual(res.text.count("[EMAIL_1]"), 2)
        self.assertIn("[PHONE_1]", res.text)
        self.assertNotIn("a@b.com", repr(vault))
        self.assertNotIn("13912345678", str(vault))
        self.assertEqual(restore_pii(res.text, vault, "scope-1"), text)

        # TTL expiry purges raw values
        clock.advance(31.0)
        self.assertEqual(vault.stats()["stored_entries"], 0)
        with self.assertRaises(KeyError):
            restore_pii(res.text, vault, "scope-1", strict=True)

        # Nested mapping scrub
        scrubbed_dict, counts = scrub_mapping(
            {"user": {"email": "x@y.cn", "note": "key=sk-live-0123456789abcdef"}, "id": "x@y.cn"},
            skip_keys=frozenset({"id"}),
        )
        self.assertEqual(scrubbed_dict["id"], "x@y.cn")
        self.assertEqual(scrubbed_dict["user"]["email"], "[EMAIL]")
        self.assertEqual(counts["api_key"], 1)


class TestOutboxAndDurability(unittest.TestCase):
    def test_wal_mode_and_commit_safe_audit_outside_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "wal_test.db"
            with KernelDB(str(db_path)) as db:
                self.assertEqual(db.journal_mode, "wal")
                db.execute_script("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);")
                audit = AuditLog(db)

                # Deferred commit-safe audit called INSIDE a rolled-back transaction!
                with self.assertRaises(RuntimeError):
                    with db.transaction() as conn:
                        conn.execute("INSERT INTO kv VALUES ('a', '1')")
                        audit.record("kv.write_failed", actor="u1", outcome="error", detail={"k": "a"})
                        raise RuntimeError("boom")

                with db.lock:
                    row = db.conn.execute("SELECT * FROM kv WHERE k = 'a'").fetchone()
                self.assertIsNone(row)  # business write rolled back
                events = audit.list_events(event_type="kv.write_failed")
                self.assertEqual(len(events), 1)  # audit SURVIVED rollback!

    def test_optimistic_lock_and_identifier_guard(self) -> None:
        with KernelDB(":memory:") as db:
            db.execute_script("CREATE TABLE items (id TEXT PRIMARY KEY, val TEXT, version INTEGER NOT NULL);")
            with db.transaction() as conn:
                conn.execute("INSERT INTO items VALUES ('i1', 'old', 1)")
                nv = optimistic_update(conn, "items", "id", "i1", 1, {"val": "new"})
                self.assertEqual(nv, 2)
                with self.assertRaises(OptimisticLockError):
                    optimistic_update(conn, "items", "id", "i1", 1, {"val": "stale"})
                with self.assertRaises(ValueError):
                    optimistic_update(conn, "items; DROP TABLE items--", "id", "i1", 2, {"val": "x"})

    def test_idempotency_20_thread_race_and_conflict(self) -> None:
        with KernelDB(":memory:") as db:
            store = IdempotencyStore(db)
            call_count = 0
            cnt_lock = threading.Lock()
            barrier = threading.Barrier(20)

            def _worker(_: int) -> tuple[dict[str, int], bool]:
                barrier.wait()

                def _op() -> dict[str, int]:
                    nonlocal call_count
                    time.sleep(0.02)
                    with cnt_lock:
                        call_count += 1
                    return {"winner": 42}

                return store.execute_once("race-key-1", _op, payload={"order": 1})

            with ThreadPoolExecutor(max_workers=20) as pool:
                results = list(pool.map(_worker, range(20)))

            self.assertEqual(call_count, 1)
            self.assertEqual(sum(1 for _, dedup in results if not dedup), 1)
            self.assertEqual(sum(1 for _, dedup in results if dedup), 19)
            self.assertTrue(all(val == {"winner": 42} for val, _ in results))

            with self.assertRaises(IdempotencyConflictError):
                store.execute_once("race-key-1", lambda: {"x": 1}, payload={"order": 999})

    def test_outbox_20_thread_double_claim_prevention(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            with KernelDB(str(Path(td) / "outbox_stress.db")) as db:
                outbox = TransactionalOutbox(db, base_backoff_s=0.01, max_backoff_s=0.1, jitter_ratio=0.0)
                total = 60
                for i in range(total):
                    outbox.enqueue(
                        aggregate_type="job",
                        aggregate_id=f"J-{i}",
                        event_type="job.created",
                        idempotency_key=f"job:{i}",
                        payload={"idx": i},
                    )

                claimed_events: list[str] = []
                delivered_lock = threading.Lock()
                barrier = threading.Barrier(20)

                def _worker(wid: int) -> None:
                    barrier.wait()
                    while True:
                        batch = outbox.claim_batch(f"worker-{wid}", limit=3, lease_seconds=10.0)
                        if not batch:
                            break
                        for evt in batch:
                            with delivered_lock:
                                claimed_events.append(evt["event_id"])
                            ok = outbox.mark_delivered(evt["event_id"], f"worker-{wid}")
                            if not ok:
                                raise AssertionError("active lease unexpectedly lost")

                with ThreadPoolExecutor(max_workers=20) as pool:
                    list(pool.map(_worker, range(20)))

                self.assertEqual(len(claimed_events), total)
                self.assertEqual(len(set(claimed_events)), total)
                st = outbox.stats()
                self.assertEqual(st["delivered"], total)
                self.assertEqual(st["pending"], 0)
                self.assertEqual(st["in_flight"], 0)

    def test_outbox_stale_lease_backoff_dlq_and_replay(self) -> None:
        with KernelDB(":memory:") as db:
            outbox = TransactionalOutbox(db, base_backoff_s=1.0, max_backoff_s=10.0, jitter_ratio=0.2)
            # Backoff jitter bounds check
            rng = random.Random(7)
            for att in range(1, 8):
                d = compute_backoff_seconds(att, base_seconds=1.0, max_seconds=10.0, jitter_ratio=0.2, rng=rng)
                self.assertGreaterEqual(d, 0.0)
                self.assertLessEqual(d, 10.0)

            enq = outbox.enqueue(
                aggregate_type="order",
                aggregate_id="O-1",
                event_type="order.paid",
                idempotency_key="order:O-1:paid",
                payload={"amount": 100},
                max_attempts=2,
                now=100.0,
            )
            eid = enq["event"]["event_id"]

            # Worker A claims, lease expires, Worker B steals lease; stale Worker A fenced out!
            c1 = outbox.claim_batch("wA", limit=1, lease_seconds=5.0, now=100.0)
            self.assertEqual(len(c1), 1)
            c2 = outbox.claim_batch("wB", limit=1, lease_seconds=5.0, now=106.0)
            self.assertEqual(len(c2), 1)
            self.assertFalse(outbox.mark_delivered(eid, "wA", now=107.0))
            self.assertEqual(outbox.mark_failed(eid, "wB", "boom", now=107.0), "DEAD_LETTER")

            # Cannot replay non-DLQ error check later; replay DLQ -> DELIVERED
            outbox.replay_dead_letter(eid, actor="admin", now=110.0)
            self.assertEqual(outbox.dispatch_once("wC", lambda _e: None, now=110.0)["delivered"], 1)
            with self.assertRaises(OutboxError):
                outbox.replay_dead_letter(eid, actor="admin", now=111.0)
            self.assertEqual(outbox.stats()["total_replays"], 1)

            # Inbox idempotency
            runs = 0

            def _apply() -> dict[str, bool]:
                nonlocal runs
                runs += 1
                return {"ok": True}

            _, d1 = outbox.apply_inbox_idempotent(idempotency_key="k1", handler=_apply)
            _, d2 = outbox.apply_inbox_idempotent(idempotency_key="k1", handler=_apply)
            self.assertEqual((runs, d1, d2), (1, False, True))


class TestResilience(unittest.TestCase):
    def test_token_bucket_20_threads_accuracy_and_refill(self) -> None:
        clock = _FakeClock(start=50.0)
        limiter = TokenBucketLimiter(rate_per_sec=5.0, burst=15, max_keys=4, clock=clock)
        barrier = threading.Barrier(20)

        def _hit(_: int) -> bool:
            barrier.wait()
            ok, _ = limiter.allow("tenant-a")
            return ok

        with ThreadPoolExecutor(max_workers=20) as pool:
            results = list(pool.map(_hit, range(20)))
        self.assertEqual(results.count(True), 15)
        self.assertEqual(results.count(False), 5)

        with self.assertRaises(RateLimitExceededError):
            limiter.consume_or_raise("tenant-a")

        clock.advance(1.0)  # refills 5 tokens
        self.assertTrue(all(limiter.allow("tenant-a")[0] for _ in range(5)))
        self.assertFalse(limiter.allow("tenant-a")[0])

        # Bounded key cardinality
        for i in range(10):
            limiter.allow(f"k-{i}")
        self.assertLessEqual(limiter.tracked_keys(), 4)

    def test_circuit_breaker_transitions_and_half_open_probe(self) -> None:
        clock = _FakeClock()
        transitions: list[tuple[str, str]] = []
        cb = CircuitBreaker(
            "svc",
            failure_threshold=2,
            recovery_timeout_s=10.0,
            half_open_max_calls=1,
            clock=clock,
            on_state_change=lambda _n, old, new: transitions.append((old, new)),
        )
        self.assertEqual(cb.state, "CLOSED")
        for _ in range(2):
            with self.assertRaises(RuntimeError):
                cb.call(lambda: (_ for _ in ()).throw(RuntimeError("down")))
        self.assertEqual(cb.state, "OPEN")
        with self.assertRaises(CircuitBreakerOpenError):
            cb.call(lambda: "nope")

        clock.advance(10.0)
        self.assertEqual(cb.state, "HALF_OPEN")
        # Probe failure re-opens breaker
        with self.assertRaises(RuntimeError):
            cb.call(lambda: (_ for _ in ()).throw(RuntimeError("still down")))
        self.assertEqual(cb.state, "OPEN")

        # Next recovery window succeeds -> CLOSED
        clock.advance(10.0)
        cb.before_call()
        with self.assertRaises(CircuitBreakerOpenError):
            cb.before_call()  # second concurrent probe rejected
        cb.record_success()
        self.assertEqual(cb.state, "CLOSED")
        self.assertEqual(
            transitions,
            [("CLOSED", "OPEN"), ("OPEN", "HALF_OPEN"), ("HALF_OPEN", "OPEN"), ("OPEN", "HALF_OPEN"), ("HALF_OPEN", "CLOSED")],
        )

    def test_retry_decorator_and_bulkhead_20_threads(self) -> None:
        attempts = 0
        sleeps: list[float] = []

        @retry(max_attempts=3, base_delay_s=0.1, max_delay_s=0.5, jitter_ratio=0.0, retry_on=(ConnectionError,), sleep_fn=sleeps.append)
        def _flaky() -> str:
            nonlocal attempts
            attempts += 1
            if attempts < 3:
                raise ConnectionError("transient")
            return "recovered"

        self.assertEqual(_flaky(), "recovered")
        self.assertEqual(attempts, 3)
        self.assertEqual(sleeps, [0.1, 0.2])

        # Non-retryable exception propagates immediately
        calls = 0

        @retry(max_attempts=3, retry_on=(ConnectionError,), sleep_fn=sleeps.append)
        def _bad() -> None:
            nonlocal calls
            calls += 1
            raise ValueError("fatal")

        with self.assertRaises(ValueError):
            _bad()
        self.assertEqual(calls, 1)

        # Bulkhead under 20 concurrent threads
        bh = Bulkhead(max_concurrent=4, name="pool")
        barrier = threading.Barrier(20)

        def _work(_: int) -> bool:
            barrier.wait()
            try:
                with bh.acquire(timeout_s=0.0):
                    time.sleep(0.05)
                    return True
            except BulkheadFullError:
                return False

        with ThreadPoolExecutor(max_workers=20) as pool:
            res = list(pool.map(_work, range(20)))
        self.assertEqual(res.count(True), 4)
        self.assertEqual(res.count(False), 16)
        self.assertLessEqual(bh.stats()["peak_active"], 4)


class TestTelemetry(unittest.TestCase):
    def test_traceparent_and_contextvar_span_tree(self) -> None:
        tid = generate_trace_id()
        sid = generate_span_id()
        header = format_traceparent(tid, sid, sampled=True)
        parsed = parse_traceparent_strict(header)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual((parsed.trace_id, parsed.span_id, parsed.sampled), (tid, sid, True))
        self.assertIsNone(parse_traceparent_strict(f"00-{'0' * 32}-{sid}-01"))
        self.assertIsNone(parse_traceparent_strict("garbage"))
        self.assertEqual(len(parse_traceparent("garbage").trace_id), 32)

        tracer = Tracer("svc")
        with tracer.span("root", parent_traceparent=header) as root:
            with tracer.span("child-a") as ca:
                with tracer.span("grandchild") as gc:
                    gc.set_attribute("ok", True)
                self.assertEqual(gc.parent_span_id, ca.span_id)
            with self.assertRaises(ValueError):
                with tracer.span("child-err") as ce:
                    raise ValueError("boom")
            self.assertEqual(ce.status, "ERROR")
            self.assertEqual(ca.parent_span_id, root.span_id)

            # contextvars isolation via copy_context()
            ctx = contextvars.copy_context()

            def _in_thread() -> str:
                with tracer.span("bg-child") as bg:
                    return bg.parent_span_id or ""

            parent_seen = ctx.run(_in_thread)
            self.assertEqual(parent_seen, root.span_id)

        tree = tracer.build_trace_tree(tid)
        self.assertEqual(len(tree), 1)
        self.assertEqual(len(tree[0]["children"]), 3)

    def test_prometheus_registry_wsgi_and_http_mixin(self) -> None:
        reg = MetricsRegistry()
        c = reg.counter("kernel_jobs_total", "Jobs processed")
        g = reg.gauge("kernel_queue_depth", "Queue depth")
        h = reg.histogram("kernel_latency_seconds", "Latency", buckets=(0.01, 0.1, 1.0))

        c.labels(tenant='a"b\\c\n').inc(2)
        g.set(7)
        g.dec(2)
        h.observe(0.05)
        h.observe(0.5)

        output = reg.render_prometheus()
        self.assertIn("# TYPE kernel_jobs_total counter", output)
        self.assertIn('tenant="a\\"b\\\\c\\n"', output)
        self.assertIn("kernel_queue_depth 5.0", output)
        self.assertIn('kernel_latency_seconds_bucket{le="0.1"} 1', output)
        self.assertIn('kernel_latency_seconds_bucket{le="1.0"} 2', output)
        self.assertIn('kernel_latency_seconds_bucket{le="+Inf"} 2', output)
        self.assertIn("kernel_latency_seconds_count 2", output)

        with self.assertRaises(ValueError):
            reg.counter("bad-metric-name")

        # WSGI smoke test
        wsgi_app = create_metrics_wsgi_app(reg)
        captured: dict[str, object] = {}

        def _start(status: str, headers: list[tuple[str, str]]) -> None:
            captured["status"] = status
            captured["headers"] = dict(headers)

        tp = format_traceparent(generate_trace_id(), generate_span_id())
        body = b"".join(wsgi_app({"PATH_INFO": "/metrics", "HTTP_TRACEPARENT": tp}, _start))
        self.assertEqual(captured["status"], "200 OK")
        self.assertIn(b"kernel_queue_depth 5.0", body)

        # BaseHTTPRequestHandler mixin smoke test
        class _Handler(MetricsHandlerMixin, BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                ctx = self.extract_trace_context()
                self.serve_metrics(reg, trace_context=ctx)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            port = server.server_address[1]
            req = urllib.request.Request(f"http://127.0.0.1:{port}/metrics", headers={"traceparent": tp})
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                text = resp.read().decode("utf-8")
                self.assertIn("kernel_jobs_total", text)
                self.assertTrue(resp.headers.get("traceparent", "").startswith("00-"))
        finally:
            server.shutdown()
            server.server_close()


class TestSCD2(unittest.TestCase):
    def test_date_mode_snapshot_as_of_and_conflict(self) -> None:
        with KernelDB(":memory:") as db:
            eng = SCD2Engine(db, "dim_shipment", key_col="shipment_id", mode="date")
            s1 = eng.apply_snapshot(
                {"SHP-1": {"status": "OPEN"}, "SHP-2": {"status": "OPEN"}},
                effective_at="2026-01-01",
                tenant_id="t-a",
            )
            self.assertEqual(s1["inserted"], 2)
            s2 = eng.apply_snapshot(
                {"SHP-1": {"status": "CLOSED"}, "SHP-2": {"status": "OPEN"}},
                effective_at="2026-01-05",
                tenant_id="t-a",
            )
            self.assertEqual((s2["updated"], s2["unchanged"]), (1, 1))
            with self.assertRaises(SCD2ConflictError):
                eng.upsert("SHP-1", {"status": "REOPEN"}, effective_at="2026-01-05", tenant_id="t-a")

            self.assertEqual(eng.as_of("2026-01-04", key="SHP-1", tenant_id="t-a")[0]["attrs"]["status"], "OPEN")
            self.assertEqual(eng.as_of("2026-01-05", key="SHP-1", tenant_id="t-a")[0]["attrs"]["status"], "CLOSED")
            self.assertTrue(eng.audit().is_valid)

            # Soft close
            self.assertTrue(eng.close("SHP-2", effective_at="2026-01-10", tenant_id="t-a"))
            self.assertEqual(eng.as_of("2026-01-10", key="SHP-2", tenant_id="t-a"), [])

    def test_fuzz_200_random_transitions_and_corrupted_audit(self) -> None:
        rng = random.Random(20261218)
        base_dt = datetime(2026, 6, 1, 0, 0, 0, tzinfo=timezone.utc)
        states = ("HEALTHY", "WARN", "ALERTING", "DELAYED", "RECOVERED")
        entities = [f"ENT-{i:02d}" for i in range(1, 11)]
        expected_timeline: dict[str, list[tuple[str, str]]] = {k: [] for k in entities}

        with KernelDB(":memory:") as db:
            eng = SCD2Engine(db, "dim_fuzz_200", key_col="entity_id", mode="timestamp")
            for step in range(200):
                eff = (base_dt + timedelta(seconds=(step + 1) * 30)).strftime("%Y-%m-%dT%H:%M:%SZ")
                key = rng.choice(entities)
                state = rng.choice(states)
                eng.upsert(key, {"state": state, "step": step}, effective_at=eff, tenant_id="t-fuzz")
                expected_timeline[key].append((eff, state))

            report = eng.audit(tenant_id="t-fuzz")
            self.assertTrue(report.is_valid)
            self.assertEqual(report.overlapping_intervals, 0)
            self.assertEqual(report.multiple_current_keys, 0)
            self.assertEqual(report.history_gaps, 0)
            self.assertEqual(report.invalid_intervals, 0)
            self.assertEqual(report.open_flag_mismatches, 0)

            # Verify random point-in-time queries match oracle timeline!
            for _ in range(30):
                key = rng.choice(entities)
                if not expected_timeline[key]:
                    continue
                probe_dt = base_dt + timedelta(seconds=rng.randint(1, 200 * 30 + 60))
                probe = probe_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                expected_state = None
                for eff, st in expected_timeline[key]:
                    if eff <= probe:
                        expected_state = st
                rows = eng.as_of(probe, key=key, tenant_id="t-fuzz")
                if expected_state is None:
                    self.assertEqual(rows, [])
                else:
                    self.assertEqual(len(rows), 1)
                    self.assertEqual(rows[0]["attrs"]["state"], expected_state)

            # Injected corruption detection
            db.execute_script(
                """
                CREATE TABLE bad_scd2 (
                    sk INTEGER PRIMARY KEY AUTOINCREMENT,
                    tenant_id TEXT NOT NULL,
                    entity_id TEXT NOT NULL,
                    valid_from TEXT NOT NULL,
                    valid_to TEXT NOT NULL,
                    is_current INTEGER NOT NULL
                );
                INSERT INTO bad_scd2 (tenant_id, entity_id, valid_from, valid_to, is_current) VALUES
                    ('t', 'E1', '2026-01-01T00:00:00Z', '2026-01-01T02:00:00Z', 0),
                    ('t', 'E1', '2026-01-01T01:00:00Z', '9999-12-31T23:59:59Z', 1),
                    ('t', 'E1', '2026-01-01T03:00:00Z', '9999-12-31T23:59:59Z', 1),
                    ('t', 'E2', '2026-01-01T05:00:00Z', '2026-01-01T04:00:00Z', 0),
                    ('t', 'E3', '2026-01-01T00:00:00Z', '2026-01-01T01:00:00Z', 0),
                    ('t', 'E3', '2026-01-01T02:00:00Z', '2026-01-01T03:00:00Z', 1);
                """
            )
            bad = audit_scd2_table(db, "bad_scd2", "entity_id", OPEN_END_TS)
            self.assertFalse(bad.is_valid)
            self.assertEqual(bad.multiple_current_keys, 1)
            # E1 has 2 overlapping pairs: (00..02 vs 01..9999) and (01..9999 vs 03..9999)
            self.assertEqual(bad.overlapping_intervals, 2)
            self.assertEqual(bad.invalid_intervals, 1)
            self.assertEqual(bad.open_flag_mismatches, 1)
            self.assertEqual(bad.history_gaps, 1)


class TestCLIDemosAndBenchmark(unittest.TestCase):
    def test_cli_demo_and_audit_demo(self) -> None:
        d = run_demo()
        self.assertEqual(d["journal_mode"], "wal")
        self.assertTrue(d["auth"]["tamper_blocked"])
        self.assertTrue(d["auth"]["alg_none_blocked"])
        self.assertTrue(d["auth"]["refresh_replay_revoked_family"])
        self.assertTrue(d["auth"]["cross_tenant_denied"])
        self.assertTrue(d["pii_guard"]["restored_round_trip_ok"])
        self.assertTrue(d["pii_guard"]["vault_repr_safe"])
        self.assertTrue(d["outbox_and_resilience"]["rollback_audit_survived"])
        self.assertTrue(d["outbox_and_resilience"]["dlq_isolated"])
        self.assertEqual(d["outbox_and_resilience"]["after_replay_status"], "DELIVERED")
        self.assertTrue(d["scd2"]["audit"]["is_valid"])

        a = run_audit_demo(transitions=200, seed=42)
        self.assertTrue(a["clean_audit"]["is_valid"])
        self.assertFalse(a["corrupted_probe_audit"]["is_valid"])
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main(["audit-demo", "--transitions", "50", "--json"]), 0)

    def test_latency_micro_benchmark(self) -> None:
        n_mem = 1000
        n_db = 200
        sample = "工单: 张工 138-0013-8000 alice@example.com 11010519491231002X sk-demo0000111122223333"
        jwt_secret = "bench-hs256-secret-key-2026-xyz"
        jwt_payload = {"iss": "bench", "typ": "access", "sub": "u1", "jti": "j1", "exp": time.time() + 3600}

        def _bench(fn: object, iters: int) -> dict[str, float]:
            lat_ms: list[float] = []
            t_all = time.perf_counter()
            for i in range(iters):
                t0 = time.perf_counter()
                fn(i)  # type: ignore[operator]
                lat_ms.append((time.perf_counter() - t0) * 1000.0)
            elapsed = max(1e-9, time.perf_counter() - t_all)
            return {
                "iters": iters,
                "ops_sec": round(iters / elapsed, 1),
                "p50_ms": round(_pct(lat_ms, 50), 4),
                "p95_ms": round(_pct(lat_ms, 95), 4),
                "p99_ms": round(_pct(lat_ms, 99), 4),
            }

        scrubber = PIIScrubber()
        limiter = TokenBucketLimiter(rate_per_sec=1_000_000, burst=1_000_000)
        tracer = Tracer("bench", max_spans=200)

        results: dict[str, dict[str, float]] = {}
        results["pii_scrub"] = _bench(lambda _i: scrubber.scrub(sample), n_mem)
        results["jwt_sign_verify"] = _bench(
            lambda _i: decode_jwt(encode_jwt(jwt_payload, jwt_secret), jwt_secret, expected_type="access"),
            n_mem,
        )
        results["token_bucket_allow"] = _bench(lambda _i: limiter.allow("t-a"), n_mem)

        def _span_op(_i: int) -> None:
            with tracer.span("op"):
                pass

        results["trace_span"] = _bench(_span_op, n_mem)

        with tempfile.TemporaryDirectory() as td:
            with KernelDB(str(Path(td) / "bench.db")) as db:
                outbox = TransactionalOutbox(db)
                scd2 = SCD2Engine(db, "dim_bench_scd2", key_col="asset_id", mode="timestamp")
                base = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

                def _outbox_cycle(i: int) -> None:
                    outbox.enqueue(
                        aggregate_type="evt",
                        aggregate_id=f"A-{i}",
                        event_type="tick",
                        idempotency_key=f"tick:{i}",
                        payload={"i": i},
                    )
                    batch = outbox.claim_batch("bench-w", limit=1)
                    outbox.mark_delivered(batch[0]["event_id"], "bench-w")

                results["outbox_enq_claim_ack"] = _bench(_outbox_cycle, n_db)
                results["scd2_upsert"] = _bench(
                    lambda i: scd2.upsert(
                        "A-1",
                        {"seq": i},
                        effective_at=(base + timedelta(seconds=i + 1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    ),
                    n_db,
                )

        print("\nBENCHMARK_JSON=" + json.dumps(results, ensure_ascii=False))
        for name, stats in results.items():
            self.assertGreater(stats["ops_sec"], 0.0, f"{name} ops/sec must be > 0")


if __name__ == "__main__":
    unittest.main()
