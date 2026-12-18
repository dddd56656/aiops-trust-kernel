"""CLI demos proving the end-to-end aiops-trust-kernel pipeline and SCD2 auditor."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
import tempfile
import time
from typing import Any

from .crypto_auth import (
    InvalidTokenError,
    RBACPolicy,
    ReplayWindowCache,
    SessionManager,
    TokenRevokedError,
    decode_jwt,
    sign_feishu_bot_v2,
    sign_hmac_webhook,
    verify_feishu_bot_v2,
    verify_hmac_webhook,
)
from .outbox import AuditLog, IdempotencyStore, KernelDB, TransactionalOutbox
from .pii_guard import PIIScrubber, ReversibleVault, restore_pii
from .resilience import Bulkhead, CircuitBreaker, CircuitBreakerOpenError, TokenBucketLimiter
from .scd2 import OPEN_END_TS, SCD2Engine, audit_scd2_table
from .telemetry import MetricsRegistry, Tracer, format_traceparent, generate_span_id, generate_trace_id


class _FakeClock:
    def __init__(self, start: float = 1_000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += float(seconds)


def run_demo(*, db_path: str | None = None) -> dict[str, Any]:
    """Run full trust & durability micro-kernel proof in one deterministic flow."""
    tmp_ctx = tempfile.TemporaryDirectory(prefix="trust_kernel_demo_") if db_path is None else None
    resolved_path = str(Path(tmp_ctx.name) / "kernel_demo.db") if tmp_ctx is not None else str(db_path)
    try:
        with KernelDB(resolved_path) as db:
            audit = AuditLog(db)
            metrics = MetricsRegistry()
            req_counter = metrics.counter("trust_kernel_requests_total", "Total kernel requests")
            pii_counter = metrics.counter("trust_kernel_pii_redactions_total", "Total PII items redacted")
            breaker_gauge = metrics.gauge("trust_kernel_circuit_breaker_state", "Circuit breaker state (0=CLOSED,1=HALF_OPEN,2=OPEN)")
            span_hist = metrics.histogram("trust_kernel_span_duration_seconds", "Span duration in seconds")
            tracer = Tracer(
                "aiops-trust-kernel-demo",
                on_span_end=lambda s: span_hist.observe(s.duration_ms / 1000.0, labels={"span": s.name}),
            )

            # 1. Auth, HS256 JWT, tamper & alg=none rejection, refresh replay revocation, RBAC, webhooks
            jwt_secret = "demo-hs256-signing-secret-2026-kernel"
            sessions = SessionManager(
                db,
                jwt_secret=jwt_secret,
                pbkdf2_iterations=20_000,  # fast for interactive demo; default is 120_000
                audit_log=audit,
            )
            sessions.register_user(
                "ops_alice",
                "AliceStrong#2026!",
                tenant_id="tenant-a",
                department="logistics",
                roles=("dept_operator",),
            )
            pair1 = sessions.authenticate("ops_alice", "AliceStrong#2026!")
            claims = sessions.verify_access_token(pair1.access_token)

            tamper_blocked = False
            parts = pair1.access_token.split(".")
            tampered = f"{parts[0]}.{parts[1]}.{'A' if parts[2][0] != 'A' else 'B'}{parts[2][1:]}"
            try:
                decode_jwt(tampered, jwt_secret)
            except InvalidTokenError:
                tamper_blocked = True

            alg_none_blocked = False
            try:
                # header {"alg":"none","typ":"JWT"} -> eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0
                decode_jwt(f"eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.{parts[1]}.", jwt_secret)
            except InvalidTokenError:
                alg_none_blocked = True

            pair2 = sessions.rotate_refresh_token(pair1.refresh_token)
            replay_revoked_family = False
            try:
                sessions.rotate_refresh_token(pair1.refresh_token)
            except TokenRevokedError:
                replay_revoked_family = sessions.active_family_tokens(pair2.family_id) == 0

            rbac = RBACPolicy()
            same_tenant = rbac.check(claims, "outbox:write", target_tenant="tenant-a")
            cross_tenant = rbac.check(claims, "outbox:write", target_tenant="tenant-b")

            # Webhooks (HMAC-SHA256 + replay nonce cache + Feishu v2)
            now_ts = int(time.time())
            raw_body = b'{"event":"alert.created","id":"alr_demo"}'
            wh_secret = "demo-webhook-secret"
            wh_sig = sign_hmac_webhook(raw_body, str(now_ts), "nonce-demo-1", wh_secret)
            nonce_cache = ReplayWindowCache()
            wh_ok, _ = verify_hmac_webhook(raw_body, str(now_ts), "nonce-demo-1", wh_secret, wh_sig, now=now_ts, nonce_cache=nonce_cache)
            wh_replay_blocked = not verify_hmac_webhook(raw_body, str(now_ts), "nonce-demo-1", wh_secret, wh_sig, now=now_ts, nonce_cache=nonce_cache)[0]
            feishu_sig = sign_feishu_bot_v2(str(now_ts), wh_secret)
            feishu_ok, _ = verify_feishu_bot_v2(str(now_ts), wh_secret, feishu_sig, now=now_ts)

            # 2. Traceparent + nested contextvar spans
            incoming_tp = format_traceparent(generate_trace_id(), generate_span_id())
            fake_clock = _FakeClock()
            vault = ReversibleVault(ttl_seconds=60.0, clock=fake_clock)
            scrubber = PIIScrubber()
            outbox = TransactionalOutbox(db, audit_log=audit, base_backoff_s=0.0, max_backoff_s=0.0, jitter_ratio=0.0)
            idem = IdempotencyStore(db)
            limiter = TokenBucketLimiter(rate_per_sec=10.0, burst=2, clock=fake_clock)
            bulkhead = Bulkhead(max_concurrent=4, name="dispatch-pool")
            breaker = CircuitBreaker(
                "downstream-webhook",
                failure_threshold=2,
                recovery_timeout_s=10.0,
                clock=fake_clock,
                on_state_change=lambda name, _old, new: breaker_gauge.set(
                    CircuitBreaker.STATE_CODES[new], labels={"breaker": name}
                ),
            )
            breaker_gauge.set(0, labels={"breaker": breaker.name})
            scd2 = SCD2Engine(db, "dim_asset_scd2", key_col="asset_id", mode="timestamp")

            with tracer.span("request.handle", parent_traceparent=incoming_tp, attributes={"tenant": "tenant-a"}) as root_span:
                trace_id = root_span.trace_id
                req_counter.labels(tenant="tenant-a", route="incident").inc()

                # 3. PII Guard (synthetic sample tokens only)
                sample_text = (
                    "联系人张工 138-0013-8000 / alice@example.com "
                    "证件 110101199001011234 卡号 6222 0212 3456 7890 "
                    "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.synthetic_payload.sig123 "
                    "openai=sk-demo00001111222233334444 gh=ghp_DemoToken0123456789abcdef"
                )
                with tracer.span("pii.scrub"):
                    redacted = scrubber.scrub(sample_text, vault=vault)
                    for ptype, count in redacted.counts.items():
                        pii_counter.labels(type=ptype).inc(count)
                    restored_ok = restore_pii(redacted.text, vault, str(redacted.vault_scope_id)) == sample_text
                    vault_safe_repr = ("138-0013-8000" not in repr(vault)) and ("sk-demo" not in repr(vault))

                # 4. Atomic Idempotent Outbox + Rollback-safe AuditLog + Flaky Breaker/DLQ/Replay
                rollback_audit_survived = False
                try:
                    with db.transaction():
                        audit.record(
                            "demo.rollback_probe",
                            actor="ops_alice",
                            tenant_id="tenant-a",
                            outcome="error",
                            trace_id=trace_id,
                            detail={"reason": "simulated_rollback"},
                        )
                        raise RuntimeError("simulated business failure")
                except RuntimeError:
                    rollback_audit_survived = len(audit.list_events(event_type="demo.rollback_probe")) == 1

                with tracer.span("outbox.enqueue"):
                    _, idem_dup1 = idem.execute_once("idem:demo:1", lambda: {"accepted": True}, payload={"k": 1})
                    _, idem_dup2 = idem.execute_once("idem:demo:1", lambda: {"accepted": False}, payload={"k": 1})
                    enq1 = outbox.enqueue(
                        aggregate_type="incident",
                        aggregate_id="INC-1001",
                        event_type="incident.alerted",
                        idempotency_key="alert:INC-1001:v1",
                        tenant_id="tenant-a",
                        payload={"message": redacted.text, "redactions": redacted.audit_summary()},
                        max_attempts=2,
                        trace_id=trace_id,
                    )
                    enq2 = outbox.enqueue(
                        aggregate_type="incident",
                        aggregate_id="INC-1001",
                        event_type="incident.alerted",
                        idempotency_key="alert:INC-1001:v1",
                        tenant_id="tenant-a",
                        payload={"message": redacted.text},
                        max_attempts=2,
                        trace_id=trace_id,
                    )
                    event_id = enq1["event"]["event_id"]

                with tracer.span("outbox.flaky_dispatch_and_replay"):
                    allowed_1, _ = limiter.allow("tenant-a")
                    allowed_2, _ = limiter.allow("tenant-a")
                    allowed_3, _ = limiter.allow("tenant-a")

                    def _always_fail(_evt: dict[str, Any]) -> None:
                        breaker.call(lambda: (_ for _ in ()).throw(ConnectionError("downstream 503")))

                    # 2 attempts fail -> breaker trips OPEN and outbox isolates event in DEAD_LETTER
                    outbox.dispatch_once("worker-1", _always_fail)
                    outbox.dispatch_once("worker-1", _always_fail)
                    state_after_trip = breaker.state
                    fast_fail_blocked = False
                    try:
                        breaker.call(lambda: "should_not_run")
                    except CircuitBreakerOpenError:
                        fast_fail_blocked = True

                    dlq_status = outbox.get_event(event_id)["status"]  # type: ignore[index]

                    # Recovery window elapses -> HALF_OPEN -> CLOSED; manual DLQ replay delivers!
                    fake_clock.advance(11.0)
                    state_half_open = breaker.state
                    outbox.replay_dead_letter(event_id, actor="ops_alice")

                    delivered_ids: list[str] = []

                    def _healthy_handler(evt: dict[str, Any]) -> None:
                        def _send() -> str:
                            return breaker.call(lambda: "ok")

                        bulkhead.call(_send)
                        _, dup = outbox.apply_inbox_idempotent(
                            idempotency_key=evt["idempotency_key"],
                            event_id=evt["event_id"],
                            event_type=evt["event_type"],
                            aggregate_id=evt["aggregate_id"],
                            tenant_id=evt["tenant_id"],
                            payload=evt["payload"],
                            handler=lambda: {"applied": True},
                        )
                        if not dup:
                            delivered_ids.append(evt["event_id"])

                    outbox.dispatch_once("worker-2", _healthy_handler)
                    final_event_status = outbox.get_event(event_id)["status"]  # type: ignore[index]
                    state_recovered = breaker.state

                # 5. SCD2 Engine + Point-in-time as_of + Integrity Audit
                with tracer.span("scd2.transition_and_audit"):
                    scd2.upsert("TRUCK-001", {"state": "HEALTHY", "fuel_pct": 82}, effective_at="2026-12-18T10:00:00Z", tenant_id="tenant-a")
                    scd2.upsert("TRUCK-001", {"state": "ALERTING", "fuel_pct": 14}, effective_at="2026-12-18T10:05:00Z", tenant_id="tenant-a")
                    scd2.upsert("TRUCK-001", {"state": "RECOVERED", "fuel_pct": 90}, effective_at="2026-12-18T10:20:00Z", tenant_id="tenant-a")
                    as_of_row = scd2.as_of("2026-12-18T10:10:00Z", key="TRUCK-001", tenant_id="tenant-a")
                    scd2_audit = scd2.audit(tenant_id="tenant-a")

            trace_tree = tracer.build_trace_tree(trace_id)
            prom_text = metrics.render_prometheus()

            return {
                "journal_mode": db.journal_mode,
                "auth": {
                    "tamper_blocked": tamper_blocked,
                    "alg_none_blocked": alg_none_blocked,
                    "refresh_replay_revoked_family": replay_revoked_family,
                    "same_tenant_allowed": same_tenant.allowed,
                    "cross_tenant_denied": not cross_tenant.allowed,
                    "hmac_webhook_verified": wh_ok,
                    "hmac_replay_blocked": wh_replay_blocked,
                    "feishu_v2_verified": feishu_ok,
                },
                "pii_guard": {
                    "redaction_summary": redacted.audit_summary(),
                    "restored_round_trip_ok": restored_ok,
                    "vault_repr_safe": vault_safe_repr,
                },
                "outbox_and_resilience": {
                    "rollback_audit_survived": rollback_audit_survived,
                    "idempotency_second_dedup": (not idem_dup1) and idem_dup2,
                    "outbox_duplicate_dedup": (not enq1["deduplicated"]) and enq2["deduplicated"],
                    "token_bucket_burst_2": [allowed_1, allowed_2, allowed_3],
                    "breaker_lifecycle": [state_after_trip, state_half_open, state_recovered],
                    "breaker_fast_fail_blocked": fast_fail_blocked,
                    "dlq_isolated": dlq_status == "DEAD_LETTER",
                    "after_replay_status": final_event_status,
                    "inbox_applied_once": len(delivered_ids) == 1,
                    "outbox_stats": outbox.stats(),
                },
                "scd2": {
                    "as_of_10_10_state": as_of_row[0]["attrs"]["state"] if as_of_row else None,
                    "audit": scd2_audit.to_dict(),
                },
                "telemetry": {
                    "trace_id": trace_id,
                    "span_count": len(tracer.get_trace(trace_id)),
                    "root_children": len(trace_tree[0]["children"]) if trace_tree else 0,
                    "prometheus_lines": len([ln for ln in prom_text.splitlines() if ln]),
                    "prometheus_sample": "\n".join(prom_text.splitlines()[:18]),
                },
            }
    finally:
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


def run_audit_demo(*, transitions: int = 200, seed: int = 2026) -> dict[str, Any]:
    """Run a deterministic SCD2 fuzz audit AND prove the auditor catches injected corruption."""
    rng = random.Random(seed)
    base_dt = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
    states = ("HEALTHY", "WARN", "ALERTING", "MAINTENANCE", "RECOVERED")
    entities = [f"ASSET-{i:02d}" for i in range(1, 9)]

    with KernelDB(":memory:") as db:
        clean = SCD2Engine(db, "dim_fuzz_clean", key_col="asset_id", mode="timestamp")
        for step in range(transitions):
            eff = (base_dt + timedelta(minutes=step + 1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            key = rng.choice(entities)
            clean.upsert(
                key,
                {"state": rng.choice(states), "score": rng.randint(1, 100)},
                effective_at=eff,
                tenant_id="tenant-a",
                reason=f"fuzz_step_{step}",
            )
        clean_report = clean.audit(tenant_id="tenant-a")

        # Create an intentionally corrupted table (no CHECK/UNIQUE guards) to prove detection.
        db.execute_script(
            """
            CREATE TABLE dim_corrupted_probe (
                sk INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                asset_id TEXT NOT NULL,
                valid_from TEXT NOT NULL,
                valid_to TEXT NOT NULL,
                is_current INTEGER NOT NULL
            );
            INSERT INTO dim_corrupted_probe (tenant_id, asset_id, valid_from, valid_to, is_current) VALUES
                ('t1', 'A-1', '2026-01-01T00:00:00Z', '2026-01-01T02:00:00Z', 0),
                ('t1', 'A-1', '2026-01-01T01:00:00Z', '9999-12-31T23:59:59Z', 1),
                ('t1', 'A-1', '2026-01-01T03:00:00Z', '9999-12-31T23:59:59Z', 1),
                ('t1', 'A-2', '2026-01-01T05:00:00Z', '2026-01-01T04:00:00Z', 0),
                ('t1', 'A-3', '2026-01-01T00:00:00Z', '2026-01-01T01:00:00Z', 0),
                ('t1', 'A-3', '2026-01-01T02:00:00Z', '2026-01-01T03:00:00Z', 1);
            """
        )
        corrupt_report = audit_scd2_table(db, "dim_corrupted_probe", "asset_id", OPEN_END_TS)

    return {
        "fuzz_transitions": transitions,
        "seed": seed,
        "clean_audit": clean_report.to_dict(),
        "corrupted_probe_audit": corrupt_report.to_dict(),
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trust-kernel",
        description="aiops-trust-kernel: zero-dependency Trust & Durability Micro-Kernel CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Run end-to-end Auth -> Trace -> PII -> Outbox/Breaker/DLQ -> SCD2 -> Metrics demo")
    p_demo.add_argument("--db", default=None, help="Optional SQLite DB file path (defaults to temporary dir)")
    p_demo.add_argument("--json", action="store_true", help="Emit raw JSON output")

    p_audit = sub.add_parser("audit-demo", help="Run 200-transition SCD2 fuzz audit and corrupted-table detection probe")
    p_audit.add_argument("--transitions", type=int, default=200, help="Number of randomized SCD2 transitions")
    p_audit.add_argument("--seed", type=int, default=2026, help="PRNG seed")
    p_audit.add_argument("--json", action="store_true", help="Emit raw JSON output")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "demo":
        result = run_demo(db_path=args.db)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print("=== aiops-trust-kernel :: End-to-End Micro-Kernel Demo ===")
            print(f"[DB]        journal_mode={result['journal_mode']}")
            a = result["auth"]
            print(
                f"[AUTH]      tamper_blocked={a['tamper_blocked']} alg_none_blocked={a['alg_none_blocked']} "
                f"refresh_replay_revoked={a['refresh_replay_revoked_family']} "
                f"cross_tenant_denied={a['cross_tenant_denied']} "
                f"hmac_ok={a['hmac_webhook_verified']} hmac_replay_blocked={a['hmac_replay_blocked']} "
                f"feishu_v2_ok={a['feishu_v2_verified']}"
            )
            p = result["pii_guard"]
            print(
                f"[PII]       total_redacted={p['redaction_summary']['total_redacted']} "
                f"types={p['redaction_summary']['counts_by_type']} "
                f"restore_ok={p['restored_round_trip_ok']} vault_repr_safe={p['vault_repr_safe']}"
            )
            o = result["outbox_and_resilience"]
            print(
                f"[OUTBOX]    rollback_audit_survived={o['rollback_audit_survived']} "
                f"idem_dedup={o['idempotency_second_dedup']} outbox_dedup={o['outbox_duplicate_dedup']} "
                f"dlq_isolated={o['dlq_isolated']} after_replay={o['after_replay_status']} "
                f"inbox_once={o['inbox_applied_once']}"
            )
            print(
                f"[RESIL]     token_bucket={o['token_bucket_burst_2']} "
                f"breaker={o['breaker_lifecycle']} fast_fail_blocked={o['breaker_fast_fail_blocked']}"
            )
            s = result["scd2"]
            sa = s["audit"]
            print(
                f"[SCD2]      as_of_10_10={s['as_of_10_10_state']} valid={sa['is_valid']} "
                f"rows={sa['total_rows']} overlaps={sa['overlapping_intervals']} "
                f"multi_cur={sa['multiple_current_keys']} gaps={sa['history_gaps']} "
                f"invalid_iv={sa['invalid_intervals']}"
            )
            t = result["telemetry"]
            print(
                f"[TELEMETRY] trace_id={t['trace_id']} spans={t['span_count']} "
                f"root_children={t['root_children']} prom_lines={t['prometheus_lines']}"
            )
            print("--- Prometheus /metrics sample ---")
            print(t["prometheus_sample"])
        return 0

    if args.command == "audit-demo":
        result = run_audit_demo(transitions=args.transitions, seed=args.seed)
        if args.json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            c = result["clean_audit"]
            b = result["corrupted_probe_audit"]
            print("=== aiops-trust-kernel :: SCD2 Integrity & Fuzz Audit Demo ===")
            print(
                f"[CLEAN]     transitions={result['fuzz_transitions']} valid={c['is_valid']} "
                f"rows={c['total_rows']} current={c['current_rows']} "
                f"overlaps={c['overlapping_intervals']} multi_cur={c['multiple_current_keys']} "
                f"gaps={c['history_gaps']} invalid_iv={c['invalid_intervals']} "
                f"open_mismatch={c['open_flag_mismatches']}"
            )
            print(
                f"[CORRUPTED] valid={b['is_valid']} (expected False) "
                f"overlaps={b['overlapping_intervals']} multi_cur={b['multiple_current_keys']} "
                f"gaps={b['history_gaps']} invalid_iv={b['invalid_intervals']} "
                f"open_mismatch={b['open_flag_mismatches']}"
            )
        return 0 if (result["clean_audit"]["is_valid"] and not result["corrupted_probe_audit"]["is_valid"]) else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
