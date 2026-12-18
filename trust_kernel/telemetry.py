"""W3C traceparent propagation, contextvar-propagated Span trees, Prometheus 0.0.4 registry, and HTTP/WSGI mixins."""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
import contextvars
from dataclasses import dataclass, field
import re
import secrets
import threading
import time
from typing import Any

TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")
_METRIC_NAME_RE = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")
_LABEL_NAME_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")

_ACTIVE_SPAN: contextvars.ContextVar[Span | None] = contextvars.ContextVar("tk_active_span", default=None)
_ACTIVE_TRACE: contextvars.ContextVar[TraceContext | None] = contextvars.ContextVar("tk_active_trace", default=None)


def generate_trace_id() -> str:
    return secrets.token_hex(16)


def generate_span_id() -> str:
    return secrets.token_hex(8)


@dataclass(frozen=True)
class TraceContext:
    """Parsed W3C Trace Context (``traceparent`` version ``00``)."""

    trace_id: str
    span_id: str
    trace_flags: str = "01"

    @property
    def sampled(self) -> bool:
        try:
            return bool(int(self.trace_flags, 16) & 0x01)
        except ValueError:
            return False

    def to_header(self) -> str:
        return format_traceparent(self.trace_id, self.span_id, sampled=self.sampled)


def parse_traceparent_strict(header_value: str | None) -> TraceContext | None:
    """Parse W3C ``traceparent`` strictly; return ``None`` if absent, malformed, or all-zero IDs."""
    if not header_value or not isinstance(header_value, str):
        return None
    match = TRACEPARENT_RE.match(header_value.strip().lower())
    if not match:
        return None
    trace_id, span_id, flags = match.group(1), match.group(2), match.group(3)
    if trace_id == "0" * 32 or span_id == "0" * 16:
        return None
    return TraceContext(trace_id=trace_id, span_id=span_id, trace_flags=flags)


def parse_traceparent(header_value: str | None) -> TraceContext:
    """Parse W3C ``traceparent`` or mint a fresh root ``TraceContext``."""
    parsed = parse_traceparent_strict(header_value)
    if parsed is not None:
        return parsed
    return TraceContext(trace_id=generate_trace_id(), span_id=generate_span_id(), trace_flags="01")


def format_traceparent(trace_id: str, span_id: str | None = None, *, sampled: bool = True) -> str:
    tid = trace_id.lower() if (len(trace_id) == 32 and all(c in "0123456789abcdef" for c in trace_id.lower())) else generate_trace_id()
    sid = span_id.lower() if (span_id and len(span_id) == 16 and all(c in "0123456789abcdef" for c in span_id.lower())) else generate_span_id()
    if tid == "0" * 32:
        tid = generate_trace_id()
    if sid == "0" * 16:
        sid = generate_span_id()
    flags = "01" if sampled else "00"
    return f"00-{tid}-{sid}-{flags}"


@dataclass
class Span:
    """Recorded trace span with timing, status, attributes, and events."""

    name: str
    trace_id: str
    span_id: str
    parent_span_id: str | None = None
    start_ns: int = field(default_factory=time.monotonic_ns)
    end_ns: int | None = None
    status: str = "OK"
    error: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)

    @property
    def duration_ms(self) -> float:
        stop = time.monotonic_ns() if self.end_ns is None else self.end_ns
        return round((stop - self.start_ns) / 1_000_000.0, 4)

    @property
    def traceparent(self) -> str:
        return format_traceparent(self.trace_id, self.span_id, sampled=True)

    def set_attribute(self, key: str, value: Any) -> None:
        self.attributes[str(key)] = value

    def add_event(self, name: str, attributes: Mapping[str, Any] | None = None) -> None:
        self.events.append(
            {
                "name": str(name),
                "ts_ns": time.monotonic_ns(),
                "attributes": dict(attributes or {}),
            }
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "duration_ms": self.duration_ms,
            "status": self.status,
            "error": self.error,
            "attributes": dict(self.attributes),
            "events": list(self.events),
            "traceparent": self.traceparent,
        }


class Tracer:
    """Contextvar-propagated nested span recorder with bounded in-memory ring buffer."""

    def __init__(
        self,
        service_name: str = "aiops-trust-kernel",
        *,
        max_spans: int = 5000,
        on_span_end: Callable[[Span], None] | None = None,
    ) -> None:
        self.service_name = service_name
        self._lock = threading.Lock()
        self._spans: deque[Span] = deque(maxlen=max(10, int(max_spans)))
        self._on_span_end = on_span_end

    @staticmethod
    def current_span() -> Span | None:
        return _ACTIVE_SPAN.get()

    @staticmethod
    def current_trace_context() -> TraceContext | None:
        span = _ACTIVE_SPAN.get()
        if span is not None:
            return TraceContext(trace_id=span.trace_id, span_id=span.span_id, trace_flags="01")
        return _ACTIVE_TRACE.get()

    @contextmanager
    def span(
        self,
        name: str,
        *,
        attributes: Mapping[str, Any] | None = None,
        parent_traceparent: str | None = None,
    ) -> Iterator[Span]:
        """Start a nested span propagated via ``contextvars``."""
        active = _ACTIVE_SPAN.get()
        if parent_traceparent is not None:
            parsed = parse_traceparent(parent_traceparent)
            trace_id = parsed.trace_id
            parent_span_id: str | None = parsed.span_id
        elif active is not None:
            trace_id = active.trace_id
            parent_span_id = active.span_id
        else:
            ambient = _ACTIVE_TRACE.get()
            if ambient is not None:
                trace_id = ambient.trace_id
                parent_span_id = ambient.span_id
            else:
                trace_id = generate_trace_id()
                parent_span_id = None

        attrs: dict[str, Any] = {"service.name": self.service_name}
        if attributes:
            attrs.update(attributes)
        cur = Span(
            name=name,
            trace_id=trace_id,
            span_id=generate_span_id(),
            parent_span_id=parent_span_id,
            attributes=attrs,
        )
        tok_span = _ACTIVE_SPAN.set(cur)
        tok_trace = _ACTIVE_TRACE.set(TraceContext(trace_id=trace_id, span_id=cur.span_id))
        try:
            yield cur
        except BaseException as exc:
            cur.status = "ERROR"
            cur.error = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            cur.end_ns = time.monotonic_ns()
            _ACTIVE_SPAN.reset(tok_span)
            _ACTIVE_TRACE.reset(tok_trace)
            with self._lock:
                self._spans.append(cur)
            if self._on_span_end is not None:
                self._on_span_end(cur)

    def get_trace(self, trace_id: str) -> list[Span]:
        with self._lock:
            return [s for s in self._spans if s.trace_id == trace_id]

    def build_trace_tree(self, trace_id: str) -> list[dict[str, Any]]:
        """Assemble nested span tree dictionaries for ``trace_id``."""
        spans = self.get_trace(trace_id)
        nodes: dict[str, dict[str, Any]] = {}
        for s in spans:
            d = s.to_dict()
            d["children"] = []
            nodes[s.span_id] = d
        roots: list[dict[str, Any]] = []
        for s in spans:
            node = nodes[s.span_id]
            pid = s.parent_span_id
            if pid is not None and pid in nodes:
                nodes[pid]["children"].append(node)
            else:
                roots.append(node)
        return roots

    def all_spans(self) -> list[Span]:
        with self._lock:
            return list(self._spans)

    def clear(self) -> None:
        with self._lock:
            self._spans.clear()


def _validate_metric_name(name: str) -> str:
    if not isinstance(name, str) or not _METRIC_NAME_RE.match(name):
        raise ValueError(f"Invalid Prometheus metric name: {name!r}")
    return name


def _normalize_labels(labels: Mapping[str, str] | None) -> tuple[tuple[str, str], ...]:
    if not labels:
        return ()
    items: list[tuple[str, str]] = []
    for k, v in labels.items():
        if not isinstance(k, str) or not _LABEL_NAME_RE.match(k):
            raise ValueError(f"Invalid Prometheus label name: {k!r}")
        items.append((k, str(v)))
    return tuple(sorted(items))


def _esc_label(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _fmt_labels(labels: tuple[tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{_esc_label(v)}"' for k, v in labels)
    return "{" + inner + "}"


class _CounterHandle:
    def __init__(self, registry: MetricsRegistry, name: str, labels: Mapping[str, str] | None = None) -> None:
        self._registry = registry
        self._name = name
        self._labels = dict(labels or {})

    def inc(self, amount: float = 1.0) -> None:
        self._registry.inc_counter(self._name, value=amount, labels=self._labels)


class Counter:
    """Prometheus counter metric handle."""

    def __init__(self, registry: MetricsRegistry, name: str, help_text: str = "") -> None:
        self._registry = registry
        self.name = _validate_metric_name(name)
        registry.register(self.name, "counter", help_text or f"Counter {self.name}")

    def labels(self, **kwargs: str) -> _CounterHandle:
        return _CounterHandle(self._registry, self.name, kwargs)

    def inc(self, amount: float = 1.0, labels: Mapping[str, str] | None = None) -> None:
        self._registry.inc_counter(self.name, value=amount, labels=labels)


class _GaugeHandle:
    def __init__(self, registry: MetricsRegistry, name: str, labels: Mapping[str, str] | None = None) -> None:
        self._registry = registry
        self._name = name
        self._labels = dict(labels or {})

    def set(self, value: float) -> None:
        self._registry.set_gauge(self._name, value=value, labels=self._labels)

    def inc(self, amount: float = 1.0) -> None:
        self._registry.add_gauge(self._name, delta=amount, labels=self._labels)

    def dec(self, amount: float = 1.0) -> None:
        self._registry.add_gauge(self._name, delta=-amount, labels=self._labels)


class Gauge:
    """Prometheus gauge metric handle."""

    def __init__(self, registry: MetricsRegistry, name: str, help_text: str = "") -> None:
        self._registry = registry
        self.name = _validate_metric_name(name)
        registry.register(self.name, "gauge", help_text or f"Gauge {self.name}")

    def labels(self, **kwargs: str) -> _GaugeHandle:
        return _GaugeHandle(self._registry, self.name, kwargs)

    def set(self, value: float, labels: Mapping[str, str] | None = None) -> None:
        self._registry.set_gauge(self.name, value=value, labels=labels)

    def inc(self, amount: float = 1.0, labels: Mapping[str, str] | None = None) -> None:
        self._registry.add_gauge(self.name, delta=amount, labels=labels)

    def dec(self, amount: float = 1.0, labels: Mapping[str, str] | None = None) -> None:
        self._registry.add_gauge(self.name, delta=-amount, labels=labels)


class _HistogramHandle:
    def __init__(
        self,
        registry: MetricsRegistry,
        name: str,
        buckets: tuple[float, ...],
        labels: Mapping[str, str] | None = None,
    ) -> None:
        self._registry = registry
        self._name = name
        self._buckets = buckets
        self._labels = dict(labels or {})

    def observe(self, value: float) -> None:
        self._registry.observe_histogram(self._name, value=value, labels=self._labels, buckets=self._buckets)


class Histogram:
    """Prometheus cumulative histogram metric handle."""

    def __init__(
        self,
        registry: MetricsRegistry,
        name: str,
        help_text: str = "",
        *,
        buckets: tuple[float, ...] | None = None,
    ) -> None:
        self._registry = registry
        self.name = _validate_metric_name(name)
        self.buckets = tuple(sorted(float(b) for b in (buckets or MetricsRegistry.DEFAULT_BUCKETS)))
        if not self.buckets:
            raise ValueError("Histogram buckets must be non-empty")
        registry.register(self.name, "histogram", help_text or f"Histogram {self.name}")

    def labels(self, **kwargs: str) -> _HistogramHandle:
        return _HistogramHandle(self._registry, self.name, self.buckets, kwargs)

    def observe(self, value: float, labels: Mapping[str, str] | None = None) -> None:
        self._registry.observe_histogram(self.name, value=value, labels=labels, buckets=self.buckets)


class MetricsRegistry:
    """Thread-safe Prometheus 0.0.4 text exposition registry."""

    DEFAULT_BUCKETS: tuple[float, ...] = (0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)
    CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[str, dict[tuple[tuple[str, str], ...], float]] = defaultdict(dict)
        self._gauges: dict[str, dict[tuple[tuple[str, str], ...], float]] = defaultdict(dict)
        self._histograms: dict[str, dict[tuple[tuple[str, str], ...], dict[str, Any]]] = defaultdict(dict)
        self._help: dict[str, str] = {}
        self._type: dict[str, str] = {}

    def register(self, name: str, metric_type: str, help_text: str) -> None:
        _validate_metric_name(name)
        with self._lock:
            self._type[name] = metric_type
            self._help[name] = help_text

    def counter(self, name: str, help_text: str = "") -> Counter:
        return Counter(self, name, help_text)

    def gauge(self, name: str, help_text: str = "") -> Gauge:
        return Gauge(self, name, help_text)

    def histogram(self, name: str, help_text: str = "", *, buckets: tuple[float, ...] | None = None) -> Histogram:
        return Histogram(self, name, help_text, buckets=buckets)

    def inc_counter(self, name: str, value: float = 1.0, labels: Mapping[str, str] | None = None) -> None:
        _validate_metric_name(name)
        if value < 0:
            raise ValueError("Counter increment must be >= 0")
        key = _normalize_labels(labels)
        with self._lock:
            self._type.setdefault(name, "counter")
            self._counters[name][key] = self._counters[name].get(key, 0.0) + float(value)

    def set_gauge(self, name: str, value: float, labels: Mapping[str, str] | None = None) -> None:
        _validate_metric_name(name)
        key = _normalize_labels(labels)
        with self._lock:
            self._type.setdefault(name, "gauge")
            self._gauges[name][key] = float(value)

    def add_gauge(self, name: str, delta: float, labels: Mapping[str, str] | None = None) -> None:
        _validate_metric_name(name)
        key = _normalize_labels(labels)
        with self._lock:
            self._type.setdefault(name, "gauge")
            self._gauges[name][key] = self._gauges[name].get(key, 0.0) + float(delta)

    def observe_histogram(
        self,
        name: str,
        value: float,
        labels: Mapping[str, str] | None = None,
        buckets: tuple[float, ...] = DEFAULT_BUCKETS,
    ) -> None:
        _validate_metric_name(name)
        key = _normalize_labels(labels)
        sorted_buckets = sorted(float(b) for b in buckets)
        with self._lock:
            self._type.setdefault(name, "histogram")
            state = self._histograms[name].get(key)
            if state is None:
                state = {
                    "buckets": sorted_buckets,
                    "counts": [0 for _ in sorted_buckets],
                    "sum": 0.0,
                    "count": 0,
                }
                self._histograms[name][key] = state
            state["count"] += 1
            state["sum"] += float(value)
            for idx, upper in enumerate(state["buckets"]):
                if value <= upper:
                    state["counts"][idx] += 1

    def render_prometheus(self) -> str:
        """Render all registered metrics in Prometheus 0.0.4 text exposition format."""
        lines: list[str] = []
        with self._lock:
            names = sorted(set(self._counters) | set(self._gauges) | set(self._histograms))
            for name in names:
                mtype = self._type.get(name, "untyped")
                help_txt = self._help.get(name, f"Metric {name}").replace("\n", " ")
                lines.append(f"# HELP {name} {help_txt}")
                lines.append(f"# TYPE {name} {mtype}")
                if name in self._counters:
                    for key, val in sorted(self._counters[name].items()):
                        lines.append(f"{name}{_fmt_labels(key)} {val}")
                if name in self._gauges:
                    for key, val in sorted(self._gauges[name].items()):
                        lines.append(f"{name}{_fmt_labels(key)} {val}")
                if name in self._histograms:
                    for key, state in sorted(self._histograms[name].items()):
                        for upper, cnt in zip(state["buckets"], state["counts"]):
                            b_labels = tuple(sorted((*key, ("le", str(upper)))))
                            lines.append(f"{name}_bucket{_fmt_labels(b_labels)} {cnt}")
                        inf_labels = tuple(sorted((*key, ("le", "+Inf"))))
                        lines.append(f"{name}_bucket{_fmt_labels(inf_labels)} {state['count']}")
                        lines.append(f"{name}_sum{_fmt_labels(key)} {state['sum']:.6f}")
                        lines.append(f"{name}_count{_fmt_labels(key)} {state['count']}")
        return "\n".join(lines) + ("\n" if lines else "")


class MetricsWSGIMixin:
    """Reusable WSGI mixin serving Prometheus ``/metrics`` and propagating ``traceparent``."""

    metrics_registry: MetricsRegistry
    metrics_path: str = "/metrics"

    def handle_metrics_wsgi(
        self,
        environ: Mapping[str, Any],
        start_response: Callable[..., Any],
    ) -> list[bytes]:
        body = self.metrics_registry.render_prometheus().encode("utf-8")
        headers = [
            ("Content-Type", MetricsRegistry.CONTENT_TYPE),
            ("Content-Length", str(len(body))),
        ]
        incoming = environ.get("HTTP_TRACEPARENT")
        if incoming:
            ctx = parse_traceparent(incoming)
            headers.append(("traceparent", ctx.to_header()))
        start_response("200 OK", headers)
        return [body]


def create_metrics_wsgi_app(
    registry: MetricsRegistry,
    *,
    next_app: Callable[[Mapping[str, Any], Callable[..., Any]], Any] | None = None,
    metrics_path: str = "/metrics",
) -> Callable[[Mapping[str, Any], Callable[..., Any]], Any]:
    """Build a minimal WSGI application exposing ``metrics_path`` over Prometheus text format."""

    class _App(MetricsWSGIMixin):
        def __init__(self) -> None:
            self.metrics_registry = registry
            self.metrics_path = metrics_path

        def __call__(self, environ: Mapping[str, Any], start_response: Callable[..., Any]) -> Any:
            if environ.get("PATH_INFO") == self.metrics_path:
                return self.handle_metrics_wsgi(environ, start_response)
            if next_app is not None:
                return next_app(environ, start_response)
            body = b"Not Found\n"
            start_response("404 Not Found", [("Content-Type", "text/plain"), ("Content-Length", str(len(body)))])
            return [body]

    return _App()


class MetricsHandlerMixin:
    """Lightweight mixin for ``http.server.BaseHTTPRequestHandler`` exposing ``/metrics``."""

    def extract_trace_context(self) -> TraceContext:
        raw = self.headers.get("traceparent")  # type: ignore[attr-defined]
        return parse_traceparent(raw)

    def serve_metrics(self, registry: MetricsRegistry, *, trace_context: TraceContext | None = None) -> None:
        payload = registry.render_prometheus().encode("utf-8")
        self.send_response(200)  # type: ignore[attr-defined]
        self.send_header("Content-Type", MetricsRegistry.CONTENT_TYPE)  # type: ignore[attr-defined]
        self.send_header("Content-Length", str(len(payload)))  # type: ignore[attr-defined]
        if trace_context is not None:
            self.send_header("traceparent", trace_context.to_header())  # type: ignore[attr-defined]
        self.end_headers()  # type: ignore[attr-defined]
        self.wfile.write(payload)  # type: ignore[attr-defined]
