"""connection. Causal Zeek connection history, one isolated recording per call.

The origin is an observed network host, never an inferred process. A directed
edge is (origin, protocol, responder, responder port). Client ephemeral ports
are deliberately excluded. No identifiers, target labels or raw flows leave
this module. All histories use [available_time - window, available_time), UTC
microseconds. Equal completion times cannot testify for one another.

"Stable" describes recurring failed attempts, not a benign label or a bypass.
Only REJ and S0 count as failures and SF as a completed connection. For a
missing optional duration we use ts, matching the Zeek replay clock, and mark
that approximation explicitly. Send different tenants and capture domains as
separate iterators. Embedded tenant/sensor identifiers are isolated too.
"""
from array import array
from functools import lru_cache
from ipaddress import ip_address
import json
import math
import operator

import numpy as np

try:
    from orjson import loads
except ImportError:
    loads = json.loads


SOURCES = ("zeek.conn",)
_US = 1_000_000
_HOUR = 3600 * _US
_FEATURES = (
    "valid", "duration_unknown", "rej", "fail", "sf",
    "edge_1m", "edge_5m", "edge_60m", "targets_5m", "ports_5m",
    "new_edge", "new_actor", "new_service", "service_changed",
    "fail_frac", "success_frac", "after_failure", "gap_s", "span_s", "gap_cv",
    "persistent", "stable",
)


@lru_cache(maxsize=32768)
def _host(value):
    if not isinstance(value, str):
        return None
    try:
        host = ip_address(value)
    except ValueError:
        return None
    host = getattr(host, "ipv4_mapped", None) or host
    return None if host.is_unspecified else host.compressed


def _decode(raw, hosts, services):
    rec = loads(raw)
    ts = float(rec["ts"])
    duration = rec.get("duration")
    seconds = 0.0 if duration is None else float(duration)
    if ts <= 0 or seconds < 0 or not math.isfinite(ts + seconds):
        raise ValueError("invalid Zeek clock")
    time = round((ts + seconds) * _US)
    src, dst = _host(rec["id.orig_h"]), _host(rec["id.resp_h"])
    proto = str(rec["proto"]).lower()
    raw_port = rec["id.resp_p"]
    if type(raw_port) not in (int, str):
        raise ValueError("invalid port")
    port = int(raw_port)
    state = rec["conn_state"]
    if (not 0 < time <= np.iinfo(np.int64).max or not src or not dst or
            not 0 < port <= 65535 or proto not in ("tcp", "udp") or
            not isinstance(state, str) or state in ("", "-", "unknown")):
        raise ValueError("incomplete or unsupported directed connection")
    # Protocol and capture scope qualify each host key.
    scope = (rec.get("tenant_id"), rec.get("sensor_id"), rec.get("network_domain"), proto)
    a = hosts.setdefault((scope, src), len(hosts))
    b = hosts.setdefault((scope, dst), len(hosts))
    service = rec.get("service") or "-"
    if not isinstance(service, str):
        raise ValueError("invalid service field")
    app = services.setdefault(service.lower(), len(services))
    status = {"REJ": 1, "S0": 2, "SF": 3}.get(state, 0)
    return time, a, b, port, app, status, int(duration is None)


def _clock(time, *keys):
    """Concatenate sorted groups with gaps greater than any history window."""
    order = np.lexsort((time, *keys))
    t = time[order]
    changed = np.zeros(len(t) - 1, dtype=bool)
    for values in keys:
        x = values[order]
        changed |= x[1:] != x[:-1]
    delta = np.diff(t)
    delta[changed] = _HOUR + 1
    # Clipping long gaps preserves all window memberships and avoids overflow.
    np.minimum(delta, _HOUR + 1, out=delta)
    clock = np.empty_like(t)
    clock[0] = 0
    np.cumsum(delta, out=clock[1:])
    return order, clock


def _neighbor_counts(time, edge_order, same, *keys):
    """Count distinct neighbors seen in 5 min for each service or host pair.

    An edge occurrence at t contributes one witness until min(t+5min, next_t)
    inclusive. Its next occurrence starts contributing strictly after next_t.
    Sorting expiration times avoids constructing a Python set per query.
    """
    order, clock = _clock(time, *keys)
    position = np.empty(len(order), dtype=np.int64)
    position[order] = np.arange(len(order))
    by_edge = position[edge_order]
    expiry = clock + 300 * _US
    # Only replace expiry if the next event belongs to this same edge.
    # The caller supplies adjacency through the grouped edge clock.
    expiry[by_edge[:-1][same]] = np.minimum(expiry[by_edge[:-1][same]], clock[by_edge[1:][same]])
    expiry.sort()
    return (np.searchsorted(clock, clock) - np.searchsorted(expiry, clock))[by_edge]


def _counts(values, left, right):
    sums = np.empty(len(values) + 1, dtype=np.int64)
    sums[0] = 0
    np.cumsum(values, dtype=np.int64, out=sums[1:])
    return sums[right] - sums[left]


def build(events):
    """Consume (raw ordinal, source, log) once. Return raw-order float32 columns."""
    rows, data = array("q"), array("q")
    hosts, services = {}, {}
    for raw_id, source, log in events:
        if source not in SOURCES:
            continue
        row = operator.index(raw_id)
        if row < 0 or (rows and row <= rows[-1]):
            raise ValueError("Zeek raw ordinals must increase")
        rows.append(row)
        try:
            item = _decode(log, hosts, services)
        except (KeyError, ValueError, TypeError, OverflowError, AttributeError, RecursionError):
            continue
        data.append(len(rows) - 1)
        data.extend(item)
    del hosts, services
    n = len(rows)
    out = {"row": np.frombuffer(rows, dtype=np.int64)}
    for name in _FEATURES:
        initial = 0 if name in ("valid", "persistent", "stable") else -1
        out["conn_ctx_" + name] = np.full(n, initial, dtype=np.float32)
    if not data:
        return out

    idx, time, actor, dest, port, app, state, missing = np.frombuffer(data, dtype=np.int64).reshape(-1, 8).T
    order, t = _clock(time, actor, dest, port)
    pos = idx[order]
    def put(name, values):
        out["conn_ctx_" + name][pos] = values

    st, app = state[order], app[order]
    put("valid", 1)
    put("duration_unknown", missing[order])
    put("rej", st == 1)
    fail = (st == 1) | (st == 2)
    put("fail", fail)
    put("sf", st == 3)
    right = np.searchsorted(t, t)
    left = np.searchsorted(t, t - 300 * _US)
    n5 = right - left
    n60 = right - np.searchsorted(t, t - _HOUR)
    n1 = right - np.searchsorted(t, t - 60 * _US)
    put("edge_1m", n1)
    put("edge_5m", n5)
    put("edge_60m", n60)
    put("new_edge", n60 == 0)

    # For windows <= 5 minutes an older predecessor cannot affect distinctness.
    same = np.diff(t) <= 300 * _US
    targets = _neighbor_counts(time, order, same, actor, port)
    ports = _neighbor_counts(time, order, same, actor, dest)
    put("targets_5m", targets)
    put("ports_5m", ports)
    put("new_service", (n60 == 0) & (ports > 0))
    service_order, svc = _clock(time, dest, port)
    known = np.empty(len(time), dtype=bool)
    known[service_order] = np.searchsorted(svc, svc) > np.searchsorted(svc, svc - _HOUR)
    put("new_actor", (n60 == 0) & known[order])

    previous = np.maximum(right - 1, 0)
    prior_fail = _counts(fail, left, right)
    prior_success = _counts(st == 3, left, right)
    put("fail_frac", np.where(n5 > 0, prior_fail / np.maximum(1, n5), -1))
    put("success_frac", np.where(n5 > 0, prior_success / np.maximum(1, n5), -1))
    put("after_failure", (st == 3) & (n5 > 0) & fail[previous])
    put("service_changed", (n60 > 0) & (app != app[previous]))
    gap = (t - t[previous]) / _US
    span = (t[previous] - t[left]) / _US
    put("gap_s", np.where(n60 > 0, gap, -1))
    put("span_s", np.where(n5 > 0, span, -1))

    # Interarrival dispersion over previous 5 min, excluding current attempt.
    gaps = np.diff(t, prepend=t[0]).astype(float) / _US
    gaps[gaps > 300] = 0.
    squared = np.empty(len(t) + 1)
    squared[0] = 0.
    np.cumsum(gaps * gaps, out=squared[1:])
    num = np.maximum(1, n5 - 1)
    mean = span / num
    variance = (squared[right] - squared[np.minimum(left + 1, right)]) / num - mean**2
    cv = np.sqrt(np.maximum(0, variance)) / np.maximum(mean, 1.e-6)
    cv[(n5 < 3) | (span <= 0)] = -1
    put("gap_cv", cv)
    changed = (np.diff(app, prepend=app[0]) != 0) | (np.diff(st, prepend=st[0]) != 0)
    unchanged = (_counts(changed, np.minimum(left + 1, right), right) == 0)
    persistent = (fail & (n5 >= 8) & (span >= 60) & (n1 > 0) & (prior_fail == n5)
                  & unchanged & (st == st[previous]) & (app == app[previous])
                  & (targets == 1) & (ports <= 8))
    put("persistent", persistent)
    put("stable", persistent & (cv >= 0) & (cv <= 1.0) & (gap <= np.maximum(5.0, mean * 8)))
    return out
