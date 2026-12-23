"""Five evidence joins for APT-Jev. Offline event-time replay, no gold or alert inputs.

Use one call per independent observation domain (tenant + recording). Never split
a key's timeline across calls. A row index is the ordinal of the input event in
that recording, not its position after sorting. The replay consumes the source
iterator once and sorts compact relation records rather than retaining raw logs.

The optional delay models *publication* of a raw APT-Jev score to the shared evidence
index after a local decision. A target knows its own score at its event clock.
No actual ingest/score timestamps are inferred from historical files.
"""
from hashlib import blake2b
from heapq import heappop, heappush
import json
import math
import re

import numpy as np

try:
    from .parse_event import parse, _EVENT, _COMP, _FIELDS, _time
except ImportError:
    from parse_event import parse, _EVENT, _COMP, _FIELDS, _time

try:
    from orjson import loads as _loads
except ImportError:
    _loads = json.loads

BASE = 0.022608
US = 1_000_000
UID_FILES, UID_CONN, FLOW_ECAR, GUID_STOP, UID_WEAK = 1, 2, 4, 8, 16
BIT_NAMES = {UID_FILES: "uid_files", UID_CONN: "uid_conn", FLOW_ECAR: "flow_ecar",
             GUID_STOP: "guid_stop", UID_WEAK: "http_conn_sum"}
_SPAN = {UID_FILES: 30*US, UID_CONN: 30*US, FLOW_ECAR: 2*US,
         GUID_STOP: 86400*US, UID_WEAK: 30*US}
_PROTO = {"tcp": "6", "udp": "17", "icmp": "1"}
_CLOCK = re.compile(r"""SystemTime=['"]([0-9T: -]{19})(?:\.(\d+))?""")
_AUDIT_NODE = re.compile(r"(?:^|\s)node=([^\s]+)")
_MAX_TIME = np.iinfo(np.int64).max


def _ident(value):
    s = str(value or "").strip().lower()
    return "" if s in ("0", "0x0", "-", "null", "none", "::", "unknown") else s


def _flow(src, sport, dst, dport, proto):
    proto = str(proto or "").lower()
    key = (str(src or "").lower().removeprefix("::ffff:"), str(sport or ""),
           str(dst or "").lower().removeprefix("::ffff:"), str(dport or ""),
           _PROTO.get(proto, proto))
    return key if all(key) else None


def _key(scope, category, *parts):
    # Only the case grouping key is digested. Joins use exact tuple equality.
    raw = json.dumps((scope, category, *parts), separators=(",", ":")).encode()
    return int.from_bytes(blake2b(raw, digest_size=8).digest(), "big") or 1


def _emit_zeek(log, src, score, row, scope, tenant, sensor, domain, out, uids, flows):
    try:
        rec = _loads(log)
        sec = float(rec["ts"])
        if sec <= 0 or not math.isfinite(sec):
            return
        duration = max(float(rec.get("duration") or 0), 0.) if src in ("zeek.conn", "zeek.files") else 0.
        t = round((sec + duration) * US)
        if not 0 < t <= _MAX_TIME:
            return
        out["ts"][row] = t
        values = [rec.get("uid"), *(rec.get("conn_uids") or [])]
        ids = sorted({u for u in values if type(u) is str and _ident(u)})
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        return
    if not ids:
        # Frozen Zeek-to-flow path is also gated by a valid UID.
        return
    if len(ids) == 1:
        out["entity"][row] = _key(scope, "uid", tenant, sensor, ids[0])
    if score < BASE:
        role = {"zeek.files": -UID_FILES, "zeek.conn": -UID_CONN,
                "zeek.http": UID_WEAK}.get(src, 0)
    else:
        role = UID_FILES if src != "zeek.files" else 0
        if score >= .5 and src != "zeek.conn":
            role |= UID_CONN
    if not role:
        return
    for uid in ids:
        uids.append(((tenant, sensor, uid), t, role, row))
    if score >= .9:
        key = _flow(rec.get("id.orig_h"), rec.get("id.orig_p"),
                    rec.get("id.resp_h"), rec.get("id.resp_p"), rec.get("proto"))
        if key:
            flows.append(((tenant, domain, key), t, FLOW_ECAR, row))


def _emit_ecar(log, kind, score, row, scope, tenant, domain, out, flows):
    try:
        rec = _loads(log)
        t = int(rec.get("timestamp_ms") or 0) * 1000
        if not 0 < t <= _MAX_TIME:
            return
        out["ts"][row] = t
        host = _ident(rec.get("hostname"))
        if not host:
            return
        props = rec.get("properties") or {}
        guid = _ident(props.get("process_uuid"))
        if guid and guid.strip("{}-0"):
            out["entity"][row] = _key(scope, "ecar_process", tenant, host, guid)
        if score < BASE and kind == "flow.connect":
            key = _flow(props.get("src_ip"), props.get("src_port"), props.get("dst_ip"),
                        props.get("dst_port"), props.get("protocol"))
            if key:
                flows.append(((tenant, domain, key), t, -FLOW_ECAR, row))
    except (ValueError, TypeError, AttributeError, OverflowError):
        return


def _emit_windows(log, score, row, scope, tenant, domain, out, guids, flows):
    clock = _CLOCK.search(log)
    if not clock:
        return
    t = _time(clock[1])*US + int(((clock[2] or "") + "000000")[:6])
    if not 0 < t <= _MAX_TIME:
        return
    out["ts"][row] = t
    eid = _EVENT.search(log)
    machine = _COMP.search(log)
    host = _ident(machine[1]) if machine else ""
    if not eid or not host:
        return
    get = dict(_FIELDS.findall(log)).get
    guid = _ident(get("ProcessGuid"))
    if guid and guid.strip("{}-0"):
        out["entity"][row] = _key(scope, "process", tenant, host, guid)
        if score >= .9:
            guids.append(((tenant, host, guid), t, GUID_STOP, row))
        elif score < BASE and eid[1] in ("5", "4689"):
            guids.append(((tenant, host, guid), t, -GUID_STOP, row))
    if score >= .9 and eid[1] in ("5156", "3"):
        key = _flow(get("SourceIp") or get("SourceAddress"), get("SourcePort"),
                    get("DestinationIp") or get("DestAddress"), get("DestinationPort"),
                    get("Protocol"))
        if key:
            flows.append(((tenant, domain, key), t, FLOW_ECAR, row))


def _collect(states, scores, scope, out):
    uids, flows, guids = [], [], []
    tags, cache = [], {}
    for i, (state, score) in enumerate(zip(states, scores, strict=True)):
        src, log = state["source"], state["log"]
        # Optional envelope fields are only for key separation, never APT-Jev inputs.
        tenant = str(state.get("tenant_id") or "")
        sensor = str(state.get("sensor_id") or "")
        domain = str(state.get("network_domain") or "")
        sec, _, kind, _, _, _, transaction, _ = parse(src, log, "x")
        name = src + "/" + kind
        tags.append(cache.setdefault(name, name))
        if src.startswith("zeek."):
            _emit_zeek(log, src, score, i, scope, tenant, sensor, domain, out, uids, flows)
        elif src == "windows.ecar":
            _emit_ecar(log, kind, score, i, scope, tenant, domain, out, flows)
        elif src.startswith("windows."):
            _emit_windows(log, score, i, scope, tenant, domain, out, guids, flows)
        elif 0 < sec <= _MAX_TIME // US:
            out["ts"][i] = sec * US
            if src == "linux.audit" and transaction:
                digits = transaction.partition(":")[0].partition(".")[2]
                out["ts"][i] += int((digits + "000000")[:6])
                # Never use parse(..., "x")'s placeholder host as a real host.
                node = _AUDIT_NODE.search(log)
                host = _ident(state.get("host_id") or (node[1] if node else ""))
                if host:
                    out["entity"][i] = _key(scope, "audit", tenant, sensor, host, transaction)
    out["tags"] = np.asarray(tags, dtype=str)
    return uids, flows, guids


def _activate(recent, weak, scores, t, role, i):
    if role == UID_WEAK:
        # A later arrival can have an earlier event time. Select the highest
        # HTTP score still inside the event-time window, not the last arrival.
        heappush(weak, (-scores[i], -t, i))
    else:
        for flag in ((UID_FILES, UID_CONN) if role == (UID_FILES | UID_CONN) else (role,)):
            if flag not in recent or t >= recent[flag][0]:
                recent[flag] = (t, i)


def _query(events, scores, lag, grace_us, witnesses):
    """Ordered per-key state. Negative target roles sort before donors at a tie.

    At time t only activate a prior event when its score is visible by
    t + grace_us. Records are never promoted from a postprocessed alert.
    """
    recent, weak, pending = {}, [], []
    prev = None
    for key, t, role, i in events:
        if prev != key:
            prev = key
            recent.clear()
            weak.clear()
            pending.clear()
        if role > 0:
            wait = int(lag[i]) if lag is not None else 0
            if wait <= grace_us:
                _activate(recent, weak, scores, t, role, i)
            else:
                heappush(pending, (t + wait, t, role, i))
            continue
        while pending and pending[0][0] <= t + grace_us:
            _, origin, side, j = heappop(pending)
            _activate(recent, weak, scores, origin, side, j)
        flag = -role
        if flag in recent and t - recent[flag][0] <= _SPAN[flag]:
            witnesses[i, flag.bit_length()-1] = recent[flag][1]
        if flag == UID_CONN:
            while weak and t + weak[0][1] > _SPAN[UID_WEAK]:
                heappop(weak)
            if weak and scores[i] - weak[0][0] >= BASE / 2:
                witnesses[i, 4] = weak[0][2]


def _summarize(witnesses):
    mask = np.zeros(len(witnesses), dtype=np.uint8)
    donor = np.full(len(witnesses), -1, dtype=np.int64)
    for col in range(5):
        indexes = witnesses[:, col]
        hit = indexes >= 0
        mask[hit] |= 1 << col
        take = hit & (donor < 0)
        donor[take] = indexes[take]
    return mask, donor


def _milliseconds(value):
    ms = np.asarray(value, dtype=np.float64)
    if not np.all(np.isfinite(ms) & (ms >= 0) & (ms < 9e15)):
        raise ValueError("Expected nonnegative finite milliseconds")
    return np.rint(ms * 1000).astype(np.int64)


def analyze(states, scores, scope, *, delay_ms=0, grace_ms=120000):
    """Compute per-event arrays on one complete scope in input order.

    delay_ms may be scalar or a vector of per-row index publication delays.
    grace_ms is the maximum wait for a missing predecessor after the target
    decision. bits is the result by that deadline. initial_bits is the result
    immediately visible. donors[N,5] contains a witness for each bit (ascending
    powers of two). donor is the first matching witness, -1 when absent.
    entity is for case grouping only. A zero key is never safe to coalesce.
    """
    if not isinstance(scope, str) or not scope.strip():
        raise ValueError("A nonempty observation scope is required")
    scores = np.asarray(scores, dtype=np.float64)
    if scores.ndim != 1 or not np.all(np.isfinite(scores) & (scores >= 0) & (scores <= 1)):
        raise ValueError("Expected a finite 1-D APT-Jev probability vector within [0,1]")
    n = len(scores)
    lag, grace = _milliseconds(delay_ms), _milliseconds(grace_ms)
    if grace.ndim or lag.shape not in ((), (n,)):
        raise ValueError("grace_ms must be scalar and delay_ms scalar or length N")
    lag = np.broadcast_to(lag, (n,)) if np.any(lag) else None
    out = {"ts": np.zeros(n, dtype=np.int64), "entity": np.zeros(n, dtype=np.uint64)}
    groups = _collect(states, scores, scope, out)
    first = np.full((n, 5), -1, dtype=np.int64)
    final = first if lag is None or not grace else np.full_like(first, -1)
    for events in groups:
        events.sort()
        _query(events, scores, lag, 0, first)
        if final is not first:
            _query(events, scores, lag, int(grace), final)
        events.clear()
    out["initial_bits"], out["initial_donor"] = _summarize(first)
    if final is not first:
        # Retain the original witness when an already satisfied condition
        # receives another matching score during the grace period.
        visible = first >= 0
        final[visible] = first[visible]
    out["bits"], out["donor"] = _summarize(final)
    out["donors"] = final
    out["revised"] = out["bits"] != out["initial_bits"]
    return out
