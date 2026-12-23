"""DNS. Per-record DNS history with strict visibility and no label inputs.

Call build once per isolated observation domain/recording. The supplied row
numbers refer to the prefilter input stream, not the reviewed subset. No
address, process, name, case key, timestamp or UID is exported as a feature.
"""
from collections import defaultdict, deque
from datetime import datetime, timezone
from functools import lru_cache
from itertools import groupby
import json
import math
import re
from typing import NamedTuple

import numpy as np

from .parse_event import _COMP, _EVENT, _FIELDS

try:
    from orjson import loads
except ImportError:
    loads = json.loads


SOURCES = ('zeek.conn', 'zeek.dns', 'windows.ecar', 'windows.security', 'windows.sysmon')
US = 1_000_000
HOUR = 3600 * US
JOIN = 2 * US
CLOCK = re.compile(r"""SystemTime=['"]([^'"]+)['"]""")
CONN, DNS, ECAR, SECURITY, SYSMON, QUERY = range(6)
COLS = ('clock', 'query', 'typed', 'ok', 'ordinary_type', 'name_len', 'labels',
        'actor', 'resolver', 'five', 'peer', 'ambiguous', 'uid', 'proc_peer',
        'prior', 'span', 'gap', 'success', 'resolver_seen', 'resolver_success',
        'stable')


class Event(NamedTuple):
    row: int
    t: int
    kind: int
    role: tuple
    resolver: tuple
    flow: tuple
    proc: tuple
    actor: bool
    uid: str = ''
    name: str = ''
    ordinary: int = -1
    ok: int = -1


def _id(v):
    value = str(v or '').strip().lower().removeprefix('::ffff:')
    return '' if value in {'0', '0x0', '-', 'none', 'null', 'unknown', '::', '0.0.0.0'} else value


def _time(start, elapsed):
    try:
        start, elapsed = float(start), float(elapsed)
        if start > 0 and elapsed >= 0 and math.isfinite(start + elapsed):
            return round((start + elapsed) * US)
    except (TypeError, ValueError, OverflowError):
        pass
    return 0


@lru_cache(16384)
def _xml_time(value):
    try:
        # Windows FILETIME has seven fractional digits. Python 3.10 accepts
        # only 3 or 6 here. Truncate to the replay clock, never round forward.
        value = re.sub(r'\.(\d+)', lambda m: '.' + (m[1]+'000000')[:6], value, count=1)
        dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return _time(dt.timestamp(), 0)
    except (ValueError, OverflowError, OSError):
        return 0


def _network(src, sp, dst, dp, protocol):
    src, dst = _id(src), _id(dst)
    proto = _id(protocol)
    proto = {'6': 'tcp', '17': 'udp'}.get(proto, proto)
    resolver = (src, dst, proto) if src and dst and proto in ('tcp', 'udp') else ()
    try:
        sp, dp = int(sp), int(dp)
        if resolver and 0 < sp <= 65535 and 0 < dp <= 65535:
            return resolver, resolver + (sp, dp)
    except (TypeError, ValueError, OverflowError):
        pass
    return resolver, ()


def _parse(row, source, log):
    if source in ('zeek.conn', 'zeek.dns'):
        v = loads(log)
        conn = source == 'zeek.conn'
        if conn and str(v.get('id.resp_p')) != '53' and _id(v.get('service')) != 'dns':
            return
        t = _time(v.get('ts'), v.get('duration' if conn else 'rtt'))
        resolver, flow = _network(v.get('id.orig_h'), v.get('id.orig_p'),
                                  v.get('id.resp_h'), v.get('id.resp_p'), v.get('proto'))
        # Zeek UIDs are case-sensitive. They never cross observation domains.
        uid = str(v.get('uid') or '') if _id(v.get('uid')) else ''
        if conn:
            role = (CONN, resolver, _id(v.get('service')), _id(v.get('conn_state'))) if resolver else ()
            ok = int(v['conn_state'] == 'SF') if v.get('conn_state') else -1
            return Event(row, t, CONN, role, resolver, flow, (), False, uid, ok=ok)
        name = _id(v.get('query')).rstrip('.')
        kind = _id(v.get('qtype_name')) or str(v.get('qtype') or '')
        code = _id(v.get('rcode_name')) or str(v.get('rcode', ''))
        ok = int(code in ('noerror', '0') and not v.get('rejected')) if code else -1
        ordinary = int(kind in ('a', 'aaaa', 'ptr', '1', '28', '12')) if kind else -1
        role = (DNS, resolver, name, kind) if resolver and name and kind else ()
        return Event(row, t, DNS, role, resolver, flow, (), False, uid, name, ordinary, ok)
    if source == 'windows.ecar':
        v = loads(log)
        p = v.get('properties') or {}
        if (_id(v.get('object')), _id(v.get('action')), str(p.get('dst_port'))) != ('flow', 'connect', '53'):
            return
        t = _time(float(v.get('timestamp_ms') or 0) / 1000, 0)
        host, actor = _id(v.get('hostname')), _id(p.get('process_uuid'))
        resolver, flow = _network(p.get('src_ip'), p.get('src_port'), p.get('dst_ip'),
                                  p.get('dst_port'), p.get('protocol'))
        role = (ECAR, host, actor, resolver, _id(p.get('direction'))) if host and resolver else ()
        return Event(row, t, ECAR, role, resolver, flow, (), bool(actor and host))
    if source not in ('windows.security', 'windows.sysmon'):
        return
    event = _EVENT.search(log)
    if not event or event[1] not in (('5156',) if source == 'windows.security' else ('3', '22')):
        return
    get = dict(_FIELDS.findall(log)).get
    port = get('DestinationPort') or get('DestPort')
    if event[1] != '22' and port != '53':
        return
    clock, machine = CLOCK.search(log), _COMP.search(log)
    t, host = _xml_time(clock[1]) if clock else 0, _id(machine[1]) if machine else ''
    image = _id(get('Image') or get('Application'))
    guid = _id(get('ProcessGuid') or get('ProcessGUID'))
    proc = (host, guid) if host and guid.strip('{}-0') and source == 'windows.sysmon' else ()
    if event[1] == '22':
        name = _id(get('QueryName')).rstrip('.')
        role = (QUERY, host, image, name) if host and image and name else ()
        status = get('QueryStatus')
        ok = int(status == '0') if status else -1
        return Event(row, t, QUERY, role, (), (), proc, bool(host and image), name=name, ok=ok)
    resolver, flow = _network(get('SourceIp') or get('SourceAddress'), get('SourcePort'),
                              get('DestinationIp') or get('DestAddress'), port, get('Protocol'))
    kind = SYSMON if event[1] == '3' else SECURITY
    role = (kind, host, image, resolver, _id(get('Direction') or get('Initiated'))) if host and image and resolver else ()
    return Event(row, t, kind, role, resolver, flow, proc, bool(host and image))


class History:
    """Bounded by the prior hour for each key. Unknown results count as unverified."""
    __slots__ = ('times', 'positive')

    def __init__(self):
        self.times = deque()
        self.positive = 0

    def before(self, t):
        q = self.times
        while q and q[0][0] < t - HOUR:
            self.positive -= q.popleft()[1]
        if not q:
            return 0, 0, -1, -1
        return len(q), (q[-1][0] - q[0][0])/US, (t - q[-1][0])/US, self.positive/len(q)

    def add(self, t, ok):
        self.times.append((t, ok == 1))
        self.positive += int(ok == 1)


def _peers(e, recent):
    """At most one earlier event per source on the exact directed tuple.

    This is supporting context only. A reused tuple or conflicting Zeek UID
    cannot vote twice, and never transfers a verdict between original rows.
    """
    if not e.flow:
        return -1, -1, -1
    found = {}
    for kind, uid in recent:
        if kind == e.kind:
            continue
        if kind in found or (e.uid and uid and e.uid != uid):
            return 0, 1, 0
        found[kind] = uid
    ids = {uid for uid in found.values() if uid}
    if len(ids) > 1:
        return 0, 1, 0
    return int(bool(found)), 0, int(bool(e.uid and e.uid in ids))


def build(events):
    """Consume a one-pass (unfiltered row ordinal, source, log) stream."""
    rows = []
    for i, src, log in events:
        try:
            event = _parse(i, src, log)
        except (TypeError, ValueError, AttributeError, OverflowError, RecursionError):
            continue
        if event is not None:
            rows.append(event)
    rows.sort(key=lambda x: x.row)
    keys = np.fromiter((e.row for e in rows), dtype=np.int64, count=len(rows))
    if np.any(keys[1:] <= keys[:-1]):
        raise ValueError('duplicate DNS row')
    data = np.full((len(rows), len(COLS)), -1, dtype=np.float32)
    role_history = defaultdict(History)
    dns_history = defaultdict(History)
    flows = defaultdict(deque)
    recent = deque()
    processes = {}
    # Process observations with identical availability times in two phases.
    # A later raw position with an earlier availability time is genuine history.
    order = sorted(range(len(rows)), key=lambda i: rows[i].t)
    for t, batch in groupby(order, key=lambda i: rows[i].t):
        batch = list(batch)
        while recent and recent[0].t < t - JOIN:
            f = recent.popleft().flow
            flows[f].popleft()
            if not flows[f]:
                del flows[f]
        for i in batch:
            e = rows[i]
            query = e.kind in (DNS, QUERY)
            data[i, :10] = (t > 0, query, bool(e.role), e.ok, e.ordinary,
                            len(e.name) if e.name else -1, e.name.count('.')+1 if e.name else -1,
                            e.actor, bool(e.resolver), bool(e.flow))
            if not t:
                data[i, -1] = 0
                continue
            peer, ambiguous, linked = _peers(e, flows.get(e.flow, ()))
            opposite = QUERY if e.kind == SYSMON else SYSMON
            proc_peer = int(processes.get((e.proc, opposite), -JOIN) >= t - JOIN) if e.proc else -1
            n, span, gap, rate = role_history[e.role].before(t) if e.role else (-1,)*4
            dn, _, _, dr = dns_history[e.resolver].before(t) if e.resolver else (-1,)*4
            if not query and e.kind != CONN:
                rate = -1
            # No blanket port or name exception. This flag describes previous
            # observations, not a recommendation to withdraw a detection.
            if query:
                regular = e.ok == 1 and rate >= .95 and (e.kind == QUERY or e.ordinary == 1)
            else:
                regular = bool(e.flow and dn >= 8 and dr >= .95 and ambiguous == 0)
                if e.kind == CONN:
                    regular = regular and e.ok == 1 and rate >= .95 and e.role[2] == 'dns'
            stable = n >= 8 and span >= 60 and regular
            data[i, 10:] = (peer, ambiguous, linked, proc_peer, n, span, gap,
                             rate, dn, dr, stable)
        if t:
            for i in batch:
                e = rows[i]
                if e.role:
                    role_history[e.role].add(t, e.ok)
                if e.kind == DNS and e.resolver and e.name:
                    dns_history[e.resolver].add(t, e.ok)
                if e.flow:
                    flows[e.flow].append((e.kind, e.uid))
                    recent.append(e)
                if e.proc:
                    processes[e.proc, e.kind] = t
    return {'row': keys, **{'dns_ctx_' + k: data[:, j].copy() for j, k in enumerate(COLS)}}
