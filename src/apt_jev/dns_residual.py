"""Residual DNS evidence for one isolated recording, without labels or identifiers.

All recommendations are buffered (at most JOIN = 2 seconds). Strict denotes
stronger corroboration, not zero delay. Query-only packet visibility is ts,
responses use ts+rtt, connections ts+duration, Windows the event clock.
Only completed observations strictly before the transaction seed history.
An unanswered dual-stack retry is a separate candidate, never a good answer.
"""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from functools import lru_cache
from ipaddress import ip_address
import re

import numpy as np

from .dns_context import (SOURCES, US, JOIN, HOUR, CONN, DNS, ECAR, SECURITY,
                          SYSMON, loads, _time)
from .dns_transaction import _parse, _name

COLS = ('strict', 'wide', 'risk', 'dual', 'multiclient', 'service', 'negative', 'positive')
PAIR = US // 10
SYSTEM = '\\windows\\system32\\'


@lru_cache(8192)
def _internal(ip):
    try:
        a = ip_address(ip)
        return a.is_private and not (a.is_loopback or a.is_link_local or a.is_multicast
                                     or a.is_unspecified or a.is_reserved)
    except ValueError:
        return False


def _detail(e, x):
    """Validate request structure and response data before matching any peers."""
    if (not e.uid or x.get('qclass') != 1 or x.get('RD') is not True or
            x.get('TC') is not False or x.get('rejected') is not False or
            x.get('opcode', 0) != 0 or x.get('Z', 0) != 0):
        return
    q = {1: 'a', 28: 'aaaa', 12: 'ptr', 33: 'srv'}.get(x.get('qtype'))
    if not q or str(x.get('qtype_name', q)).lower() != q:
        return
    name = e.name
    if q == 'srv':
        name = str(x.get('query', '')).lower().removesuffix('.')
        if not re.fullmatch(r'_[a-z][a-z0-9-]{0,19}\._(?:tcp|udp)\.[a-z0-9_.-]+', name):
            return
    if not name or len(name) > 96 or max(map(len, name.split('.'))) > 24:
        return
    if 'rcode' not in x and 'rcode_name' not in x and 'rtt' not in x and not x.get('answers'):
        tid = x.get('trans_id')
        if (q in ('a', 'aaaa') and type(tid) is int and 0 <= tid < 65536 and
                x.get('AA') is False and x.get('RA') is False and
                2 <= name.count('.') <= 5 and len(name.partition('.')[0]) <= 8):
            return ('request', name, q, tid)
        return
    if x.get('RA') is not True or not e.t:
        return
    code = x.get('rcode'), x.get('rcode_name')
    if code == (3, 'NXDOMAIN') and not x.get('answers') and q in ('a', 'aaaa', 'ptr'):
        return ('negative', name, q, (), x.get('AA') is True)
    if code != (0, 'NOERROR'):
        return
    raw = x.get('answers')
    if not isinstance(raw, list) or not 1 <= len(raw) <= 16:
        return
    if q == 'srv':
        suffix = '.'.join(name.split('.')[-2:])
        if not _name(suffix) or x.get('AA') is not True:
            return
        for rr in raw:
            parts = rr.lower().split()
            if (len(parts) != 4 or not all(v.isdecimal() and int(v) <= 65535 for v in parts[:3])
                    or not int(parts[2]) or not _name(parts[3]).endswith('.' + suffix)):
                return
    elif not e.ok or not e.answers:
        return
    return ('service' if q == 'srv' else 'positive', name, q,
            tuple(sorted(v.lower() for v in raw)), x.get('AA') is True)


def _near(index, key, t, before, after):
    seq = index.get(key, ())
    a = bisect_left(seq, (t - before,))
    b = bisect_right(seq, (t + after, float('inf')))
    return [e for _, _, e in seq[a:b]] if b-a <= 32 else []


def _dual(pair, info):
    if len(pair) != 2 or pair[0].flow != pair[1].flow or pair[0].uid != pair[1].uid:
        return
    a, b = (info.get(e.row) for e in pair)
    if (a and b and a[0] == b[0] == 'request' and a[1] == b[1] and
            a[2] != b[2] and a[3] != b[3] and abs(pair[1].t - pair[0].t) <= PAIR):
        return a[1], tuple(sorted((a[2:], b[2:])))


def _timeout(e, uids, info):
    # A prior failed transaction requires two identical dual-stack attempts
    # with reused transaction IDs and a matching closed Zeek packet count.
    seq = _near(uids, e.uid, e.t, 12*US, PAIR)
    attempts = [r for r in seq if r.kind == DNS]
    if len(seq) != 5 or len(attempts) != 4 or attempts[0].flow != e.flow:
        return
    first = _dual(attempts[:2], info)
    if (first and first == _dual(attempts[2:], info) and
            2*US <= attempts[2].t-attempts[0].t <= 10*US and
            abs(attempts[-1].t-e.t) <= PAIR):
        return first[0]


def _witness(e, flows, uids, info):
    """One SF tuple plus both ECAR endpoints and a DNS server process."""
    peers = _near(flows, e.flow, e.t, JOIN, JOIN)
    roles = {(x.kind, x.direction): x for x in peers}
    if len(roles) != len(peers) or not all(x.ok for x in peers if x.kind != DNS):
        return
    d, c = roles.get((DNS, '')), roles.get((CONN, ''))
    data = d and info.get(d.row)
    if not data or data[0] == 'request' or not c or c.uid != d.uid:
        return
    if len(_near(uids, d.uid, e.t, JOIN, JOIN)) != 2:
        return
    client = roles.get((ECAR, 'out'))
    server = roles.get((ECAR, 'in'))
    dns = roles.get((SECURITY, 'in'))
    if not (client and server and dns and dns.actor.endswith(SYSTEM+'dns.exe')):
        return
    names = {x.direction: x.host.partition('.')[0] for x in (client, server)}
    if len(set(names.values())) != 2 or not all(names.values()):
        return
    for x in peers:
        if x.kind in (SECURITY, SYSMON):
            if names.get(x.direction) != x.host.partition('.')[0]:
                return
            if x is not dns and not (x.direction == 'out' and x.actor.endswith(SYSTEM+'svchost.exe')):
                return
    return d, data, min(x.t for x in peers), (SECURITY, 'out') in roles


def build(events):
    """Consume physically increasing row ordinals. Absent rows have no evidence."""
    rows, info, failed = [], {}, set()
    for i, src, log in events:
        try:
            e = _parse(i, src, log)
            if e is None or not e.flow:
                continue
            a, b, proto, port, target = e.flow
            if (proto != 'udp' or target != 53 or port < 1024 or a == b or
                    not (_internal(a) and _internal(b))):
                continue
            if e.kind == DNS:
                x = loads(log)
                data = _detail(e, x)
                if data:
                    info[i] = data
                if not e.t and 'rtt' not in x:
                    # Retain incomplete records to veto ambiguous packet joins.
                    e = e._replace(t=_time(x.get('ts'), 0))
            elif e.kind == CONN and not e.ok:
                x = loads(log)
                if (e.uid and x.get('service') == 'dns' and x.get('conn_state') == 'S0'
                        and x.get('orig_pkts') == 4 and x.get('resp_pkts') == 0):
                    failed.add(i)
            if e.t:
                rows.append(e)
        except (AttributeError, TypeError, ValueError, RecursionError, OverflowError):
            continue
    raw = np.fromiter((e.row for e in rows), np.int64, count=len(rows))
    if np.any(raw[1:] <= raw[:-1]):
        raise ValueError('non-increasing residual DNS rows')
    flows, uids = defaultdict(list), defaultdict(list)
    order = sorted(rows, key=lambda e: e.t)
    for e in order:
        flows[e.flow].append((e.t, e.row, e))
        if e.uid:
            uids[e.uid].append((e.t, e.row, e))
    failed_names, siblings, answers = defaultdict(list), defaultdict(list), defaultdict(list)
    for e in order:
        if e.row in failed:
            name = _timeout(e, uids, info)
            if name:
                item = (e.t + PAIR, e.row, e.uid, name)
                failed_names[e.flow[:3], name].append(item)
                siblings[e.flow[:3], name.partition('.')[2]].append(item)
        elif e.kind == DNS and e.row in info and info[e.row][0] != 'request':
            match = _witness(e, flows, uids, info)
            if match:
                d, data, _, _ = match
                answers[d.flow[1], data[1:3]].append((d.t + JOIN, d.row, d.flow[0], data))

    def prior(seq, t):
        end = bisect_left(seq, (t,))
        start = max(end-128, bisect_left(seq, (t-HOUR,)))
        return seq[start:end]

    values = np.zeros((len(rows), len(COLS)), dtype=np.float32)
    values[:, 2] = 1
    for i, e in enumerate(rows):
        if e.row in failed or (e.kind == DNS and info.get(e.row, ('',))[0] == 'request'):
            closing = e.row in failed
            if closing:
                name = _timeout(e, uids, info)
                t = e.t - 12*US
            else:
                pair = _near(flows, e.flow, e.t, PAIR, PAIR)
                packet = _dual([x for x in pair if x.kind == DNS], info)
                if not packet or len(_near(uids, e.uid, e.t, PAIR, PAIR)) != len(pair):
                    continue
                if any(x.kind != DNS and x.row not in failed for x in pair):
                    continue
                name, t = packet[0], min(x.t for x in pair) - 12*US
            if not name:
                continue
            past = prior(failed_names.get((e.flow[:3], name), ()), t)
            peers = prior(siblings.get((e.flow[:3], name.partition('.')[2]), ()), t)
            if (len({x[2] for x in past}) >= 3 and past[-1][0]-past[0][0] >= 60*US
                    and len({x[3] for x in peers}) >= 3 and all(x[2] != e.uid for x in past)):
                values[i] = (0, 1, 0, 1, 0, 0, 0, 0)
            continue
        match = _witness(e, flows, uids, info)
        if not match:
            continue
        d, data, t, outbound = match
        past = prior(answers[d.flow[1], data[1:3]], t)
        clients = {x[2] for x in past}
        if not (clients - {d.flow[0]}) or any(x[3] != data for x in past):
            continue
        kind = data[0]
        strict = (outbound and len(clients) >= 3 and len(past) >= 4 and
                  past[-1][0]-past[0][0] >= 30*US and data[-1])
        values[i] = (strict, 1, 0, 0, 1, kind == 'service', kind == 'negative', kind == 'positive')
    return {'row': raw, **{'rd_'+k: values[:, j].copy() for j, k in enumerate(COLS)}}
