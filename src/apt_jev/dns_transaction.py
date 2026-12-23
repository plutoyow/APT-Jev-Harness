"""Per-recording DNS transaction evidence. No case, verdict or identity outputs.

Strict columns use only the current record and observations available strictly
before it. *_2s re-evaluates the join through t + 2 s inclusive. In both modes
history ends strictly before the earlier of the target and DNS response.
A delayed observation can corroborate the transaction, never seed its history.
"""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from functools import lru_cache
from ipaddress import ip_address
import re
from typing import NamedTuple

import numpy as np

from .dns_context import (CLOCK, CONN, DNS, ECAR, SECURITY, SYSMON, QUERY,
                          SOURCES, US, HOUR, JOIN, loads, _id, _network,
                          _time, _xml_time)
from .parse_event import _COMP, _EVENT, _FIELDS

COLS = ('link', 'ambiguous', 'prior', 'span', 'answer_prior', 'actor_prior',
        'repeat', 'stable')
DIRECTION = {'%%14593': 'out', 'outbound': 'out', 'true': 'out',
             '%%14592': 'in', 'inbound': 'in', 'false': 'in'}
TYPES = {'a': 'a', '1': 'a', 'aaaa': 'aaaa', '28': 'aaaa', 'ptr': 'ptr', '12': 'ptr'}
LABEL = re.compile(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')


class Event(NamedTuple):
    row: int
    t: int
    kind: int
    flow: tuple
    ok: bool
    uid: str = ''
    name: str = ''
    qtype: str = ''
    answers: tuple = ()
    host: str = ''
    direction: str = ''
    actor: str = ''


@lru_cache(32768)
def _name(raw):
    name = _id(raw).removesuffix('.')
    if len(name) <= 253 and all(LABEL.fullmatch(s) for s in name.split('.')):
        return name
    return ''


@lru_cache(32768)
def _answer(value):
    value = value.strip().lower()
    try:
        address = ip_address(value)
        return ('a' if address.version == 4 else 'aaaa', str(address))
    except ValueError:
        return ('ptr', _name(value))


def _parse(row, source, log):
    if source in ('zeek.dns', 'zeek.conn'):
        d = loads(log)
        _, flow = _network(d.get('id.orig_h'), d.get('id.orig_p'), d.get('id.resp_h'),
                           d.get('id.resp_p'), d.get('proto'))
        uid = d.get('uid')
        uid = uid if isinstance(uid, str) and _id(uid) else ''
        if source == 'zeek.conn':
            t = _time(d.get('ts'), d.get('duration'))
            ok = _id(d.get('service')) == 'dns' and d.get('conn_state') == 'SF'
            return Event(row, t, CONN, flow, ok, uid)
        t = _time(d.get('ts'), d.get('rtt'))
        name = _name(d.get('query'))
        kind = TYPES.get(_id(d.get('qtype_name') or d.get('qtype')), '')
        if 'qtype' in d and TYPES.get(str(d['qtype'])) != kind:
            kind = ''
        ok = (str(d.get('rcode', '0')) == '0' and
              str(d.get('rcode_name', 'NOERROR')).lower() == 'noerror' and
              ('rcode_name' in d or 'rcode' in d) and not d.get('rejected') and not d.get('TC'))
        raw = d.get('answers')
        answers = tuple(sorted({v for k, v in map(_answer, raw) if v and k == kind})) if isinstance(raw, list) else ()
        return Event(row, t, DNS, flow, bool(ok and answers and name and uid and flow),
                     uid, name, kind, answers)
    if source == 'windows.ecar':
        d = loads(log)
        if _id(d.get('object')) != 'flow' or _id(d.get('action')) != 'connect':
            return
        p = d.get('properties') or {}
        _, flow = _network(p.get('src_ip'), p.get('src_port'), p.get('dst_ip'),
                           p.get('dst_port'), p.get('protocol'))
        t = _time(float(d.get('timestamp_ms') or 0) / 1000, 0)
        direction = DIRECTION.get(_id(p.get('direction')), '')
        host, actor = _id(d.get('hostname')), _id(p.get('process_uuid'))
        return Event(row, t, ECAR, flow, bool(host and direction), host=host,
                     direction=direction, actor=actor)
    if source not in ('windows.security', 'windows.sysmon'):
        return
    eid = _EVENT.search(log)
    if not eid or eid[1] not in (('5156',) if source == 'windows.security' else ('3', '22')):
        return
    get = dict(_FIELDS.findall(log)).get
    machine, clock = _COMP.search(log), CLOCK.search(log)
    host = _id(machine[1]) if machine else ''
    t = _xml_time(clock[1]) if clock else 0
    actor = _id(get('Application') if eid[1] == '5156' else get('Image'))
    if eid[1] == '22':
        name = _name(get('QueryName'))
        answers = tuple(_answer(_id(x)) for x in (get('QueryResults') or '').split(';') if _id(x))
        ok = bool(host and actor and name and answers and get('QueryStatus') == '0')
        return Event(row, t, QUERY, (), ok, name=name, answers=answers, host=host,
                     direction='out', actor=actor)
    _, flow = _network(get('SourceIp') or get('SourceAddress'), get('SourcePort'),
                       get('DestinationIp') or get('DestAddress'), get('DestinationPort') or
                       get('DestPort'), get('Protocol'))
    direction = DIRECTION.get(_id(get('Direction') or get('Initiated')), '')
    kind = SECURITY if eid[1] == '5156' else SYSMON
    return Event(row, t, kind, flow, bool(host and actor and direction), host=host,
                 direction=direction, actor=actor)


def _slice(series, start, end):
    """Series consists of (visibility time, row index) pairs."""
    return bisect_left(series, (start,)), bisect_right(series, (end, float('inf')))


def _key(d):
    # Exclude only the ephemeral client port.
    return d.flow[:3] + d.flow[4:] + (d.name, d.qtype)


def _actor(e, d):
    return (e.kind, e.host, e.direction, e.actor, _key(d))


class Recording:
    def __init__(self, rows):
        self.rows = rows
        self.flows = defaultdict(list)
        self.names = defaultdict(list)
        self.uids = defaultdict(list)
        self.history = defaultdict(list)
        self.success = defaultdict(list)
        self.answers = defaultdict(list)
        self.actors = defaultdict(list)
        for i in sorted(range(len(rows)), key=lambda i: rows[i].t):
            e = rows[i]
            if not e.t:
                continue
            pair = (e.t, i)
            if e.flow:
                self.flows[e.flow].append(pair)
            if e.uid:
                self.uids[e.uid].append(pair)
            if e.kind == DNS and e.name:
                self.names[e.name].append(pair)
                key = _key(e)
                self.history[key].append(pair)
                if e.ok:
                    self.success[key].append(pair)
                    self.answers[key, e.answers].append(pair)

    def _near(self, series, e, end):
        start, stop = _slice(series, e.t - JOIN, end)
        # Overloads cannot establish uniqueness. Never truncate to a winner.
        if stop - start > 32:
            return None
        return [self.rows[i] for _, i in series[start:stop]]

    def link(self, e, delayed):
        """Return one confirmed DNS observation or abstain on collisions."""
        end = e.t + JOIN if delayed else e.t - 1
        if not e.t or not e.ok:
            return None, 0
        if e.kind == QUERY:
            by_name = self._near(self.names.get(e.name, ()), e, end)
            if by_name is None or len(by_name) > 1:
                return None, 1
            if not by_name:
                return None, 0
            flow = by_name[0].flow
        else:
            flow = e.flow
        if not flow:
            return None, 0
        near = self._near(self.flows.get(flow, ()), e, end)
        if near is None:
            return None, 1
        if not delayed and e.kind != QUERY:
            near.append(e)
        dns = [x for x in near if x.kind == DNS]
        if len(dns) != 1:
            return None, int(len(dns) > 1)
        d = dns[0]
        if not d.ok:
            return None, 0
        uid_rows = self._near(self.uids[d.uid], e, end)
        if uid_rows is None or any(x.flow != flow for x in uid_rows):
            return None, 1
        # Inbound and outbound endpoint observations are distinct witnesses.
        roles = set()
        for x in near:
            role = (x.kind, x.direction)
            if role in roles or (x.kind == CONN and (x.uid != d.uid or not x.ok)):
                return None, 1
            roles.add(role)
        if e.kind == QUERY:
            # QueryName has no socket. Require a client observation on this
            # exact tuple from the same computer and matching typed results.
            if not any(x.ok and x.host == e.host and x.direction == 'out' and
                       x.kind in (SECURITY, SYSMON) for x in near):
                return None, 0
            if not all((d.qtype, v) in e.answers for v in d.answers):
                return None, 0
        return d, 0

    def evaluate(self, e, d, ambiguous):
        if d is None:
            return 0, ambiguous, -1, -1, -1, -1, 0, 0
        t = min(e.t, d.t)
        key = _key(d)
        history = self.success[key]
        lo, hi = _slice(history, t - HOUR, t - 1)
        n = hi - lo
        span = (history[hi-1][0] - history[lo][0]) / US if n else 0
        def count(series):
            a, b = _slice(series, t - HOUR, t - 1)
            return b - a
        total = count(self.history[key])
        exact = count(self.answers[key, d.answers])
        actor = count(self.actors.get(_actor(e, d), ())) if e.host else -1
        # Repeated name, type, answer and resolver are necessary. Endpoint
        # rows additionally need an earlier corroborated transaction.
        repeat = (n >= 3 and span >= 10 and exact >= 1 and n == total and
                  (not e.host or actor >= 1))
        stable = (repeat and n >= 8 and span >= 60 and exact >= 3 and
                  (not e.host or actor >= 3))
        return 1, 0, n, span, exact, actor, repeat, stable


def build(events):
    """Consume a single isolated recording, in physical row order."""
    rows = []
    for row, source, log in events:
        try:
            e = _parse(row, source, log)
        except (TypeError, ValueError, AttributeError, OverflowError, RecursionError):
            continue
        if e is not None and (e.flow or e.kind in (DNS, QUERY)):
            rows.append(e)
    keys = np.fromiter((e.row for e in rows), dtype=np.int64, count=len(rows))
    if np.any(keys[1:] <= keys[:-1]):
        raise ValueError('non-increasing DNS transaction rows')
    rec = Recording(rows)
    data = np.empty((2, len(rows), len(COLS)), dtype=np.float32)
    later = [rec.link(e, True) for e in rows]
    # Actor history is committed only when the entire ambiguity window has
    # closed. Sorting physical rows is never a substitute for this watermark.
    for i, (d, _) in enumerate(later):
        e = rows[i]
        if d is not None and e.host:
            rec.actors[_actor(e, d)].append((e.t + JOIN, i))
    for series in rec.actors.values():
        series.sort()
    for i, e in enumerate(rows):
        data[0, i] = rec.evaluate(e, *rec.link(e, False))
        data[1, i] = rec.evaluate(e, *later[i])
    return {'row': keys, **{'d4_' + name + suffix: data[k, :, j].copy()
                            for k, suffix in enumerate(('', '_2s'))
                            for j, name in enumerate(COLS)}}
