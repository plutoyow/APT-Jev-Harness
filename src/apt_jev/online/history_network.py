"""Causal connection/DNS adapters for Zeek start-time watermarks.

A completed connection or DNS response only becomes a history witness once
its completion precedes the next observed start. This prevents lookahead
when the collector emits logs in start order instead of completion order.
"""
from collections import Counter, defaultdict, deque
from heapq import heappop, heappush
from itertools import count
from math import sqrt

import numpy as np

from .. import retries as conn
from .. import dns_context as dns

US = 1_000_000
ERRORS = (KeyError, TypeError, ValueError, AttributeError, OverflowError, RecursionError)


class EdgeWindow:
    """One directed service edge over the last five minutes."""
    __slots__ = ('points', 'failed', 'succeeded', 'changes', 'squared')

    def __init__(self):
        self.points = deque()
        self.failed = self.succeeded = self.changes = self.squared = 0

    def append(self, p):
        if self.points:
            previous = self.points[-1]
            self.changes += p[1:] != previous[1:]
            self.squared += (p[0] - previous[0]) ** 2
        self.points.append(p)
        self.failed += p[2] in (1, 2)
        self.succeeded += p[2] == 3

    def expire(self):
        p = self.points.popleft()
        self.failed -= p[2] in (1, 2)
        self.succeeded -= p[2] == 3
        if self.points:
            now = self.points[0]
            self.changes -= now[1:] != p[1:]
            self.squared -= (now[0] - p[0]) ** 2


def decrement(table, key):
    table[key] -= 1
    if not table[key]:
        del table[key]


class Connections:
    def __init__(self):
        self.hosts = {}
        self.apps = {}
        self.pending = []
        self.sequence = count()
        self.watermark = 0
        self.hour = deque()
        self.five = deque()
        self.minute = deque()
        self.last = {}
        self.n60 = Counter()
        self.n1 = Counter()
        self.windows = {}
        self.ports = Counter()
        self.targets = Counter()
        self.responder = Counter()

    def advance(self, start):
        while self.pending and self.pending[0][0] < start:
            t, _, key, app, st = heappop(self.pending)
            actor, dest, port = key
            point = (t, app, st)
            self.last[key] = point
            self.n60[key] += 1
            self.n1[key] += 1
            self.responder[dest, port] += 1
            if key not in self.windows:
                self.windows[key] = EdgeWindow()
                self.targets[actor, port] += 1
                self.ports[actor, dest] += 1
            self.windows[key].append(point)
            entry = (t, key)
            self.hour.append(entry)
            self.five.append(entry)
            self.minute.append(entry)
        while self.minute and self.minute[0][0] < start - 60 * US:
            decrement(self.n1, self.minute.popleft()[1])
        while self.five and self.five[0][0] < start - 300 * US:
            _, key = self.five.popleft()
            w = self.windows[key]
            w.expire()
            if not w.points:
                del self.windows[key]
                actor, dest, port = key
                decrement(self.targets, (actor, port))
                decrement(self.ports, (actor, dest))
        while self.hour and self.hour[0][0] < start - 3600 * US:
            _, key = self.hour.popleft()
            decrement(self.n60, key)
            decrement(self.responder, key[1:])
            if key not in self.n60:
                del self.last[key]

    def measure(self, start, end, actor, dest, port, app, st, missing):
        self.advance(start)
        key = (actor, dest, port)
        heappush(self.pending, (end, next(self.sequence), key, app, st))
        n1, n60 = self.n1[key], self.n60[key]
        w = self.windows.get(key)
        n5 = len(w.points) if w else 0
        targets, ports = self.targets[actor, port], self.ports[actor, dest]
        new_actor = not n60 and self.responder[dest, port] > 0
        fail, sf = st in (1, 2), st == 3
        last_t, last_app, last_status = self.last.get(key, (0, -1, -1))
        changed = bool(n60 and app != last_app)
        gap = (start - last_t) / US if n60 else -1
        span = cv = ff = sf_rate = -1
        persistent = stable = after_failure = False
        if n5:
            span = (last_t - w.points[0][0]) / US
            ff, sf_rate = w.failed / n5, w.succeeded / n5
            after_failure = sf and last_status in (1, 2)
            mean = span / max(1, n5 - 1)
            if n5 >= 3 and span > 0:
                cv = sqrt(max(0, w.squared / (US * US) / (n5 - 1) - mean ** 2)) / max(mean, 1e-6)
            persistent = (fail and n5 >= 8 and span >= 60 and n1 > 0 and w.failed == n5
                          and not w.changes and st == last_status and not changed
                          and targets == 1 and ports <= 8)
            stable = persistent and 0 <= cv <= 1 and gap <= max(5., mean * 8)
        return (1, missing, st == 1, fail, sf, n1, n5, n60, targets, ports,
                not n60, new_actor, not n60 and ports > 0, changed,
                ff, sf_rate, after_failure, gap, span, cv, persistent, stable)

    def build(self, events):
        rows, valid = [], []
        for i, _, raw in events:
            rows.append(i)
            try:
                item = conn._decode(raw, self.hosts, self.apps)
                start = round(float(conn.loads(raw)['ts']) * US)
                if start > self.watermark:
                    valid.append((start, len(rows) - 1, item))
            except ERRORS:
                continue
        out = np.full((len(rows), len(conn._FEATURES)), -1, 'f4')
        out[:, [0, -2, -1]] = 0
        valid.sort(key=lambda r: r[0])
        for start, ix, item in valid:
            out[ix] = self.measure(start, *item)
            self.watermark = start
        return dict(row=np.asarray(rows, dtype='i8'),
                    **{'conn_ctx_' + name: out[:, j] for j, name in enumerate(conn._FEATURES)})


class Queries:
    def __init__(self):
        self.role_history = defaultdict(dns.History)
        self.dns_history = defaultdict(dns.History)
        self.flows = defaultdict(deque)
        self.recent = deque()
        self.processes = {}
        self.pending = []
        self.sequence = count()
        self.watermark = 0

    def advance(self, start):
        while self.pending and self.pending[0][0] < start:
            t, _, e = heappop(self.pending)
            if e.role:
                self.role_history[e.role].add(t, e.ok)
            if e.kind == dns.DNS and e.resolver and e.name:
                self.dns_history[e.resolver].add(t, e.ok)
            if e.flow:
                self.flows[e.flow].append((e.kind, e.uid))
                self.recent.append(e)
            if e.proc:
                self.processes[e.proc, e.kind] = t
        while self.recent and self.recent[0].t < start - dns.JOIN:
            f = self.recent.popleft().flow
            self.flows[f].popleft()
            if not self.flows[f]:
                del self.flows[f]

    def build(self, events):
        observations = []
        for i, src, log in events:
            try:
                e = dns._parse(i, src, log)
                if e is None:
                    continue
                t = e.t
                if t and e.kind in (dns.DNS, dns.CONN):
                    t = min(t, round(float(dns.loads(log)['ts']) * US))
                observations.append((t if t > self.watermark else 0, e))
            except ERRORS:
                continue
        indices = np.asarray([e.row for _, e in observations], dtype='i8')
        data = np.full((len(observations), len(dns.COLS)), -1, 'f4')
        for i in sorted(range(len(observations)), key=lambda k: observations[k][0]):
            t, e = observations[i]
            query = e.kind in (dns.DNS, dns.QUERY)
            data[i, :10] = (t > 0, query, bool(e.role), e.ok, e.ordinary,
                            len(e.name) if e.name else -1, e.name.count('.')+1 if e.name else -1,
                            e.actor, bool(e.resolver), bool(e.flow))
            if not t:
                data[i, -1] = 0
                continue
            self.advance(t)
            peer, ambiguous, linked = dns._peers(e, self.flows.get(e.flow, ()))
            opposite = dns.QUERY if e.kind == dns.SYSMON else dns.SYSMON
            proc_peer = int(self.processes.get((e.proc, opposite), -dns.JOIN) >= t - dns.JOIN) if e.proc else -1
            n, span, gap, rate = self.role_history[e.role].before(t) if e.role else (-1,)*4
            dn, _, _, dr = self.dns_history[e.resolver].before(t) if e.resolver else (-1,)*4
            if not query and e.kind != dns.CONN:
                rate = -1
            if query:
                regular = e.ok == 1 and rate >= .95 and (e.kind == dns.QUERY or e.ordinary == 1)
            else:
                regular = bool(e.flow and dn >= 8 and dr >= .95 and ambiguous == 0)
                if e.kind == dns.CONN:
                    regular = regular and e.ok == 1 and rate >= .95 and e.role[2] == 'dns'
            stable = n >= 8 and span >= 60 and regular
            data[i, 10:] = (peer, ambiguous, linked, proc_peer, n, span, gap, rate, dn, dr, stable)
            heappush(self.pending, (e.t, next(self.sequence), e))
            self.watermark = t
        return dict(row=indices, **{'dns_ctx_' + name: data[:, j] for j, name in enumerate(dns.COLS)})

