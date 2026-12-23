"""Incremental DNS evidence. No name service calls or fixture inputs.

A decision is allowed only after the whole ambiguity window is closed. Tail
events can corroborate later rows after maturity but are never retrospectively
downgraded. History is strictly earlier than the first transaction participant.
"""
from bisect import bisect_left, insort
from collections import Counter, defaultdict
from functools import lru_cache
from heapq import heappush, heappop
import hashlib
import math

import numpy as np

from apt_jev import dns_transaction as d, dns_residual as rd
from apt_jev.dns_context import HOUR, US, JOIN, DNS, CONN, QUERY
from apt_jev.shadow.core import check
from tools.network_evidence import _rule
from .evidence_assets import CUTOFF, CONDITIONAL, frozen

NAMES = ['event_kind','a','aaaa','ptr','num_answers','name_len','levels','head_len',
         'longest','digits','dashes','unique_chars','head_entropy','has_actor','inbound',
         'time_gap_ms','multi_before','good_before','response_s','multi_host','unique_host']
COLUMNS = NAMES + ['d4_' + k + suffix for suffix in ('', '_2s') for k in d.COLS]
MISSING = (0, 0, 0)
INVALID = (AttributeError, TypeError, ValueError, RecursionError, OverflowError)


# The BLAKE2 personalization is part of the reference index format.
DNS_INDEX_DOMAIN = b'apt-h4-census-v1'


@lru_cache(8192)
def key_of(parts):
    return hashlib.blake2b(repr(parts).encode(), digest_size=16,
                           person=DNS_INDEX_DOMAIN).hexdigest().encode('ascii')


@lru_cache(8192)
def name_stats(name):
    labels = name.split('.')
    first = labels[0]
    entropy = -sum(z/len(first)*math.log2(z/len(first)) for z in Counter(first).values())
    return [len(name), len(labels), len(first), max(map(len, labels)),
            sum(c.isdigit() for c in name), name.count('-'), len(set(name)), entropy]


def _prior(series, t):
    end = bisect_left(series, (t,))
    return series[max(end - 128, bisect_left(series, (t-HOUR,))):end]


def _features(rec, e, q):
    t = min(e.t, q.t)
    hist = rec.names[q.name]
    lo, hi = d._slice(hist, t-HOUR, t-1)
    before = [rec.rows[i] for _, i in hist[max(lo,hi-64):hi] if rec.rows[i].qtype == q.qtype]
    clients = {v.flow[0] for v in before if v.flow}
    gap = (t-before[-1].t)/US if before else -1
    return [e.kind, q.qtype=='a', q.qtype=='aaaa', q.qtype=='ptr', len(q.answers),
            *name_stats(q.name), bool(e.actor), e.direction=='in', abs(q.t-e.t)/1000,
            len(before), sum(x.ok for x in before), gap, len(clients), q.flow[0] not in clients,
            *rec.evaluate(e, *rec.link(e, False)), *rec.evaluate(e, q, 0)]


class Network:
    def __init__(self):
        self.bank, self.model = frozen()
        check(self.model.feature_name() == COLUMNS, 'DNS schema mismatch')
        self.rec = d.Recording([])
        self.rec.rows = {}
        self.flows, self.uids = defaultdict(list), defaultdict(list)
        self.info, self.failed = {}, set()
        self.siblings, self.failed_names, self.answers = (defaultdict(list) for _ in range(3))
        self.waiting, self.close, self.expire = [], [], []
        self.sweep = 0
        self.tails = self.invalid = self.late = 0

    def _index(self, e, detail, failed):
        rec = self.rec
        rec.rows[e.row] = e
        pair = e.t, e.row
        if e.flow:
            insort(rec.flows[e.flow], pair)
        if e.uid:
            insort(rec.uids[e.uid], pair)
        if e.kind == DNS and e.name:
            key = d._key(e)
            insort(rec.names[e.name], pair)
            insort(rec.history[key], pair)
            if e.ok:
                insort(rec.success[key], pair)
                insort(rec.answers[key, e.answers], pair)
        if e.flow:
            a, b, proto, port, target = e.flow
            if (proto == 'udp' and target == 53 and port >= 1024 and a != b and
                    rd._internal(a) and rd._internal(b)):
                item = e.t, e.row, e
                insort(self.flows[e.flow], item)
                if e.uid:
                    insort(self.uids[e.uid], item)
                if detail:
                    self.info[e.row] = detail
                if failed:
                    self.failed.add(e.row)
        heappush(self.close, (e.t+JOIN, e.row))
        ttl = HOUR + 20*US if e.kind == DNS and e.name else 20*US
        heappush(self.expire, (e.t+ttl, e.row))

    def _prune(self, now):
        rec = self.rec
        while self.expire and self.expire[0][0] < now:
            _, row = heappop(self.expire)
            self.info.pop(row, None)
            self.failed.discard(row)
            del rec.rows[row]
        # Drop whole prefixes once per sweep rather than shifting a hot key's list per event.
        if self.sweep > now:
            return
        self.sweep = now + 30*US
        for index in (rec.flows,rec.uids,self.flows,self.uids,rec.names,rec.history,
                      rec.success,rec.answers,rec.actors,self.siblings,self.failed_names,self.answers):
            cutoff = now - (20*US if index is rec.flows or index is rec.uids or
                           index is self.flows or index is self.uids else HOUR + 20*US)
            for key in list(index):
                series = index[key]
                end = bisect_left(series, (cutoff,))
                if end == len(series):
                    del index[key]
                elif end:
                    del series[:end]

    def _mature(self, e):
        if e.host:
            q, _ = self.rec.link(e, True)
            if q is not None:
                insort(self.rec.actors[d._actor(e, q)], (e.t + JOIN, e.row))
        if e.row in self.failed:
            name = rd._timeout(e, self.uids, self.info)
            if name:
                item = e.t+rd.PAIR, e.row, e.uid, name
                insort(self.failed_names[e.flow[:3], name], item)
                insort(self.siblings[e.flow[:3], name.partition('.')[2]], item)
        elif e.kind == DNS and e.row in self.info:
            linked = rd._witness(e, self.flows, self.uids, self.info)
            if linked:
                q, data, _, _ = linked
                insort(self.answers[q.flow[1], data[1:3]], (q.t+JOIN, q.row, q.flow[0], data))

    def _timeout(self, e):
        if e.row in self.failed:
            name = rd._timeout(e, self.uids, self.info)
            t = e.t - 12*US
        else:
            pair = rd._near(self.flows, e.flow, e.t, rd.PAIR, rd.PAIR)
            packet = rd._dual([r for r in pair if r.kind == DNS], self.info)
            if not packet or len(rd._near(self.uids,e.uid,e.t,rd.PAIR,rd.PAIR)) != len(pair):
                return False
            if any(x.kind != DNS and x.row not in self.failed for x in pair):
                return False
            name, t = packet[0], min(x.t for x in pair) - 12*US
        if not name:
            return False
        past = _prior(self.failed_names.get((e.flow[:3], name), ()), t)
        peers = _prior(self.siblings.get((e.flow[:3], name.partition('.')[2]), ()), t)
        return (len({x[2] for x in past}) >= 3 and past[-1][0]-past[0][0] >= 60*US
                and len({x[3] for x in peers}) >= 3 and all(x[2] != e.uid for x in past))

    def _residual(self, e, match, dense, emit):
        if not e.flow or e.flow not in self.flows:
            return False
        if e.row in self.failed or self.info.get(e.row, ('',))[0] == 'request':
            if self._timeout(e):
                emit('timeout', e.row)
            return False
        link = rd._witness(e, self.flows, self.uids, self.info)
        if not link:
            return False
        q, data, t, outbound = link
        past = _prior(self.answers.get((q.flow[1], data[1:3]), ()), t)
        clients = {x[2] for x in past}
        if not (clients - {q.flow[0]}) or any(x[3] != data for x in past):
            return False
        if data[0] == 'service':
            emit('authoritative', e.row)
            n, pos, groups = self.bank['srv_reference'].get(key_of(data), MISSING)
            if n >= 20 and pos == 0 and groups >= 3:
                emit('known', e.row)
        if match:
            emit('repeated', e.row)
        if dense:
            emit('consensus', e.row)
            if (outbound and len(clients) >= 3 and len(past) >= 4 and
                    past[-1][0]-past[0][0] >= 30*US and data[-1]):
                emit('witness', e.row)
        return data[0] == 'positive'

    def apply(self, events, emit, watermark_us, previous_us):
        targets = []
        for i, source, log, admitted in events:
            try:
                e = d._parse(i, source, log)
                if e is None or not (e.flow or e.kind in (DNS, QUERY)):
                    continue
                detail, failed = None, False
                if e.kind == DNS:
                    body = d.loads(log)
                    detail = rd._detail(e, body)
                    if not e.t and 'rtt' not in body:
                        e = e._replace(t=rd._time(body.get('ts'), 0), ok=False)
                elif e.kind == CONN and not e.ok:
                    body = d.loads(log)
                    failed = (e.uid and body.get('service') == 'dns' and body.get('conn_state') == 'S0'
                              and body.get('orig_pkts') == 4 and body.get('resp_pkts') == 0)
            except INVALID:
                self.invalid += 1
                continue
            if not e.t:
                continue
            if e.t <= previous_us:
                self.late += 1
                continue
            if e.t > watermark_us:
                # A record timestamped at its start may have a later response/duration.
                heappush(self.waiting, (e.t, i, e, detail, failed))
            else:
                self._index(e, detail, failed)
            if admitted and e.t+JOIN <= watermark_us:
                targets.append(e)
            elif admitted:
                self.tails += 1

        while self.waiting and self.waiting[0][0] <= watermark_us:
            self._index(*heappop(self.waiting)[2:])
        while self.close and self.close[0][0] <= watermark_us:
            self._mature(self.rec.rows[heappop(self.close)[1]])

        pos, values, dense_flags, endpoints = [], [], [], []
        for e in targets:
            q, amb = self.rec.link(e, True)
            if q is None or amb:
                self._residual(e, False, False, emit)
                continue
            n, p, g = self.bank['name'].get(key_of((q.name, q.qtype)), MISSING)
            a, r, h = self.bank['answer'].get(key_of((q.name, q.qtype, q.answers)), MISSING)
            if p or r:
                continue
            match = n >= 20 and g >= 3 and a >= 2 and h >= 2
            dense = n >= 100 and a >= 20 and g >= 5 and h >= 5
            endpoint = self._residual(e, match, dense, emit)
            if match:
                values.append(_features(self.rec, e, q))
                pos.append(e.row)
                dense_flags.append(dense)
                endpoints.append(endpoint)
        if pos:
            x = np.asarray(values, dtype='f4')
            risk = self.model.predict(x, num_threads=1)
            check(np.all(np.isfinite(risk) & (risk >= 0) & (risk <= 1)), 'bad DNS risk')
            strict, wide = _rule(x, COLUMNS, np.array(dense_flags), np.array(endpoints))
            for key, flags in (('dns', strict), ('dns_wide', wide), ('strict_d', risk<CUTOFF),
                               ('dns_cond', risk<CONDITIONAL), ('dns_half', risk<CONDITIONAL/2)):
                for j in np.flatnonzero(flags):
                    emit(key, pos[j])
        self._prune(watermark_us)
