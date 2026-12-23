"""audit and process stream adapters. Keep the original JevHarness parsing and
same-time conflict rules. Only the per-domain mutable stores span calls.
"""
from array import array
from collections import Counter, OrderedDict
from itertools import groupby
from operator import attrgetter, index
import hashlib
import numpy as np

from .. import audit_context as audit, process_context as process
from ..process_context import (CREATE, STOP, FILE, REGISTRY, MODULE, HOUR, US,
                               _history, History)


class HostState:
    def __init__(self):
        self.transactions = OrderedDict()
        self.audit_history = OrderedDict()
        self.pool = {}
        self.instances = {}
        self.pids = {}
        self.closed = set()
        self.stats = {}
        self.watermark = 0


def audit_features(state, events):
    """Consume (raw row, source, log) once. No cross-source transaction joins.

    tx_prior counts earlier members of an explicitly scoped transaction, never
    future members. tx_subject indicates an earlier, unambiguous SYSCALL actor.
    strength describes the repetition of successful operations by a subject.
    """
    row = array('q')
    data = array('f')
    transactions, history = state.transactions, state.audit_history
    for i, source, log in events:
        if source not in audit.SOURCES:
            continue
        if row and i <= row[-1]:
            raise ValueError('audit requires increasing physical row IDs')
        row.append(i)
        obs = audit._parse(source, log)
        if obs is None:
            data.extend((0, -1, 0, 0, 0, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0))
            continue
        role, body, now, host, boot, serial = obs
        subject, success, changed, caution = audit._context(role, body)
        join = bool(host and boot and serial and now)
        prior_n = prior_subject = -1
        if join:
            key = (source, host, boot, serial)
            prev = transactions.get(key)
            if prev is None or now - prev[0] > 120_000_000:
                prev = (now, now, 0, 0, False)
            start, latest, count, has_actor, seen_call = prev
            if now < latest or has_actor < 0 or (role == 1 and seen_call):
                # Ambiguous or reused transaction. Do not inherit the old actor.
                transactions[key] = (start, max(now, latest), count, -1, seen_call)
                join = False
            else:
                prior_n, prior_subject = count, has_actor
                transactions[key] = (start, now, min(count + 1, 65535),
                                     int(has_actor or subject is not None), seen_call or role == 1)
            if role == 7:
                del transactions[key]
            elif len(transactions) > audit._TX_CAP:
                transactions.popitem(last=False)
        repeats = span = regular = -1
        strength = 0.
        if now and role in (1, 2, 3, 4, 5, 6) and body and len(body) < 1950:
            # A recording-level count of identical fragments is allowed even
            # without host identity. It must never vote for a strong join.
            payload = hashlib.blake2b(body.encode('utf-8', 'replace'), digest_size=16).digest()
            repeats, span, regular = audit._observe(history, (source, host, boot, role, payload), now)
            if host and subject and success == 1 and changed == 0 and not caution:
                n, seconds, cadence = audit._observe(history, (source, host, boot, role, subject), now)
                if n >= 8 and seconds >= 60 and cadence >= 4:
                    strength = 1. if n >= 32 and cadence >= 8 else .5
        data.extend((1, role, int(bool(host)), int(bool(serial)), int(join),
                     prior_n, prior_subject, int(subject is not None), success, changed,
                     caution, repeats, span, regular, strength))
    audit._context.cache_clear()
    matrix = np.frombuffer(data, dtype=np.float32).reshape(-1, len(audit._COLUMNS))
    return dict(row=np.frombuffer(row, dtype=np.int64),
                **{'audit_ctx_' + name: matrix[:, j] for j, name in enumerate(audit._COLUMNS)})


def process_features(state, events):
    """Return one finite numeric vector per retained event, indexed in raw order."""
    rows, pool = [], state.pool
    def intern(v):
        return pool.setdefault(v, len(pool) + 1) if v else 0

    for i, source, raw in events:
        if source not in process.SOURCES:
            continue
        try:
            e = process._parse(index(i), source, raw, intern)
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
            continue
        if e is not None:
            # Events outside a committed clock never inherit a later actor.
            rows.append(e if e.t > state.watermark else e._replace(t=0))
    del pool
    rows.sort(key=attrgetter('row'))
    keys = np.fromiter((e.row for e in rows), dtype=np.int64, count=len(rows))
    if len(keys) and (keys[0] < 0 or np.any(keys[1:] <= keys[:-1])):
        raise ValueError('invalid or duplicate process ordinal')
    output = np.zeros((len(rows), len(process._COLS)), dtype=np.float32)
    instances, pids, closed = state.instances, state.pids, state.closed
    stats = state.stats
    order = sorted(range(len(rows)), key=lambda i: rows[i].t)
    for t, group in groupby(order, key=lambda i: rows[i].t):
        state.watermark = max(t, state.watermark)
        updates, starts, stops = [], [], []
        for i in group:
            e = rows[i]
            active = bool(t and e.host)
            begin, stop = e.role == CREATE, e.role == STOP
            output[i, :12] = (active, bool(e.host), bool(e.guid), bool(e.pid), bool(e.image),
                              bool(e.user), bool(e.target), begin, stop, e.role == FILE,
                              e.role == REGISTRY, e.role == MODULE)
            output[i, 16:22] = -1
            if not active:
                continue

            gk, pk = (e.host, e.guid), (e.host, e.pid)
            born = instances.get(gk)
            running = pids.get(pk)
            parent = instances.get((e.host, e.parent))
            # A newer incarnation of the same PID or a stop vetoes the old join.
            clash = bool(e.guid and (gk in closed or (born and begin)
                         or (born and born.pid and e.pid and e.pid != born.pid)
                         or (born and born.image and e.image and e.image != born.image)
                         or (not begin and running and running.guid and running.guid != e.guid)))
            linked = bool(born and not begin and not clash and t - born.t <= 24 * HOUR)
            weak = bool(not clash and not begin and running and e.image and running.image == e.image
                        and t - running.t <= HOUR)
            parent_ok = bool(parent and e.parent != e.guid and t - parent.t <= 24 * HOUR)
            output[i, 12:17] = (linked, weak, parent_ok, clash, (t - born.t) / US if linked else -1)
            if not begin and e.guid and not clash:
                actor = ('a', gk, born.t if born else 0)
                prev = _history(stats, actor, t)
                output[i, 17] = prev.count if prev else 0
                updates.append(actor)
                if e.target and e.image and e.user and e.role in (FILE, REGISTRY, MODULE):
                    key = ('e', actor, e.kind, e.image, e.user, e.target, e.detail)
                    history = _history(stats, key, t)
                    output[i, 19] = 0
                    if history:
                        gap, span = (t - history.last) / US, (history.last - history.first) / US
                        repeated = history.count >= 8 and span >= 60 and gap <= 300
                        stable = bool(repeated and linked and weak and born.image == e.image
                                      and born.user and born.user == e.user)
                        output[i, 19:] = (history.count, gap, span, repeated, stable)
                    updates.append(key)
            if e.image:
                role = ('r', e.host, e.kind, e.image, e.user)
                prev = _history(stats, role, t)
                output[i, 18] = prev.count if prev else 0
                updates.append(role)
            if begin:
                starts.append(e)
            if stop:
                stops.append(e)
        # Apply lifecycle changes only after every co-timed row has been scored.
        for key in updates:
            if key in stats:
                stats[key].add(t)
            else:
                stats[key] = History(t)
        for e in stops:
            gk, pk = (e.host, e.guid), (e.host, e.pid)
            if e.guid:
                closed.add(gk)
                born = instances.pop(gk, None)
                if born and pids.get((e.host, born.pid)) is born:
                    del pids[e.host, born.pid]
            prior = pids.get(pk)
            if prior and (not e.guid or prior.guid == e.guid):
                del pids[pk]
                if prior.guid:
                    instances.pop((e.host, prior.guid), None)
                    closed.add((e.host, prior.guid))
        if starts:
            counts = Counter((e.host, e.pid) for e in starts if e.pid)
            duplicate = Counter((e.host, e.guid) for e in starts if e.guid)
            for e in starts:
                pk, gk = (e.host, e.pid), (e.host, e.guid)
                prior = pids.pop(pk, None)
                if prior and prior.guid:
                    instances.pop((e.host, prior.guid), None)
                    closed.add((e.host, prior.guid))
                if counts[pk] > 1 or duplicate[gk] > 1 or gk in instances or gk in closed:
                    if e.guid:
                        previous = instances.pop(gk, None)
                        if previous and pids.get((e.host, previous.pid)) is previous:
                            del pids[e.host, previous.pid]
                        closed.add(gk)
                    continue
                if e.guid:
                    instances[gk] = e
                if e.pid:
                    pids[pk] = e
    return {'row': keys, **{'process_ctx_' + name: output[:, n].copy() for n, name in enumerate(process._COLS)}}
