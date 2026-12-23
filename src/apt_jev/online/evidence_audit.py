"""Incremental audit evidence, keyed by trusted streams and audit serials.

Native serial and forwarded receipt comparisons use separate banks. The query,
mirror and narrow service policies each keep their own maturity and vetoes. A
pending transaction can finish across calls but may not mutate an earlier output.
"""
from collections import OrderedDict

from apt_jev import audit_behavior as ab, audit_routine as ar, recurring_audit as ra
from apt_jev.audit_context import _parse, SOURCES
from apt_jev.audit_context_link import _bound
from apt_jev.audit_mirror import Bundle, routine
from tools import audit_evidence as evidence_review


def _bind(mapping, key, other, t):
    peer, count, last = mapping.get(key, (other, 0, 0))
    if peer != other:
        mapping[key] = None, 0, t
        return False
    if t <= last:
        return False
    mapping[key] = other, count + 1, t
    return count >= 3


def _flag(emit, name, positions):
    for pos in positions:
        emit(name, pos)


class Audit:
    def __init__(self):
        self.pending, self.history, self.clock = OrderedDict(), OrderedDict(), {}
        self.routine, self.routine_history = OrderedDict(), OrderedDict()
        self.mirror, self.receipts, self.seen = (OrderedDict() for _ in range(3))
        self.contacts, self.peers = {}, {}
        self.af = _Complete(False)
        self.narrow = _Complete(True)

    def _native(self, i, scope, serial, role, body, t, emit):
        key = scope, serial
        latest = self.clock[scope] = max(self.clock.get(scope, 0), t)
        tx = self.pending.get(key)
        success, actor = ab._call(body) if role == 1 else (-1, None)
        part = ab._part(role, body) if role in (2, 3, 4, 5) else None
        if key not in self.pending and role == 1 and actor and latest == t:
            self.pending[key] = ab._Transaction(i, i, (scope, actor), success)
            count, span = ab._prior(self.history, self.pending[key].keys[0], t)
            if count >= 8 and span >= 300:
                emit('weak', i)
        elif (tx and latest - t <= 2_000_000 and i - tx.row <= 64 and
              tx.append(i, role, part)):
            count, span = ab._prior(self.history, tx.keys[-1], t)
            if count >= 3 and span >= 60:
                emit('weak', i)
            if role == 5:
                if count >= 8 and span >= 300:
                    _flag(emit, 'strict_a', tx.positions)
                for prefix in tx.keys:
                    ab._commit(self.history, prefix, t)
                self.pending[key] = None
        else:
            self.pending[key] = None
        if len(self.pending) > 4096:
            self.pending.popitem(last=False)
        if key not in self.routine:
            subject = ar._subject(body) if role == 1 and t == latest else None
            self.routine[key] = (i, subject, [], [i]) if subject else None
            if len(self.routine) > 4096:
                self.routine.popitem(last=False)
            return
        tx = self.routine[key]
        if not tx:
            return
        start, subject, members, indices = tx
        n = len(members)
        expected = 2 if not n else 3 if n == 1 else 4 if n < subject[-1] + 2 else 5
        member = ar._member(role, body) if role == expected else None
        if (i - start > 64 or latest - t > 2_000_000 or not member
                or (role == 4 and member[0] != str(n - 2))):
            self.routine[key] = None
            return
        indices.append(i)
        if role != 5:
            members.append(member)
            return
        self.routine[key] = None
        wrapper = ar._finish(subject, members, member)
        if wrapper is not None:
            signature = scope, subject, tuple(members)
            count, seconds = ab._prior(self.routine_history, signature, t)
            ab._commit(self.routine_history, signature, t)
            confident = count >= 6 and seconds >= 300
            if confident or (not wrapper and count >= 3 and seconds >= 60):
                _flag(emit, 'routine_wide', indices)
            if confident:
                _flag(emit, 'routine_complete', indices)

    def _mirror(self, i, native, stream, host, serial, role, body, t, emit, fragment):
        key = (stream, serial) if native else ('forward', host)
        if not body or len(body) >= 1950:
            self.mirror.pop(key, None)
            return
        if role == 1:
            self.mirror[key] = Bundle(i, t, body, i)
            if len(self.mirror) > 4096:
                self.mirror.popitem(last=False)
            return
        tx = self.mirror.get(key)
        if not tx:
            return
        if not tx.add(i, t, role, body, i):
            self.mirror.pop(key)
            return
        if role != 5:
            return
        self.mirror.pop(key)
        sig = tx.receipt()
        if native:
            self.receipts[sig] = (stream, tx.t) if sig not in self.receipts else None
            if len(self.receipts) > 1_000_000:
                self.receipts.popitem(last=False)
            return
        witness = self.receipts.get(sig)
        if not witness or not 0 <= tx.t - witness[1] <= 2_000_000:
            return
        stream = witness[0]
        self.receipts[sig] = None
        _flag(emit, 'mirrored', (j for j in tx.pos if j in fragment))
        a = _bind(self.contacts, host, stream, t)
        b = _bind(self.peers, stream, host, t)
        detail = routine(tx) if a and b else None
        if not detail:
            return
        label = stream, host, detail
        last, first, n = self.seen.get(label, (0, t, 0))
        if t <= last:
            return
        if t - last > 3_600_000_000:
            first, n = t, 0
        if n >= 8 and last-first >= 300_000_000:
            _flag(emit, 'strict_a', tx.pos)
        self.seen[label] = t, first, n+1
        if len(self.seen) > 65536:
            self.seen.popitem(last=False)

    def apply(self, events, emit, watermark_us):
        fragments = set()
        for i, source, text, stream, admitted in events:
            item = _parse(source, text)
            if not item:
                continue
            role, body, t, host, boot, serial = item
            native = source == SOURCES[0]
            if (not t or t > watermark_us or (native and not (stream > 0 and serial))
                    or (not native and not host)):
                continue
            scope = source, stream, host, boot
            if native:
                self._native(i, scope, serial, role, body, t, emit)
            else:
                subject = ab._call(body)[1] if role == 1 else None
                part = ab._part(role, body) if role in (2, 4, 5) else None
                if subject or part:
                    key = scope, role, subject or part[-1]
                    n, span = ab._prior(self.history, key, t)
                    ab._commit(self.history, key, t)
                    if n >= 8 and span >= 300:
                        emit('weak', i)
                        if role != 1:
                            fragments.add(i)
            body = body.partition('\x1d')[0].strip()
            self._mirror(i, native, stream, host, serial, role, body, t, emit, fragments)
            scope = source, stream if native else 0, host, boot
            self.af.add(i, native, scope, serial, role, body, t, text, emit)
            if admitted:
                self.narrow.add(i, native, scope, serial, role, body, t, text, emit)


class _Complete:
    """Emit only validated package queries or APT-Jev Harness service probes. Never widen to a shell."""
    def __init__(self, narrow):
        self.narrow = narrow
        self.pending, self.receipts, self.history, self.family = (OrderedDict() for _ in range(4))
        self.peers, self.hosts, self.clock = {}, {}, {}

    def add(self, i, native, stream, serial, role, body, t, text, emit):
        key = stream, serial
        self.clock[stream] = max(self.clock.get(stream, 0), t)
        if not body or len(body) >= 1950 or t < self.clock[stream]:
            ra._put(self.pending, key, None, 4096)
            return
        if role == 1:
            dup = serial and key in self.pending
            ra._put(self.pending, key, None if dup else Bundle(i, t, body, i), 4096)
            return
        tx = self.pending.get(key)
        if not tx:
            if serial and not self.narrow:
                ra._put(self.pending, key, None, 4096)
            return
        prev = tx.parts[-1][0]
        capability = ((role == 8 and prev == 1 and 'BPRM_FCAPS' in text and evidence_review._unchanged(body))
                      or (prev == 8 and role == 2))
        if self.narrow and capability and 0 <= t - tx.t <= 2_000_000 and i - tx.start <= 64:
            tx.parts.append((role, body))
            tx.pos.append(i)
            return
        if not tx.add(i, t, role, body, i):
            self.pending[key] = None
            return
        if role != 5:
            return
        self.pending[key] = None
        digest = tx.receipt()
        if native:
            item = evidence_review._classify(tx) if self.narrow else ra._validate(tx)
            if not item:
                return
            if self.narrow:
                detail, pid, ppid, weak = item
                rank = evidence_review._observe(self.history, (stream, detail), pid, t)
                if detail[0][-2] == '/usr/lib/systemd/systemd-userwork':
                    rank = min(rank, evidence_review._observe(self.history, ('parent', stream, detail, ppid), pid, t))
                if weak:
                    rank = min(rank, 1)
            else:
                kind, detail, identity, pid, _ = item
                if kind != 'query':
                    return
                actor = stream, identity, detail[1]
                count, span = ra._observe(self.history, (actor, detail), t, pid)
                n, seconds = ra._observe(self.family, actor, t, pid)
                rank = 2 if count >= 2 and span >= 300 else int(count >= 1 and n >= 3 and seconds >= 1)
            ra._put(self.receipts, digest, None if digest in self.receipts else (stream, t, serial, rank))
        else:
            witness = self.receipts.get(digest)
            if not witness:
                return
            self.receipts[digest] = None
            host, boot = stream[2:]
            sensor, stamp, ref, rank = witness
            if not 0 <= t-stamp <= 2_000_000 or (serial and serial != ref):
                return
            if self.narrow and (tx.t < stamp or sensor[2] and sensor[2] != host
                                or boot and boot != sensor[3]):
                return
            bind = _bound if self.narrow else _bind
            a, b = bind(self.peers, sensor, host, t), bind(self.hosts, host, sensor, t)
            if not a or not b:
                return
        if rank:
            _flag(emit, 'audit_wide' if self.narrow else 'family', tx.pos)
        if rank == 2:
            _flag(emit, 'audit' if self.narrow else 'query', tx.pos)
