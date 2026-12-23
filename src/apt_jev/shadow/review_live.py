"""Bounded, score-only link index for a trusted inner-network review worker.

One instance per tenant + site + observation domain + model version. Call
apply() with a single as-of clock per candidate or an aligned array. The
same low-scoring target may be resubmitted at its later revision deadline.
The caller owns durable source checkpoints and supplies the independent
as-of history observations. 

Without a complete history provider the output is explicitly downgraded
to 'links_only' and no raw APT-Jev positive may be removed. This is a failure
mode for missing history and is never reported as a full APT-Jev Harness result.
"""
from bisect import bisect_left, insort
from heapq import heappop, heappush
import hashlib
import json
from pathlib import Path

import numpy as np

from apt_jev import links
from . import review

# Historical transfer witnesses may not be injected into the site profile.
HISTORY = review.COLUMNS.difference(
    {'transfer', 'transfer_wide', 'ordinal', 'stream', *review.SPARSE})
HISTORY = HISTORY.union({'audit', 'audit_wide', 'observed_us'})


def _clock(values, n):
    v = np.asarray(values)
    review.require(v.dtype.kind == 'i' and v.shape in ((), (n,)) and (v >= 0).all(),
                   'expected nonnegative integer microseconds')
    return np.broadcast_to(v, (n,))


def _site_bundle(domain, spec, hist, ids, source, cut):
    review.require(hist.keys() == HISTORY, 'incomplete or extraneous history input')
    review.require(np.array_equal(ids, hist['sid']) and np.array_equal(source, hist['source'])
                   and hist['observed_us'].shape == ids.shape
                   and np.all(_clock(hist['observed_us'], len(ids)) <= cut),
                   'scope identity or delayed observation')
    x = {k: v for k, v in hist.items() if k not in ('audit', 'audit_wide', 'observed_us')}
    for key in ('audit', 'audit_wide'):
        review.require(hist[key].dtype == bool and hist[key].shape == ids.shape, 'audit flags')
    review.require(not (hist['audit'] & ~hist['audit_wide']).any(), 'audit witness conflict')
    # These sparse positions only affect disconnected diagnostic outputs.
    # No linkage/series metadata are manufactured for a missing diagnostic.
    x.update(ordinal=np.arange(len(ids), dtype='i8'), stream=np.zeros(len(ids), 'i4'),
             pos=np.empty(0, 'i8'), anchor=np.empty(0, 'i8'), cl_forward=np.empty(0, bool),
             transfer=np.zeros(len(ids), bool), transfer_wide=np.zeros(len(ids), bool))
    review.check_observations(x)
    return review.Bundle(domain, domain, x, spec, '')


class ReviewWindow:
    """Raw-score witnesses survive file boundaries. Keep the index scoped.

    Event time bounds the five joins; the publication clock controls actual
    visibility. A watermark must only advance past fully finalized target
    event times. Reject stale work for replay instead of silently losing joins.
    """
    def __init__(self, domain, policy_path, policy_sha256):
        review.require(domain and isinstance(domain, str) and domain.strip(), 'scope missing')
        raw = Path(policy_path).read_bytes()
        review.require(hashlib.sha256(raw).hexdigest() == policy_sha256, 'policy digest')
        cfg = json.loads(raw)
        self.domain = domain
        self.spec = review.build_fusion(cfg['params'], cfg['rules'])
        self._rows = {}
        self._expiry = []
        self._seen = {}
        self._watermark = 0

    def advance(self, event_watermark_us):
        stamp = int(_clock(event_watermark_us, 1)[0])
        review.require(stamp >= self._watermark, 'watermark moved backwards')
        self._watermark = stamp
        while self._expiry and self._expiry[0][0] < stamp:
            _, sid, relation, row = heappop(self._expiry)
            rows = self._rows[relation]
            i = bisect_left(rows, row)
            review.require(i < len(rows) and rows[i] == row, 'index inconsistency')
            del rows[i]
            if not rows:
                del self._rows[relation]
            del self._seen[(relation, sid)]

    def _add(self, key, role, row):
        if role == links.UID_FILES | links.UID_CONN:
            self._add(key, links.UID_FILES, row)
            self._add(key, links.UID_CONN, row)
            return
        relation = (role, key)
        sid = row[1]
        old = self._seen.get((relation, sid))
        if old is not None:
            review.require(old == row, 'changed witness, rebuild from checkpoint')
            return
        self._seen[relation, sid] = row
        insort(self._rows.setdefault(relation, []), row)
        heappush(self._expiry, (row[0] + links._SPAN[role], sid, relation, row))

    def _find(self, key, role, ts, cutoff, target):
        rows = self._rows.get((role, key), ())
        end = bisect_left(rows, (ts,))
        lower = ts - links._SPAN[role]
        best = None
        for i in range(end - 1, -1, -1):
            row = rows[i]
            if row[0] < lower:
                break
            if row[2] > cutoff:
                continue
            if role != links.UID_WEAK:
                return row
            if row[3] + target >= links.BASE / 2 and (best is None or row[3] > best[3]):
                best = row
        return best

    def apply(self, domain, ids, states, p, score_visible_us, as_of_us, history=None):
        """Apply one admission batch. Accepted SIDs are immutable opaque bytes.

        Attach a trusted history mapping matching HISTORY, including non-lossy
        original order for upstream audit processing. Never pass a historical
        benchmark bundle here or fabricate unavailable features with zeros.
        """
        review.require(domain == self.domain, 'domain mismatch')
        ids, p = np.asarray(ids), np.asarray(p)
        n = len(ids)
        review.require(ids.ndim == 1 and ids.dtype == np.dtype('S40') and n
                       and len(np.unique(ids)) == n and not np.any(ids == b''), 'invalid SIDs')
        review.validate_inputs(ids, p, dict(sid=ids))
        pub = _clock(score_visible_us, n)
        cut = _clock(as_of_us, n)
        review.require(np.all(pub <= cut), 'unpublished target score')
        source = []

        def stream():
            for state in states:
                source.append(state['source'])
                yield state

        event = dict(ts=np.zeros(n, np.int64), entity=np.zeros(n, np.uint64))
        groups = links._collect(stream(), p, self.domain, event)
        source = np.asarray(source)
        bundle = None if history is None else _site_bundle(
            domain, self.spec, history, ids, source, cut)
        review.require(not np.any((event['ts'] != 0) & (event['ts'] < self._watermark)),
                       'stale input, restore earlier checkpoint')
        for group in groups:
            for key, t, role, i in group:
                if role > 0:
                    self._add(key, role, (t, bytes(ids[i]), int(pub[i]), float(p[i])))

        donors = np.full((n, 5), b'', dtype='S40')
        bits = np.zeros(n, np.uint8)
        selected = {}
        for group in groups:
            for key, t, role, i in group:
                if role >= 0:
                    continue
                flags = ((links.UID_CONN, links.UID_WEAK)
                         if role == -links.UID_CONN else (-role,))
                for flag in flags:
                    row = self._find(key, flag, t, int(cut[i]), p[i])
                    if row is None:
                        continue
                    column = flag.bit_length() - 1
                    if (i, flag) in selected and selected[i, flag] >= row:
                        continue
                    selected[i, flag] = row
                    bits[i] |= flag
                    donors[i, column] = row[1]

        if bundle is None:
            result = {'mode': 'links_only', 'base': p >= links.BASE,
                      'site': (p >= links.BASE) | (bits != 0)}
        else:
            result = review.decide(bundle, p, event['tags'], bits,
                                   history['audit'], history['audit_wide'])
            result['mode'] = 'site'
        result.update(ts=event['ts'], entity=event['entity'], bits=bits,
                      donor_ids=donors, source=source, sid=ids)
        return result
