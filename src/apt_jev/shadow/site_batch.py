"""One admitted microbatch -> local JevHarness -> durable file handoff.

The caller supplies a single trusted ReviewWindow per observation domain,
immutable SIDs and a stable intake batch ID. Raw is the already redacted,
unshortened text. One writer owns a window. Restore source/checkpoint order
before accepting new batches after a restart; the output files alone are
not the donor state. Only a complete, aligned history input enables APT-Jev Harness.
"""
from collections import defaultdict
import hashlib
from pathlib import Path
import re

import numpy as np
import orjson

from . import core, delivery, review_live
from .normalizer import shorten

LINKS = ('uid_files', 'uid_conn', 'flow_ecar', 'guid_stop', 'http_conn_sum')


def _put(h, value):
    h.update(len(value).to_bytes(8, 'little'))
    h.update(value)


def _column(h, array):
    a = np.ascontiguousarray(array)
    core.check(a.dtype.kind in 'biufSU', 'unsupported column type')
    _put(h, orjson.dumps([a.dtype.str, a.shape]))
    _put(h, memoryview(a).cast('B') if a.size else b'')


def publish_batch(window, batch_id, ids, states, raw, p, score_visible_us, as_of_us,
                  history=None, *, root=None, streams=None, reason=None, txt=False,
                  revision=1, provider=None, release='APT-Jev', raw_count=None):
    """Publish one final batch, returning decisions plus folder and manifest.

    provider(scope, ids, states, as_of_us) must return an independent
    review_live.HISTORY mapping at those cutoffs, or None to fail open to
    APT-Jev+links. Callers can alternatively supply the mapping as history.
    Donor IDs refer to stable physical records in this scope, even when
    witnesses are in earlier batches or were not exported as final hits.
    """
    scope = window.domain
    core.check(all(re.fullmatch(r'[\w.-]{1,180}', part) and part not in ('.', '..')
                   for part in scope.split('/')), 'invalid trusted scope')
    core.check(isinstance(batch_id, str) and re.fullmatch(r'[a-zA-Z0-9_-]{1,120}', batch_id)
               and type(revision) is int and revision >= 1, 'invalid batch identity')
    core.check(type(release) is str and bool(release) and type(txt) is bool, 'release configuration')
    core.check(provider is None or history is None, 'multiple history inputs')
    root = Path(root) if root is not None else core.WORK/'site'
    folder = root/scope/batch_id/('r'+str(revision))
    core.check(folder.resolve().is_relative_to(core.ROOT), 'outside run directory')
    ids, p = np.asarray(ids), np.asarray(p)
    n = len(ids)
    states, raw = list(states), list(raw)
    core.check(ids.shape == p.shape == (n,) and ids.dtype == np.dtype('S40')
               and len(states) == len(raw) == n, 'unaligned batch')
    core.check(p.dtype == np.float64 and np.all(np.isfinite(p) & (p >= 0) & (p <= 1)),
               'invalid APT-Jev probability')
    total = n if raw_count is None else int(raw_count)
    core.check(total >= n and (raw_count is None or total == raw_count), 'raw census')
    visible = review_live._clock(score_visible_us, n)
    cut = review_live._clock(as_of_us, n)
    streams = np.zeros(n, 'i8') if streams is None else np.asarray(streams)
    gate = np.zeros(n, 'u1') if reason is None else np.asarray(reason)
    core.check(streams.shape == gate.shape == ids.shape and gate.dtype.kind in 'ui'
               and streams.dtype.kind in 'ui', 'invalid stream or gate layout')
    names = [i.decode('ascii') for i in ids]
    core.check(all(re.fullmatch(r'[!-~]{1,40}', name) for name in names)
               and len(set(names)) == n, 'invalid SID')
    h = hashlib.sha256()
    for a in (ids, p, visible, cut, streams, gate):
        _column(h, a)
    for state, body in zip(states, raw):
        core.check(isinstance(body, str) and body and state['log'] == shorten(body),
                   'raw text differs from scored representation')
        _put(h, body.encode('utf-8'))
        _put(h, orjson.dumps(state, option=orjson.OPT_SORT_KEYS))
    if provider is not None:
        history = provider(scope, ids, states, cut)
    if history is not None:
        core.check(history.keys() == review_live.HISTORY, 'incomplete site history')
        for key in sorted(history):
            _put(h, key.encode())
            _column(h, history[key])
    mode = 'links_only' if history is None else 'site'
    version = dict(model=release, review='correlation_v1' if mode == 'site' else 'links_only',
                   policy_sha256=hashlib.sha256(orjson.dumps(
                       window.spec, option=orjson.OPT_SORT_KEYS)).hexdigest())
    meta = dict(schema='apt.manifest.v1', scope=scope, batch_id=batch_id, revision=revision,
                version=version, mode=mode, review_applied=mode == 'site', text_view=txt,
                basis='admitted_only' if raw_count is None else 'raw_window',
                input_sha256=h.hexdigest(), raw_count=total, time_basis='microseconds',
                min_as_of_us=int(cut.min()) if n else None, max_as_of_us=int(cut.max()) if n else None)
    key = hashlib.sha256(str(folder.resolve()).encode()).hexdigest()
    with core.locked('site-batch-'+key):
        ready = folder/'manifest.ready.json'
        if ready.exists():
            m = core.read(ready)
            core.check(all(m.get(k) == v for k, v in meta.items()), 'batch replay drift')
            delivery.verify(folder, m)
        if n:
            result = window.apply(scope, ids, states, p, visible, cut, history)
        else:
            result = dict(site=np.zeros(0, bool), donor_ids=np.empty((0, 5), 'S40'),
                          bits=np.zeros(0, 'u1'), mode=mode)
        core.check(result['mode'] == mode, 'review mode mismatch')
        active = result['site']
        local = {sid: i for i, sid in enumerate(ids)}
        seen = result['donor_ids']
        donors = np.full(seen.shape, -1, 'i8')
        for i, col in zip(*np.nonzero(seen != b'')):
            donors[i, col] = local.get(seen[i, col], -1)
        groups = defaultdict(list)
        if n:
            anchors = delivery.group_rows(dict(result, donors=donors), raw, streams)
            core.check(np.array_equal(anchors >= 0, active), 'dropped active record')
            for i in np.flatnonzero(active):
                groups[int(anchors[i])].append(int(i))

        def hit(i):
            reasons = [k for k in ('base', 'r_host', 'r_execve', 'r_network', 'r_agreement', 'change')
                       if k in result and result[k][i]]
            refs = []
            cross = []
            for col in np.flatnonzero(seen[i] != b''):
                witness = seen[i, col].decode('ascii')
                refs.append(witness)
                reasons.append(LINKS[col])
                if donors[i, col] < 0:
                    cross.append(witness)
            return dict(event_id=names[i], raw_ref=names[i], source=str(result['source'][i]),
                        event_time_us=int(result['ts'][i]) or None, score_visible_us=int(visible[i]),
                        as_of_us=int(cut[i]), stream=int(streams[i]) if int(streams[i]) else None,
                        redacted_log=raw[i], redacted=True, complete=True, attack_score=float(p[i]),
                        base=bool(result['base'][i]), gate_bits=int(gate[i]) if reason is not None else None,
                        verified=bool(result['verified'][i]) if mode == 'site' else None,
                        selected=True if mode == 'site' else None,
                        protected=bool(result['hard'][i]) if mode == 'site' else None,
                        reasons=reasons or ['source_history'], witnesses=refs, cross_batch_witnesses=cross)

        def records():
            for anchor, rows in groups.items():
                rows.sort(key=lambda i:(int(result['ts'][i]), i))
                for seq, hits in enumerate(delivery.split_hits(hit(i) for i in rows), 1):
                    yield dict(schema=delivery.SCHEMA, scope=scope, batch_id=batch_id, revision=revision,
                               group_id=names[anchor], segment=seq, op='upsert', stage='final',
                               mode=mode, version=version, hit_count=len(hits), hits=hits)

        meta.update(counts=delivery.counts(total, n, int(active.sum())), groups=len(groups),
                    site_sha256=core.dig(active), donor_sha256=core.dig(seen))
        meta['cross_batch_edges'] = int(np.count_nonzero((seen != b'') & (donors < 0)))
        manifest = delivery.publish(folder, meta, records(), txt=txt)
        delivery.verify(folder, manifest)
    result.update(manifest=manifest, folder=folder)
    return result
