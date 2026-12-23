from pathlib import Path
from functools import lru_cache
from time import perf_counter
import hashlib, json, orjson, re
import numpy as np


import lightgbm as lgb
import pickle
from . import audit_route as audit, syslog_route as syslog, behavior, text_risk, gate_bank
from .gate import HERE, read, require, config, digest, route
from .parse_event import parse, _AUDIT

BATCH = 32768

@lru_cache(1)
def models():
    config()
    with (HERE / 'inference/text/model.pkl').open('rb') as f:
        text_model = pickle.load(f)
    j_model = lgb.Booster(model_file=str(HERE / 'inference/temporal/J.txt'))
    names = read(HERE / 'inference/temporal/J.json')['names']
    require(names == j_model.feature_name() and all((k.startswith(('T_', 'H_', 'S_')) for k in names)), 'temporal contract')
    return (text_model, j_model)

class Transactions:
    """Group by collector stream and full audit stamp, with physical-line fanout."""

    def __init__(self, n):
        self.open = {}
        self.inverse = np.empty(n, 'i4')
        self.size = 0

    def add(self, stream, text, i):
        m = _AUDIT.search(text)
        key = (stream, m[2]) if m and stream else (0, i)
        header = audit.HEADER.match(text)
        if key not in self.open:
            stamp = int(header[2]) * 1000 + int(((header[3] or '') + '000')[:3]) if header else 0
            self.open[key] = [len(self.open), stamp, {}, i]
        rec = self.open[key]
        rec[3] = i
        if header:
            rec[2].setdefault(header[1], []).append(text[header.end():])
        else:
            rec[2]['malformed'] = ['']
        self.inverse[self.size] = rec[0]
        self.size += 1

    def close(self):
        n = len(self.open)
        if not n:
            return np.empty(0, bool)
        ft = np.empty(n, audit.DT)
        end = np.empty(n, 'i8')
        while self.open:
            ((stream, _), (idx, ms, parts, last)) = self.open.popitem()
            ft[idx] = audit.make_feature(stream, ms, parts)
            end[idx] = last
        flag = audit.decide(ft, end)[:, audit.K.index('history')]
        require(flag[ft['guard']].all(), 'audit veto')
        return flag[self.inverse[:self.size]]

def replay_domain(events, n, cfg):
    start = perf_counter()
    (text_model, j_model) = models()
    ms_model = perf_counter()
    sid = np.empty(n, dtype='S40')
    ts = np.empty(n, dtype='i8')
    meta = np.empty(n, dtype=behavior.TYPE)
    tx = Transactions(n)
    sysfeatures = []
    lex = np.ones(n, dtype='f4')
    pos = np.empty(n, dtype='i4')
    unique = {}
    base = 0
    text_cost = 0
    for (i, (key, state, stream)) in enumerate(events):
        require(0 < len(key) <= 40 and i < n, 'event identity')
        sid[i] = key
        src = state['source']
        log = state['log']
        if src == 'linux.audit':
            meta[i] = (0,) * 15 + (0, 4)
            m = _AUDIT.search(log)
            ts[i] = int(m[3]) if m else 0
            tx.add(stream, log, i)
            pos[i] = -1
        else:
            ts[i] = parse(src, log, '')[0]
            meta[i] = gate_bank.safe(src, log)
            if src == 'linux.syslog':
                sysfeatures.append(syslog.features(log, int(ts[i])))
            doc = text_risk.describe(src, log)
            pos[i] = unique.setdefault(doc, len(unique))
        if i + 1 == n or i - base + 1 >= BATCH:
            t = perf_counter()
            if unique:
                pred = text_risk.infer(text_model, list(unique))
                where = pos[base:i + 1]
                valid = where >= 0
                lex[base:i + 1][valid] = pred[where[valid]]
            unique.clear()
            base = i + 1
            text_cost += perf_counter() - t
    require(base == n, 'incomplete timeline')
    ingested = perf_counter()
    src = meta['src'].copy()
    n_tx = len(tx.open)
    audit_flags = tx.close()
    sysft = np.asarray(sysfeatures, dtype=syslog.DT)
    sys_flags = syslog.route(sysft)[:, syslog.NAMES.index('template')]
    require(sys_flags[sysft['guard']].all(), 'syslog veto')
    del tx, sysfeatures, sysft, pos
    linux_done = perf_counter()
    ix = np.flatnonzero(src != 4)
    keys = meta[ix]
    ms = meta['millis'].copy()
    fallback = (ms <= 0) & (ts > 0)
    ms[fallback] = ts[fallback] * 1000
    del meta
    if len(ix):
        (X, names) = gate_bank.materialize(keys, -1, np.arange(len(keys)))
        cols = dict(zip(names, X.T, strict=True))
        indexes = [names.index(k) for k in j_model.feature_name()]
        built = perf_counter()
        j = np.empty(len(ix), 'f8')
        for begin in range(0, len(ix), BATCH):
            window = slice(begin, begin + BATCH)
            j[window] = j_model.predict(np.ascontiguousarray(X[window, :][:, indexes]), num_threads=1)
        scored = perf_counter()
        reason = route(src, ts, keys, lex[ix], j, cols, (audit_flags, sys_flags), cfg)
        j_hash = digest(j)
    else:
        built = scored = perf_counter()
        reason = audit_flags.astype('u1') << 5
        j_hash = digest(np.empty(0, 'f8'))
    finished = perf_counter()
    costs = dict(model_setup_s=ms_model - start, ingest_parse_and_text_s=ingested - ms_model, within_ingest_text_infer_s=text_cost, linux_close_s=linux_done - ingested, prepare_history_s=built - linux_done, j_predict_s=scored - built, rules_s=finished - scored, audit_rows=len(audit_flags), audit_transactions=n_tx, syslog_rows=len(sys_flags), fallback_clock=int(fallback.sum()), missing_clock=int((ms <= 0).sum()), temporal_sha256=j_hash, lexical_sha256=digest(lex), linux_mode='recomputed_stream_transactions')
    return (dict(sid=sid, src=src, gate=reason != 0, millis=ms, reason=reason), costs)
