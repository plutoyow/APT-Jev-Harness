from pathlib import Path
from functools import lru_cache
from time import perf_counter
import hashlib, json, orjson, re
import numpy as np




PREDICT = ['kind', 'family', 'common', 'fine', 'actor', 'object']

def lookup(keys, indices):
    (values, p, n) = indices
    rank = np.searchsorted(values, keys)
    rank = np.minimum(rank, len(values) - 1)
    ok = keys == values[rank]
    return (np.where(ok, p[rank], 0), np.where(ok, n[rank], 0))

def materialize(x, fold, idx):
    ref = getbank(fold)
    features = {}

    def put(name, a):
        features[name] = np.asarray(a[idx], dtype='f4')

    def unsort(name, vec, sort):
        output = np.empty(len(x), dtype='f4')
        output[sort] = vec
        put(name, output)
    put('T_src', x['src'])
    put('T_type', x['type'])
    risks = []
    supports = []
    for key in PREDICT:
        (p, n) = lookup(x[key], ref[key])
        rate = (p + 0.25) / (p + n + 1)
        risks.append(rate)
        supports.append(n)
        put('T_' + key + '_p', p)
        put('T_' + key + '_n', n)
        put('T_' + key + '_r', rate)
    t = x['millis'].copy()
    maxrisk = np.maximum.reduce(risks[1:4])
    for key in ['edge', 'common', 'fine', 'context', 'entity', 'peer', 'session', 'pid', 'network']:
        keys = x[key].copy()
        order = np.lexsort((t, keys))
        tm = t[order]
        k = keys[order]
        change = np.r_[True, k[1:] != k[:-1]]
        ii = np.arange(len(x), dtype=np.int32)
        begin = np.maximum.accumulate(np.where(change, ii, 0))
        age = tm - tm[begin]
        valid = (k != 0) & (tm > 0)
        lag = tm - np.roll(tm, 1)
        same = ~change & valid
        unsort('H_' + key + '_count', np.where(valid, ii - begin, -1), order)
        unsort('H_' + key + '_age', np.where(valid, age, -1), order)
        unsort('H_' + key + '_gap', np.where(same, lag, -1), order)
        if key in ('edge', 'context', 'entity', 'peer', 'network', 'pid', 'session'):
            shift = np.cumsum(change, dtype='i8') * (int(tm.max() - tm.min()) + 300001)
            tt = tm - tm.min() + shift
            pk = risks[2][order]
            novel = (supports[2][order] < 2) & (risks[1][order] > 0.1)
            strong = (pk > 0.55) | (maxrisk[order] > 0.83)
            ns = np.r_[0, np.cumsum(novel)]
            ps = np.r_[0, np.cumsum(strong)]
            switches = np.r_[0, np.cumsum(np.r_[False, x['kind'][order[1:]] != x['kind'][order[:-1]]])]
            for w in (150, 2000, 30000) if key in ('entity', 'peer', 'context') else (5000,):
                left = np.searchsorted(tt, tt - w)
                stem = 'S_' + key + '_' + str(w)
                unsort(stem + '_events', np.where(valid, ii - left, -1), order)
                unsort(stem + '_strong', np.where(valid, ps[ii] - ps[left], -1), order)
                unsort(stem + '_new', np.where(valid, ns[ii] - ns[left], -1), order)
                unsort(stem + '_transitions', np.where(valid, switches[ii + 1] - switches[left + 1], -1), order)
            end = np.searchsorted(tt, tt + 2000, side='right')
            unsort('W_' + key + '_count', np.where(valid, end - ii - 1, -1), order)
            unsort('W_' + key + '_strong', np.where(valid, ps[end] - ps[ii + 1], -1), order)
            unsort('W_' + key + '_new', np.where(valid, ns[end] - ns[ii + 1], -1), order)
    order = np.argsort(t, kind='stable')
    tt = t[order]
    n = len(x)
    ii = np.arange(n)
    ok = tt > 0
    v = risks[2][order]
    for step in [1, 3, 8]:
        prev = np.maximum(ii - step, 0)
        unsort('S_gap' + str(step), np.where(ok, tt - tt[prev], -1), order)
        unsort('S_prior' + str(step), np.where(ok, v[prev], -1), order)
    ii = np.arange(n)
    for w in [100, 2000, 30000]:
        lo = np.searchsorted(tt, tt - w)
        for (name, flag) in [('strong', v > 0.6), ('uncommon', supports[2][order] < 3), ('network', x['type'][order] == 1), ('process', x['type'][order] == 2)]:
            total = np.r_[0, np.cumsum(flag)]
            unsort('S_global_' + str(w) + '_' + name, np.where(ok, total[ii] - total[lo], -1), order)
            if w == 2000:
                hi = np.searchsorted(tt, tt + w, side='right')
                unsort('W_global_' + name, np.where(ok, total[hi] - total[ii + 1], -1), order)
    return (np.column_stack(list(features.values())), list(features))
