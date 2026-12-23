from pathlib import Path
from functools import lru_cache
from time import perf_counter
import hashlib, json, orjson, re
import numpy as np




def fresh(src, t, limit=300000):
    observed = np.sort(t[(src == 1) & (t > 0)])
    if not len(observed):
        return np.zeros(len(src), bool)
    i = np.searchsorted(observed, t, side='left') - 1
    return (i >= 0) & (t - observed[np.maximum(i, 0)] <= limit)

def proximity(key, t, seeds, back=2000, ahead=0):
    """Return events preceded or followed by a high-risk seed on the same entity."""
    valid = (key != 0) & (t > 0)
    if not np.any(seeds & valid):
        return np.zeros(len(key), bool)
    (_, ix) = np.unique(key, return_inverse=True)
    scale = int(t.max() - t.min()) + back + ahead + 1
    tt = ix.ravel() * scale + (t - t.min())
    evidence = np.sort(tt[seeds & valid])
    lower = np.searchsorted(evidence, tt - back)
    upper = np.searchsorted(evidence, tt + ahead, side='right')
    return valid & (upper > lower)
