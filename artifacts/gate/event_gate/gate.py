from pathlib import Path
from functools import lru_cache
from time import perf_counter
import hashlib, json, orjson, re
import numpy as np


from .refine import fresh, proximity
HERE=OUT=Path(__file__).resolve().parent

NAMES = ('protected', 'ecar_missing', 'text', 'J', 'seed', 'linux.audit', 'linux.syslog')

def require(v, msg):
    if not v:
        raise ValueError(msg)

def sha(file):
    h = hashlib.sha256()
    with file.open('rb') as f:
        for b in iter(lambda : f.read(1048576), b''):
            h.update(b)
    return h.hexdigest()

def digest(x):
    return hashlib.sha256(np.ascontiguousarray(x).view('u1')).hexdigest()

def read(f):
    return json.loads(f.read_bytes())

def route(src, sec, k, lexical, j, cols, linux, cfg):
    """Temporal arrays use all non-audit rows. Linux tuple masks use each role's order."""
    ix = np.flatnonzero(src != 4)
    sub = src[ix]
    t = k['millis']
    require(len(t) == len(sub) == len(j) == len(lexical), 'non-audit feature count')
    require(np.all((j >= 0) & (j <= 1)) and np.all((lexical >= 0) & (lexical <= 1)), 'invalid gate scores')
    cold = (cols['H_edge_count'] < cfg['steady_min_prior_count']) | (cols['H_edge_age'] < cfg['steady_min_age_ms'])
    cuts = cfg['threshold_j']
    bypass = (cols['T_kind_p'] + cols['T_kind_n'] == 0) | (sec[ix] == 0) | (sub == 6) | (sub == 7) | (sub == 8) & (cols['T_common_p'] + cols['T_common_n'] == 0)
    missing = (sub >= 8) & ~fresh(sub, t, cfg['ecar_fresh_ms'])
    text = lexical >= cfg['text_keep_min']
    temporal = np.where(cold, j >= cuts['cold'], j >= cuts['steady'])
    seed = text | (j >= cfg['seed_j_min'])
    link = np.zeros(len(ix), dtype=bool)
    for f in ('pid', 'network', 'session'):
        link |= proximity(k[f], t, seed, cfg['seed_window_ms'], 0)
    reason = np.zeros(len(src), dtype='u1')
    for (bit, flag) in enumerate((bypass, missing, text, temporal, link)):
        reason[ix] |= ((sub != 5) & flag).astype('u1') << bit
    for (role, flag) in zip((4, 5), linux, strict=True):
        require(flag.shape == (int((src == role).sum()),) and flag.dtype == bool, 'linux layout')
        reason[src == role] = flag.astype('u1') << role + 1
    return reason

@lru_cache(1)
def config():
    manifest=read(HERE/'manifest.json')
    for k,h in manifest['files'].items():
        require(sha(HERE/k)==h, 'unexpected local artifact '+k)
    return manifest['gate']
