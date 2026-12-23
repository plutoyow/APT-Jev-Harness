from pathlib import Path
from functools import lru_cache
from time import perf_counter
import hashlib, json, orjson, re
import numpy as np


from . import behavior, time_features
from .gate import read, require, sha, OUT
from types import FunctionType
import os, platform, sys

BANK = OUT / 'support_v1.npz'

NULL = b'\x00shadow-key-null-v1'

def canonical(v):
    if v is None:
        return NULL
    if type(v) is tuple:
        return tuple((canonical(x) for x in v))
    return v

def stable_key(*args):
    return hash(canonical(args)) or 1

def bind(fn, **globals_to_replace):
    """Install dependency overrides on a private clone, not on shared modules."""
    return FunctionType(fn.__code__, dict(fn.__globals__, **globals_to_replace), fn.__name__, fn.__defaults__, fn.__closure__)

safe = bind(behavior.safe, keys=bind(behavior.keys, H=stable_key))

def fingerprint():
    return dict(python=platform.python_version(), bits=sys.hash_info.width, seed=os.environ['PYTHONHASHSEED'], probe=stable_key(8, 'conn', ('dns', None)), adapter=sha(Path(__file__)))

@lru_cache(1)
def support(fold):
    require(fold == -1, 'inference bank only')
    check = read(BANK.with_suffix('.json'))
    require(check['fingerprint'] == fingerprint() and check['sha256'] == sha(BANK), 'support bank provenance')
    with np.load(BANK, allow_pickle=False) as z:
        return {f: tuple((z[f + '_' + t] for t in ('key', 'pos', 'neg'))) for f in time_features.PREDICT}

materialize = bind(time_features.materialize, getbank=support)
