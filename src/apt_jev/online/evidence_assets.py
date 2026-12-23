"""Checksummed DNS/SRV reference assets. Runtime reads only the site package."""
from pathlib import Path
from functools import lru_cache
import json
import hashlib

import numpy as np

from apt_jev.shadow.core import WORK, check, sha

STATIC = Path(__file__).resolve().parents[3] / 'artifacts' / 'static' / 'evidence'
FILES = {
    'name.npz': '89316fe86ec9c5c351b64436edbb50d6be24d361d3a93606324f1858c30e1231',
    'answer.npz': '9a0a76779390618ad7cae6d686da084c757445bdf0329a8c6eba2fa92433ca9c',
    'tree.txt': '2c23bb07d6da6690b70000daefe69d359985c36772906ac428c23bb88b723c6f',
    'srv_reference.npz': '9e5b54042c67574fd161f9bad0d8ef8458d41a56833344c538d9f3e6e203314c',
}
CUTOFF = 7.260107541439878e-05
CONDITIONAL = 0.000494996119374298


@lru_cache(maxsize=1)
def frozen():
    """Missing or corrupt references fail startup, never permit a downgrade."""
    import lightgbm
    bank = {}
    for name, digest in FILES.items():
        path = STATIC / name
        check(path.is_file() and sha(path) == digest, 'DNS reference unavailable: ' + name)
        if name.endswith('.npz'):
            with np.load(path, allow_pickle=False) as a:
                check(set(a.files) == {'key', 'n', 'pos', 'groups'}, 'reference schema')
                bank[path.stem] = dict(zip(a['key'].tolist(), zip(
                    a['n'].tolist(), a['pos'].tolist(), a['groups'].tolist()), strict=True))
    return bank, lightgbm.Booster(model_file=str(STATIC / 'tree.txt'))
