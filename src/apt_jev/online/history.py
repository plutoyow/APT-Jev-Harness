"""Online multi-source history provider, one instance per isolated upstream domain.

Call observe on every committed prefilter batch, including batches with zero
admissions. Only the current ingress, its just-computed gate evidence and
static models are read. No row archive, SID join or label path.
"""
from functools import lru_cache
from hashlib import sha256
from pathlib import Path
import json
import numpy as np
import lightgbm as lgb

from event_gate import gate_bank, time_features
from event_gate.sources import SOURCE_ID, SOURCES
from .. import fusion, revision
from .history_host import HostState, audit_features, process_features
from .history_network import Connections, Queries

ROOT = Path(__file__).resolve().parents[3]
STATIC = ROOT / 'artifacts/static/history'
MANIFEST = 'cb72039a5472f2bc1ab6aa06e16e2a9466b16fec903f32ecd5097b8b4b66619e'
EXTRA = ('subject', 'repeat', 'class_low', 'risk_low')


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def matrix(codes, j, t, n, c, f):
    """Assemble the scoring matrix in the required column order."""
    def logit(x):
        v = np.clip(np.asarray(x, dtype=np.float64), 1.e-8, 1-1.e-8)
        return np.log(v / (1-v))

    vals = [n < 0, logit(j)/10, logit(t)/10, j, t, np.log1p(np.maximum(0, n))/10,
            np.log1p(c)/10, np.log1p(f)/10, n == 0, c == 0, f == 0,
            np.minimum(j, t), np.maximum(j, t)]
    names = ['missing_history', 'j_logit', 'text_logit', 'j', 'text', 'count',
             'common', 'family', 'new', 'unseen_common', 'unseen_family', 'low', 'high']
    for i, src in enumerate(SOURCES):
        vals.append(codes == i)
        names.append(src.replace('.', '_'))
    return np.column_stack([v.astype('f4') for v in vals]), names


@lru_cache(1)
def models():
    raw = (STATIC / 'models.json').read_bytes()
    require(sha256(raw).hexdigest() == MANIFEST, 'feature manifest mismatch')
    meta = json.loads(raw)
    trees = []
    for model, names in [('aux', 'names'), ('ctx', 'columns')]:
        blob = (STATIC / (model + '.txt')).read_bytes()
        require(sha256(blob).hexdigest() == meta[model+'_sha'], 'frozen history artifact')
        tree = lgb.Booster(model_str=blob.decode())
        require(tree.feature_name() == meta[names], 'history feature ordering')
        trees.append(tree)
    return (meta, *trees)


def classify(codes, features, history):
    meta, tree, contextual = models()
    eligible = codes != SOURCE_ID['linux.audit']
    # Audit rows have no J score or support counts.
    # Keep them out of the auxiliary experts. -1 is the native missing value.
    support = eligible & np.asarray(meta['supported'], dtype=bool)[codes]
    lr, leaf, risk = (np.full(len(codes), -1., 'f8') for _ in range(3))
    if eligible.any():
        x, names = matrix(codes[eligible], *(features[k][eligible] for k in
                             ('joint', 'text', 'n', 'common_pos', 'family_pos')))
        require(names == meta['names'] and np.isfinite(x).all(), 'history matrix')
        leaf[eligible] = tree.predict(x, num_threads=1)
        q = x @ np.asarray(meta['beta']) + meta['bias']
        lr[eligible] = 1 / (1 + np.exp(-np.clip(q, -700, 700)))
        ext = np.column_stack([x, *(history[k][eligible] for k in meta['columns'][len(names):])])
        risk[eligible] = contextual.predict(ext, num_threads=1)
    side = dict(lr=lr, tree=leaf, supported=support)
    ctx = fusion.facts(side, history)
    source = np.asarray(SOURCES)[codes]
    context, extra = revision.qualified(ctx, history, source, side, risk,
                                        meta['rules'], meta['calibration'])
    return dict(**features, **context, **{k: extra[k] for k in EXTRA})


class History:
    def __init__(self, domain: str):
        require(isinstance(domain, str) and domain, 'unknown history scope')
        self.domain = domain
        self.host = HostState()
        self.connections = Connections()
        self.queries = Queries()
        self.bank = gate_bank.support(-1)
        self.counts = {}
        self.total = self.admitted = 0
        models()

    def observe(self, rows, gate, prepared=None):
        """Return only admitted rows, in the exact order of the input.

        Optional prepared is the current gate.apply input, never an archived
        feature array. A failed call requires replay from the previous commit.
        """
        n = len(rows)
        require(prepared is None or len(prepared) == n, 'wrong prepared length')
        for col in ('sid', 'gate', 'src', 'text', 'J'):
            require(gate[col].shape == (n,), 'gate mismatch: ' + col)
        mask = gate['gate']
        require(mask.dtype == bool and gate['text'].dtype == np.float32, 'bad gate types')
        ids = gate['sid'].tolist()
        raw_codes = gate['src'].tolist()
        admit = mask.tolist()
        m = int(mask.sum())
        codes = gate['src'][mask]
        non_audit = codes != SOURCE_ID['linux.audit']
        previous = np.full(m, -1., dtype='f8')
        family, common = np.zeros((2, m), dtype='i8')
        linux, windows, conn, dns = [], [], [], []
        ix = 0
        for i, (sid, src, log, stream) in enumerate(rows):
            code = raw_codes[i]
            require(sid.encode() == ids[i] and code == SOURCE_ID[src], 'raw/decision alignment')
            if prepared is not None:
                entry = prepared[i]
                require(entry[2] == sid and entry[3] == src and entry[5] == log and entry[6] == stream,
                        'prepared inputs do not match active batch')
            if code != 4:
                key = prepared[i][7] if prepared is not None else gate_bank.safe(src, log)
                edge, stamp = key[8], key[14]
                count = self.counts.get(edge, 0)
                if edge:
                    self.counts[edge] = count + 1
                if admit[i]:
                    if stamp > 0 and edge:
                        previous[ix] = count
                    family[ix], common[ix] = key[1], key[2]
            if admit[i]:
                ix += 1
            if code in (4, 5):
                linux.append((i, src, log))
            elif code in (1, 2, 3):
                event = (i, src, log)
                windows.append(event)
                dns.append(event)
            elif code in (8, 9):
                event = (i, src, log)
                dns.append(event)
                if code == 8:
                    conn.append(event)
        require(ix == m, 'admission count')
        # Update every family before projecting admitted observations.
        sparse = (audit_features(self.host, linux), self.connections.build(conn),
                  self.queries.build(dns), process_features(self.host, windows))
        position = np.cumsum(mask, dtype='i8') - 1
        h = {}
        for block in sparse:
            row = block.pop('row')
            keep = mask[row]
            where = position[row[keep]]
            for key, values in block.items():
                col = np.full(m, -1., dtype='f4')
                col[where] = values[keep]
                h[key] = col
        joint = gate['J'][mask].astype('f8', copy=False)
        joint[~non_audit] = -1
        features = dict(n=previous, joint=joint, text=gate['text'][mask])
        for name, keys in (('common', common), ('family', family)):
            values = time_features.lookup(keys, self.bank[name])[0].astype('f8', copy=False)
            values[~non_audit] = -1
            features[name + '_pos'] = values
        result = classify(codes, features, h)
        require(len(result) == 17 and all(v.shape == (m,) and np.isfinite(v).all()
                                          for v in result.values()), 'invalid history result')
        self.total += n
        self.admitted += m
        return result
