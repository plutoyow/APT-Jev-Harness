"""Frozen graph decisions from current-domain evidence."""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path

import numpy as np

from apt_jev import evidence_review, overlay, residual_policy, residual_review, transaction_refinement
from apt_jev.fusion import build_fusion, run_fusion
from apt_jev.links import analyze, BASE


FEATURES = ('n', 'joint', 'text', 'common_pos', 'family_pos')
CONTEXT = ('lr', 'tree', 'supported', 'change', 'audit_repeat', 'retry',
           'dns_repeat', 'process_repeat')
EXTRA = ('subject', 'repeat', 'class_low', 'risk_low')
TX = ('strict_a', 'strict_d', 'routine_complete', 'routine_wide',
      'mirrored', 'weak', 'dns_half', 'dns_cond')
GUARD = ('query', 'family', 'witness', 'consensus', 'endpoint', 'health', 'timeout', 'repeated')
REVIEW = ('authoritative', 'known')
WITNESS = ('transfer', 'transfer_wide', 'dns', 'dns_wide')
SPARSE = ('pos', 'anchor', 'cl_forward')
COLUMNS = frozenset(('sid', 'source', 'ordinal', 'stream') + FEATURES + CONTEXT
                    + EXTRA + TX + GUARD + REVIEW + WITNESS + SPARSE)
def require(condition, cause):
    if not condition:
        raise ValueError(cause)


def check_observations(x):
    require(x.keys() == COLUMNS, 'unexpected or missing observation')
    ids = x['sid']
    require(ids.dtype == np.dtype('S40') and ids.ndim == 1, 'bad SID layout')
    require(x['source'].dtype.kind == 'U' and x['text'].dtype == np.float32,
            'source or text precision')
    require(x['ordinal'].dtype.kind == 'i' and x['stream'].dtype.kind in 'iu'
            and np.all(x['ordinal'] >= 0)
            and np.all(x['ordinal'][1:] > x['ordinal'][:-1]), 'ordinal order')
    require(x['pos'].dtype == x['anchor'].dtype == np.int64
            and x['pos'].ndim == 1 and x['cl_forward'].dtype == bool
            and x['pos'].shape == x['anchor'].shape == x['cl_forward'].shape,
            'unaligned diagnostic anchors')
    for k in COLUMNS.difference(SPARSE):
        require(x[k].shape == ids.shape, 'misaligned column ' + k)
        if k in FEATURES + ('lr', 'tree'):
            require(np.isfinite(x[k]).all(), 'non-finite observation')
        elif k not in ('sid', 'source', 'ordinal', 'stream'):
            require(x[k].dtype == bool, 'non-Boolean feature ' + k)
    require(not (x['transfer'] & ~x['transfer_wide']).any()
            and not (x['dns'] & ~x['dns_wide']).any(), 'invalid witness bounds')


@dataclass(frozen=True)
class Bundle:
    scene: str
    scope: str
    data: dict
    spec: dict
    state_sha256: str


def validate_inputs(ids, p, x):
    require(ids.dtype == np.dtype('S40') and np.array_equal(ids, x['sid']),
            'admitted SID missing or out of order')
    require(p.shape == ids.shape and p.dtype == np.float64 and np.all(
        np.isfinite(p) & (p >= 0) & (p <= 1)), 'score missing or outside [0,1]')


def _review_evidence(verified, p, x, eligible, hard, agreement, audit, wide_audit):
    soft = agreement & ~hard
    require(not (eligible & (hard | soft)).any(), 'inconsistent eligibility')
    require(not (x['dns_wide'] & (wide_audit | x['transfer_wide'])).any(),
            'cross-source witness collision')
    flags = dict(alert=verified, eligible=eligible, agreement_only=soft, weak=p < .5,
                 audit=audit, transfer=x['transfer'], dns=x['dns'],
                 relaxed_linux=wide_audit | x['transfer_wide'], relaxed_dns=x['dns_wide'])
    result, state = evidence_review.evaluate(flags)
    # The site uses the identical V2 graph, with migration evidence disabled.
    site, site_state = evidence_review.evaluate(dict(flags, transfer=np.zeros_like(verified),
                                       relaxed_linux=wide_audit))
    a, b = result['selected'], site['selected']
    require(not (a & ~b).any() and not (b & ~verified).any()
            and not (verified & (hard | (p >= .5)) & ~a).any()
            and not ((a ^ b) & ~x['transfer']).any(), 'protected row or transfer violation')
    return dict(primary=a, site=b, agreement_only=soft, state=state, site_state=site_state)


def decide(bundle, p, tags, bits, audit, wide_audit):
    """Shared graph kernel; can also consume observations from a live provider."""
    x = bundle.data
    cols = (p, tags, x['source'], *(x[k] for k in FEATURES), bits)
    context = {k: x[k] for k in CONTEXT}
    r, _ = run_fusion(bundle.spec, cols, context)
    flags = overlay.columns(r, context, {k: x[k] for k in EXTRA})
    decisions, _ = overlay.execute(flags)
    require(np.array_equal(r['base'], p >= BASE) and np.array_equal(r['links'], bits != 0)
            and np.array_equal(decisions['strict'], r['decision']), 'fusion output')
    prior = decisions['source_history']
    e = r['eligible']
    paired = transaction_refinement.evaluate(
        dict(prior=prior, eligible=e, **{k: x[k] for k in TX}))[0]['paired']
    guarded = residual_policy.evaluate(
        dict(prior=paired, eligible=e, **{k: x[k] for k in GUARD}))[0]['guarded']
    # The diagnostic linked/retry/health branches are not outputs of this adapter.
    # Their inputs do not enter the deployed "verified" expression.
    verified = guarded & ~(e & x['authoritative'] & x['known'])
    review = residual_review.evaluate(dict(
        alert=guarded, eligible=e, authoritative=x['authoritative'], known=x['known'],
        anchor=residual_review.attach(guarded, x['source'], x['pos'], x['anchor'], x['cl_forward']),
        retries=paired & e & x['timeout'], health=paired & e & x['health']))
    require(np.array_equal(review[0]['verified'], verified), 'verification graph mismatch')
    for stage in (paired, guarded, verified):
        require(not (stage & ~prior).any() and not (prior & ~e & ~stage).any(),
                'protected evidence dropped by review stage')
        prior = stage
    hard = r['host'] | r['execve'] | r['links'] | r['network'] | x['change']
    out = _review_evidence(verified, p, x, e, hard, r['agreement'], audit, wide_audit)
    out.update(base=r['base'], source_history=decisions['source_history'], paired=paired,
               guarded=guarded, verified=verified, hard=hard, eligible=e, change=x['change'])
    for k in ('host', 'execve', 'network', 'agreement', 'links', 'extra', 'eligible'):
        out['r_' + k] = r[k]
    return out
