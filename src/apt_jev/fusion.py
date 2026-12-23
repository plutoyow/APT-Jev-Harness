"""Overlay on the existing JevHarness V2 graph. A single APT-Jev observation, no labels."""
import ast
import math
import numpy as np
from auto_jev.spec import validate_spec
from auto_jev.flow import compile_flow, topological_order
from .guarded import protected_spec
from .runtime import _prepare, _column

FEATURES = {
    'audit_ctx': ('strength', 'joinable', 'priv_change', 'sensitive'),
    'conn_ctx': ('valid', 'persistent', 'stable', 'after_failure', 'new_actor',
           'new_service', 'service_changed', 'duration_unknown'),
    'dns_ctx': ('stable', 'ambiguous', 'clock', 'actor', 'query'),
    'process_ctx': ('stable', 'repeat', 'conflict', 'linked'),
}

def build_fusion(params, rules):
    spec = protected_spec(params)
    spec['name'] = 'APT-Jev frozen / history and independent experts / offline'
    def add(name, expr):
        spec['nodes'].append({'id':name, 'kind':'expression', 'expression':expr})
    def low(model, tier):
        v = float(rules[tier][model])
        if not math.isfinite(v) or not 0 <= v <= 1:
            raise ValueError('Invalid expert threshold')
        return f"0 <= obs['{model}'] < {v!r}"
    # Changes of state and evidence from another event take precedence over repetition.
    add('eligible', "nodes['candidate'] and not nodes['extra'] and not obs['change']")
    add('lr_low', "nodes['eligible'] and obs['supported'] and " + low('lr','guard'))
    add('tree_low', "nodes['eligible'] and obs['supported'] and " + low('tree','guard'))
    add('consensus', "nodes['lr_low'] and nodes['tree_low']")
    add('joint_risk', "nodes['consensus'] and nodes['p'] < 0.5")
    add('audit_ctx', "nodes['eligible'] and obs['audit_repeat']")
    add('conn_ctx', "nodes['eligible'] and obs['retry']")
    add('dns_ctx', "nodes['eligible'] and obs['dns_repeat']")
    add('process_ctx', "nodes['eligible'] and obs['process_repeat']")
    add('evidence', "nodes['audit_ctx'] or nodes['conn_ctx'] or nodes['dns_ctx'] or nodes['process_ctx']")
    add('hold', "nodes['joint_risk'] or nodes['evidence']")
    add('final', "nodes['candidate'] and not nodes['hold']")
    add('reopen', "not nodes['candidate'] and obs['supported'] and obs['lr'] >= 0.9 and obs['tree'] >= 0.9")
    add('review', "nodes['final'] or nodes['reopen']")
    spec['output'] = ("{'decision': nodes['final'], 'with_recovery': nodes['review'], "
                      "'baseline': nodes['candidate'], 'removed': nodes['hold']}")
    return validate_spec(spec)

def facts(side, history):
    h = history
    lr, tree, support = [np.asarray(side[k]) for k in ('lr','tree','supported')]
    if support.dtype != bool or support.ndim != 1:
        raise ValueError('invalid support')
    for v in (lr, tree):
        if v.shape != support.shape or not np.all(np.isfinite(v) & (((v >= 0) & (v <= 1)) | ((v == -1) & ~support))):
            raise ValueError('invalid score')
    for group, columns in FEATURES.items():
        for suffix in columns:
            key = group+'_'+suffix
            if h[key].shape != support.shape or not np.all(np.isfinite(h[key])):
                raise ValueError('invalid column '+key)
    change = ((h['conn_ctx_after_failure']==1) | (h['conn_ctx_new_actor']==1) |
              (h['conn_ctx_new_service']==1) | (h['conn_ctx_service_changed']==1) |
              (h['process_ctx_conflict']==1) | (h['audit_ctx_priv_change']==1) | (h['audit_ctx_sensitive']==1))
    return dict(lr=lr.astype('float64'), tree=tree.astype('float64'), supported=support, change=change,
                audit_repeat=(h['audit_ctx_joinable']==1) & (h['audit_ctx_strength']>0) &
                             (h['audit_ctx_priv_change']==0) & (h['audit_ctx_sensitive']==0),
                retry=(h['conn_ctx_valid']==1) & (h['conn_ctx_persistent']==1) & (h['conn_ctx_duration_unknown']==0),
                dns_repeat=(h['dns_ctx_stable']==1) & (h['dns_ctx_clock']==1) &
                           ((h['dns_ctx_ambiguous']==0) | ((h['dns_ctx_query']==1) & (h['dns_ctx_actor']==1) &
                                                       (h['dns_ctx_ambiguous']==-1))),
                process_repeat=(h['process_ctx_stable']==1) & (h['process_ctx_linked']==1) & (h['process_ctx_conflict']==0))

def run_fusion(spec, cols, features):
    p, obs = _prepare(*cols)
    if obs['text'].dtype != np.float32:
        raise ValueError('wrong text precision')
    if obs.keys() & features.keys() or any(v.shape != p.shape for v in features.values()):
        raise ValueError('observation mismatch')
    obs.update(features)
    nodes = {'scorer':{'verdict':{'probabilities':{'attack':p}}}}
    ctx = {'obs':obs,'nodes':nodes}
    index = {n['id']:n for n in spec['nodes']}
    for name in topological_order(compile_flow(spec)):
        if name == 'scorer':
            continue
        expr = ast.parse(index[name]['expression'],mode='eval').body
        col = _column(expr,ctx)
        nodes[name] = col if isinstance(col,np.ndarray) else np.full(len(p),col,dtype=bool)
    output = _column(ast.parse(spec['output'],mode='eval').body,ctx)
    nodes.pop('scorer')
    return {**nodes,**output}, obs
