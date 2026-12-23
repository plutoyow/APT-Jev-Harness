"""Protect corroborated host events during review."""
from .runtime import _parameters, DEFAULTS, build_spec, evaluate
from auto_jev.spec import validate_spec
import numpy as np

def protected_spec(params):
    old=build_spec()
    changed=build_spec(params)
    cfg=_parameters(params)
    if (any(v!=DEFAULTS[k] for k,v in cfg.items() if k not in ('cold_host','text_host')) or
            cfg['cold_host']>DEFAULTS['cold_host'] or cfg['text_host']<DEFAULTS['text_host']):
        raise ValueError('Only the configured host tightening overlay is supported')
    prior=next(n for n in old['nodes'] if n['id']=='host')['expression']
    node=next(n for n in changed['nodes'] if n['id']=='host')
    node['expression']=f"({node['expression']}) or (({prior}) and obs['joint'] >= {DEFAULTS['mid']})"
    changed['name']='APT-Jev host agreement protection'
    return validate_spec(changed)

def protected_evaluate(*cols,params):
    protected_spec(params)
    if np.asarray(cols[5]).dtype!=np.float32:
        raise ValueError('Expected the pinned float32 text column')
    baseline=evaluate(*cols)
    updated=evaluate(*cols,params=params)
    protect=baseline['host'] & (np.asarray(cols[4])>=DEFAULTS['mid'])
    for key in ('host','extra','candidate','candidate_alert'):
        updated[key]=updated[key] | protect
    updated['would_add']=updated['candidate'] & ~updated['base']
    updated['would_withdraw']=~updated['candidate'] & updated['base']
    return updated
