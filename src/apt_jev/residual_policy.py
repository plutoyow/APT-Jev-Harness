"""Label-free V2 overlay. Only the retained eligible branch is ever downgraded."""
from functools import lru_cache
import numpy as np
from auto_jev.spec import validate_spec
from auto_jev.runtime import PipelineRuntime

KEYS=('prior','eligible','query','family','witness','consensus','endpoint','health','timeout','repeated')
OUTPUTS=('query_only','dns_only','strict','corroborated','guarded','extended','health_route','dual_probe','all_probe')
def build():
    expressions={
        'gate':"obs['prior'] and obs['eligible']",
        'query_only':"obs['prior'] and not (nodes['gate'] and obs['query'])",
        'dns_only':"obs['prior'] and not (nodes['gate'] and obs['witness'])",
        'strict':"nodes['query_only'] and nodes['dns_only'] and not (nodes['gate'] and obs['endpoint'])",
        'corroborated':"nodes['strict'] and not (nodes['gate'] and obs['consensus'])",
        'guarded':"nodes['corroborated'] and not (nodes['gate'] and obs['family'])",
        'extended':"nodes['guarded'] and not (nodes['gate'] and obs['repeated'])",
        'health_route':"nodes['guarded'] and not (nodes['gate'] and obs['health'])",
        'dual_probe':"nodes['guarded'] and not (nodes['gate'] and obs['timeout'])",
        'all_probe':"nodes['extended'] and nodes['health_route'] and nodes['dual_probe']"}
    return validate_spec(dict(version=2,name='audit DNS corroborated recurrence / offline replay',jev_model='frozen APT-Jev upstream',
        nodes=[dict(id=k,kind='expression',expression=v) for k,v in expressions.items()],
        output='{'+', '.join(f"'{k}': nodes['{k}']" for k in OUTPUTS)+'}'))

@lru_cache(maxsize=1)
def table():
    t=np.zeros((2**len(KEYS),len(OUTPUTS)),bool)
    runtime=PipelineRuntime(build(),None,max_workers=1)
    for i in range(len(t)):
        obs={k:bool((i>>bit)&1) for bit,k in enumerate(KEYS)}
        a=runtime.run(obs)['output']
        if set(a)!=set(OUTPUTS) or any(type(v)!=bool for v in a.values()):
            raise ValueError('graph schema')
        t[i]=[a[k] for k in OUTPUTS]
    t.flags.writeable=False
    return t

def evaluate(x):
    if set(x)!=set(KEYS):raise ValueError('incomplete evidence')
    ix=np.zeros(len(x['prior']),'u2')
    for j,k in enumerate(KEYS):
        v=x[k]
        if v.dtype!=bool or v.shape!=ix.shape:raise ValueError('bad evidence '+k)
        ix |= v.astype('u2')<<j
    out={k:table()[ix,j] for j,k in enumerate(OUTPUTS)}
    a=x['query']|x['witness']|x['endpoint']
    c=a|x['consensus']
    g=c|x['family']
    expected=[x['query'],x['witness'],a,c,g,g|x['repeated'],g|x['health'],
              g|x['timeout'],g|x['timeout']|x['health']|x['repeated']]
    for name,suppress in zip(OUTPUTS,expected):
        if not np.array_equal(out[name],x['prior'] & ~(x['eligible'] & suppress)):
            raise ValueError('reference mismatch '+name)
    return out,ix

def evidence(x,h,d):
    def flag(k):
        v=h[k]
        if not np.isin(v,[-1,0,1]).all() or v.shape!=x['paired'].shape:
            raise ValueError('invalid flag '+k)
        return v==1
    flag('ra_probe')
    good_a=(h['ra_risk']==0)&flag('ra_query')&(h['ra_probe']==0)
    good_w=(h['hw_risk']==0)&(h['hw_conflict']==0)&flag('hw_valid')
    good_d=(h['rd_risk']==0)&~d['blocked']
    exact=good_d&d['match']
    frequent=exact&d['dense']
    a=good_a&flag('ra_strict')
    fam=good_a&flag('ra_wide')
    endpoint=good_w&flag('hw_strict')&(h['hw_health']==0)&flag('hw_linked')
    health=good_w&flag('hw_strict')&flag('hw_health')
    if np.any((fam|a)&~np.isin(x['source'],['linux.audit','linux.syslog'])):raise ValueError('audit scope')
    if np.any((health|endpoint)&~np.isin(x['source'],['windows.sysmon','windows.security'])):raise ValueError('endpoint scope')
    if np.any(d['dense']&~d['match']) or np.any(d['match']&d['blocked']):raise ValueError('contradictory reference')
    return dict(prior=x['paired'],eligible=x['r_eligible'],query=a,family=fam,
                witness=frequent&flag('rd_strict'),consensus=frequent&flag('rd_multiclient'),
                endpoint=endpoint,health=health,timeout=good_d&flag('rd_dual'),
                repeated=exact&flag('rd_multiclient'))
