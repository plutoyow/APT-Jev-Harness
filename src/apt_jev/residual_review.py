"""Second JevHarness overlay. Service reference, incident links and off-by-default diagnostics."""
from functools import lru_cache
import numpy as np
from auto_jev.spec import validate_spec
from auto_jev.runtime import PipelineRuntime
KEYS=('alert','eligible','authoritative','known','anchor','retries','health')
OUTPUTS=('verified','linked_view','retry_check','health_check','split_check')
def build():
    expr={
      'service':"obs['eligible'] and obs['authoritative'] and obs['known']",
      'verified':"obs['alert'] and not nodes['service']",
      'linked_view':"nodes['verified'] and not (obs['eligible'] and obs['anchor'])",
      'retry_check':"nodes['verified'] and not (obs['eligible'] and obs['retries'])",
      'health_check':"nodes['verified'] and not (obs['eligible'] and obs['health'])",
      'split_check':"nodes['retry_check'] and nodes['health_check']"}
    return validate_spec(dict(version=2,name='DNS authoritative service recurrence / unmerged log decisions',jev_model='frozen APT-Jev upstream',
        nodes=[dict(id=k,kind='expression',expression=v) for k,v in expr.items()],
        output='{'+', '.join(f"'{k}': nodes['{k}']" for k in OUTPUTS)+'}'))

@lru_cache(maxsize=1)
def table():
    r=PipelineRuntime(build(),None,max_workers=1)
    t=np.zeros((1<<len(KEYS),len(OUTPUTS)),bool)
    for i in range(len(t)):
        x={k:bool((i>>j)&1) for j,k in enumerate(KEYS)}
        z=r.run(x)['output']
        if set(z)!=set(OUTPUTS) or any(type(v)!=bool for v in z.values()):raise ValueError('schema')
        t[i]=[z[k] for k in OUTPUTS]
    t.flags.writeable=False
    return t

def evaluate(x):
    if set(x)!=set(KEYS):raise ValueError('bad flags')
    ix=np.zeros(len(x['alert']),'u1')
    for j,k in enumerate(KEYS):
        v=x[k]
        if v.dtype!=bool or v.shape!=ix.shape:raise ValueError(k)
        ix |= v.astype('u1')<<j
    out={k:table()[ix,j] for j,k in enumerate(OUTPUTS)}
    a=x['alert']&~(x['eligible']&x['known']&x['authoritative'])
    ref=[a,a&~(x['eligible']&x['anchor']),a&~(x['eligible']&x['retries']),a&~(x['eligible']&x['health']),a&~(x['eligible']&(x['health']|x['retries']))]
    if any(not np.array_equal(out[k],v) for k,v in zip(OUTPUTS,ref)):
        raise ValueError('native review mismatch')
    return out,ix

def attach(decision,source,pos,anchor,forward):
    if pos.dtype!='int64' or anchor.dtype!='int64' or forward.dtype!=bool or not pos.shape==anchor.shape==forward.shape:
        raise ValueError('sparse index')
    if len(pos)!=len(np.unique(pos)) or np.any((anchor<0)|(anchor>=pos)|(pos>=len(decision))) or np.intersect1d(pos,anchor).size:
        raise ValueError('untrusted anchor')
    if np.any(source[pos]!=source[anchor]) or np.any(source[pos]!=np.where(forward,'linux.syslog','linux.audit')):
        raise ValueError('cross-source attachment')
    link=np.zeros(len(decision),bool)
    link[pos]=decision[anchor]
    return link
