"""Small Boolean JevHarness graph. Reuse the upstream validator and runtime.
Observations apply to one log row, never a whole alert group.
"""
from functools import lru_cache
import numpy as np
from auto_jev.spec import validate_spec
from auto_jev.runtime import PipelineRuntime
KEYS=('alert','eligible','agreement_only','weak','audit','transfer','dns','relaxed_linux','relaxed_dns')
NAMES=('audit_only','transfer_only','dns_original_guard','dns_only','review_guarded','selected','review_relaxed','evidence_only')
def build():
 nodes={
 'normal':"obs['eligible'] and obs['weak']",
 'network':"nodes['normal'] or (obs['agreement_only'] and obs['weak'])",
 'linux':"obs['audit'] or obs['transfer']",
 'audit_only':"obs['alert'] and not (nodes['normal'] and obs['audit'])",
 'transfer_only':"obs['alert'] and not (nodes['normal'] and obs['transfer'])",
 'dns_original_guard':"obs['alert'] and not (nodes['normal'] and obs['dns'])",
 'dns_only':"obs['alert'] and not (nodes['network'] and obs['dns'])",
 'review_guarded':"nodes['dns_original_guard'] and nodes['audit_only'] and nodes['transfer_only']",
 'selected':"nodes['dns_only'] and nodes['audit_only'] and nodes['transfer_only']",
 'review_relaxed':"nodes['selected'] and not (nodes['normal'] and obs['relaxed_linux']) and not (nodes['network'] and obs['relaxed_dns'])",
 'evidence_only':"obs['alert'] and not (obs['eligible'] and nodes['linux']) and not ((obs['eligible'] or obs['agreement_only']) and obs['dns'])"}
 return validate_spec(dict(version=2,name='Offline transaction review',jev_model='frozen upstream scorer',
   nodes=[dict(id=k,kind='expression',expression=v) for k,v in nodes.items()],
   output='{'+', '.join(f"'{k}': nodes['{k}']" for k in NAMES)+'}'))
def independent(z):
 a,g,s,low,l,b,n,l2,n2=[z[k] for k in KEYS]
 release=[g&low&l,g&low&b,g&low&n,(g|s)&low&n,g&low&(l|b|n),low&((g&(l|b))|((g|s)&n)),
          low&((g&(l|b|l2))|((g|s)&(n|n2))), (g&(l|b))|((g|s)&n)]
 return {k:a&~v for k,v in zip(NAMES,release)}
@lru_cache(maxsize=1)
def table():
 rt=PipelineRuntime(build(),None,max_workers=1)
 arr=np.zeros((2**len(KEYS),len(NAMES)),bool)
 for i in range(len(arr)):
  obs={k:bool(i&(1<<j)) for j,k in enumerate(KEYS)}
  o=rt.run(obs)['output']
  if set(o)!=set(NAMES) or not all(type(x)==bool for x in o.values()):raise ValueError('runtime schema')
  arr[i]=[o[k] for k in NAMES]
 arr.flags.writeable=False
 return arr
def evaluate(z):
 if set(z)!=set(KEYS): raise ValueError('unexpected inputs')
 a=z['alert']
 ix=np.zeros(a.shape,np.uint16)
 for i,k in enumerate(KEYS):
  if a.ndim!=1 or z[k].shape!=a.shape or z[k].dtype!=bool:raise ValueError(k)
  ix|=z[k].astype('u2')<<i
 resolved={k:table()[ix,i] for i,k in enumerate(NAMES)}
 expected=independent(z)
 if any(not np.array_equal(v,expected[k]) for k,v in resolved.items()):raise ValueError('runtime mismatch')
 return resolved,ix
def all_states():
 i=np.arange(1<<len(KEYS))
 return evaluate({k:(i&(1<<j))>0 for j,k in enumerate(KEYS)})[0]
