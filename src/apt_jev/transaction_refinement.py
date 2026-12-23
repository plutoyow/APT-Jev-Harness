"""Additional V2 overlay. Compare stronger transaction equality and calibrated conditional DNS policy."""
from functools import lru_cache
import numpy as np
from auto_jev.spec import validate_spec
from auto_jev.runtime import PipelineRuntime
KEYS=('prior','eligible','strict_a','strict_d','routine_complete','routine_wide','mirrored','weak','dns_half','dns_cond')
OUTPUTS=('first_joint','second_audit','second_dns','second_joint','conditional','strict_plus','expanded','expanded_review',
         'paired_audit','paired_half','paired','wide_history')
def build():
 rules={
 'gate':"obs['prior'] and obs['eligible']",
 'tx':"obs['strict_a'] or obs['routine_complete']",
 'first_joint':"obs['prior'] and not (nodes['gate'] and (obs['strict_a'] or obs['strict_d']))",
 'second_audit':"obs['prior'] and not (nodes['gate'] and nodes['tx'])",
 'second_dns':"obs['prior'] and not (nodes['gate'] and obs['dns_half'])",
 'second_joint':"nodes['second_audit'] and nodes['second_dns']",
 'conditional':"nodes['second_audit'] and not (nodes['gate'] and obs['dns_cond'])",
 'paired_audit':"nodes['second_audit'] and not (nodes['gate'] and obs['mirrored'])",
 'paired_half':"nodes['paired_audit'] and nodes['second_dns']",
 'paired':"nodes['paired_audit'] and nodes['conditional']",
 'wide_history':"nodes['paired'] and not (nodes['gate'] and obs['weak'])",
 'strict_plus':"nodes['first_joint'] and not (nodes['gate'] and nodes['tx'])",
 'expanded':"nodes['conditional'] and not (nodes['gate'] and (obs['routine_wide'] or obs['mirrored']))",
 'expanded_review':"nodes['expanded'] and not (nodes['gate'] and obs['weak'])"}
 return validate_spec(dict(version=2,name='Full audit history and conditional DNS evidence / offline',jev_model='upstream APT-Jev',
    nodes=[dict(id=k,kind='expression',expression=v) for k,v in rules.items()],
    output='{'+', '.join(f"'{k}': nodes['{k}']" for k in OUTPUTS)+'}'))
@lru_cache(maxsize=1)
def table():
 t=np.zeros((2**len(KEYS),len(OUTPUTS)),dtype=bool)
 runtime=PipelineRuntime(build(),None,max_workers=1)
 for i in range(len(t)):
  obs={k:bool((i>>bit)&1) for bit,k in enumerate(KEYS)}
  a=runtime.run(obs)['output']
  if set(a)!=set(OUTPUTS) or any(type(v)!=bool for v in a.values()):raise ValueError('graph schema')
  t[i]=[a[k] for k in OUTPUTS]
 t.flags.writeable=False
 return t
def evaluate(facts):
 if set(facts)!=set(KEYS):raise ValueError('incomplete observation')
 flags=np.zeros(len(facts['prior']),'u2')
 for i,k in enumerate(KEYS):
  v=facts[k]
  if v.dtype!=bool or v.shape!=flags.shape:raise ValueError('bad boolean column')
  flags |= v.astype('u2')<<i
 z={k:table()[flags,j] for j,k in enumerate(OUTPUTS)}
 x=facts
 a=x['strict_a']|x['routine_complete'];d=x['dns_half']
 rm=x['prior']&x['eligible']
 joint=a|x['dns_cond']
 ex=joint|x['routine_wide']|x['mirrored']
 for key,mask in dict(first_joint=x['strict_a']|x['strict_d'],second_audit=a,second_dns=d,
        second_joint=a|d,conditional=joint,strict_plus=a|x['strict_d'],expanded=ex,expanded_review=ex|x['weak'],
        paired_audit=a|x['mirrored'],paired_half=a|d|x['mirrored'],paired=joint|x['mirrored'],wide_history=joint|x['mirrored']|x['weak']).items():
  if np.any(z[key]!=(x['prior']&~(rm&mask))):raise ValueError('reference conflict: '+key)
 return z,flags
