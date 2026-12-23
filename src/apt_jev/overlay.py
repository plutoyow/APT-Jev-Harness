"""Pure V2 final decision. Only boolean facts cross this boundary, never a SID, label or time.
Generate a complete truth table with original PipelineRuntime. All rows are then exact lookups.
"""
from functools import lru_cache
import numpy as np
from auto_jev.spec import validate_spec
from auto_jev.runtime import PipelineRuntime

KEYS=('candidate','eligible','weak','global_low','audit','retry','query','process','subject','repeat','class_low','risk_low')
OUTPUTS=('strict','extra_history','source_history','ctx_history')
def build_overlay():
    expressions={
      'event': "obs['audit'] or obs['retry'] or obs['query'] or obs['process']",
      'low': "obs['weak'] and obs['global_low']",
      'strict': "obs['candidate'] and not (obs['eligible'] and (nodes['event'] or nodes['low']))",
      'extra_history': "nodes['strict'] and not (obs['eligible'] and (obs['subject'] or obs['repeat']))",
      'source_history': "nodes['extra_history'] and not (obs['eligible'] and obs['weak'] and obs['class_low'])",
      'ctx_history': "nodes['extra_history'] and not (obs['eligible'] and obs['weak'] and obs['risk_low'])",
    }
    return validate_spec(dict(version=2,name='Conditional review / boolean policy / offline',
        jev_model='No additional model calls',
        nodes=[dict(kind='expression',id=k,expression=e) for k,e in expressions.items()],
        output='{'+', '.join(f"'{k}': nodes['{k}']" for k in OUTPUTS)+'}'))

@lru_cache(maxsize=1)
def native_table():
    engine=PipelineRuntime(build_overlay(),None,max_workers=1)
    table=np.zeros((2**len(KEYS),len(OUTPUTS)),bool)
    for i in range(len(table)):
        obs={key:bool(i>>j & 1) for j,key in enumerate(KEYS)}
        answer=engine.run(obs)['output']
        if set(answer)!=set(OUTPUTS) or not all(type(v)==bool for v in answer.values()):
            raise ValueError('bad output contract')
        table[i]=[answer[k] for k in OUTPUTS]
    table.flags.writeable=False
    return table

def execute(columns):
    if columns.keys()!=set(KEYS):
        raise ValueError('incomplete or extraneous observation')
    first=columns['candidate']
    if first.ndim!=1:
        raise ValueError('one dimensional observations required')
    bits=np.zeros(len(first),'u2')
    for j,k in enumerate(KEYS):
        v=columns[k]
        if v.dtype!=bool or v.shape!=first.shape:
            raise ValueError('expected aligned boolean fields')
        bits |= v.astype('u2') << j
    table=native_table()
    return {name:table[bits,j] for j,name in enumerate(OUTPUTS)}, bits

def columns(out, context, extra):
    return dict(candidate=out['candidate'],eligible=out['eligible'],weak=out['p']<.5,
        global_low=out['consensus'],audit=context['audit_repeat'],retry=context['retry'],
        query=context['dns_repeat'],process=context['process_repeat'],
        subject=extra['subject'],repeat=extra['repeat'],class_low=extra['class_low'],risk_low=extra['risk_low'])
