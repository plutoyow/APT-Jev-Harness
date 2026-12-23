"""Prepare time-ordered batches in an isolated output directory."""
import argparse,sys
from concurrent.futures import ProcessPoolExecutor
from collections import Counter
from apt_jev.shadow.core import *
from apt_jev.shadow.gate_checkpoint import DurableGate
from apt_jev.shadow.review_live import HISTORY
from apt_jev.shadow.review import FEATURES, CONTEXT, EXTRA
from .source import batches,catalog

import zstandard as zst

def wall():return time.time_ns()//1000

class LiveFeatures:
    def __init__(self,scope):
        from .history import History
        from .evidence import Evidence
        self.h=History(scope)
        self.e=Evidence(scope)
        self.gate=DurableGate()

    def observe(self,batch):
        begin=now()
        g=self.gate.apply(batch)
        a=now()
        rows=[(x[2],x[3],x[5],x[6]) for x in batch]
        base=self.h.observe(rows,g,prepared=batch)
        b=now()
        x=self.e.observe(rows,g,base,watermark_us=batch[-1][0]*1000+999)
        mask=g['gate']
        n=int(mask.sum())
        check(base.keys()==set(FEATURES+CONTEXT+EXTRA) and not (base.keys()&x.keys()),'unrecognized history')
        h=dict(**base,**x,sid=g['sid'][mask],source=np.asarray([r[1] for r in rows])[mask],
               observed_us=np.full(n,wall(),'i8'))
        check(h.keys()==HISTORY,'wrong history fields '+str(h.keys()^HISTORY))
        for k,arr in h.items():
            check(arr.shape==(n,) and arr.dtype.kind not in 'OV','wrong history dimensions '+k)
            if arr.dtype.kind in 'if':check(np.isfinite(arr).all(),'invalid feature '+k)
        check(h['text'].dtype==np.float32,'lexical precision')
        check(not (h['audit']&~h['audit_wide']).any(),'audit conflict')
        return rows,g,h,dict(gate_s=a-begin,base_s=b-a,evidence_s=now()-b)

def save_pack(path,raw,h,gate,rows,events,model_id):
    mask=gate['gate']
    indices=np.flatnonzero(mask)
    # Original row text goes to the reviewer. Only the model sees the run-specific transform.
    items=[]
    for i in indices:
        sid,src,body,stream=rows[i]
        model=body
        check(type(model)==str and model,'empty model input')
        items.append([body,raw[i] if raw[i]!=body else None,model if model!=body else None,stream])
    v=zst.ZstdCompressor(level=1).compress(orjson.dumps(items))
    # No full source text is persisted for rejected rows. Every accepted text stays traceable.
    savez(path,**h,_reason=gate['reason'][mask],_payload=np.frombuffer(v,dtype='u1'),
          _ordinal=gate['ordinal'][mask],_at=indices,_ms=gate['millis'][mask],
          _all_sid=gate['sid'],_all_ord=gate['ordinal'],_all_gate=mask)

def prepare(args):
    r,run_id,model_id=args
    s=r['scene'];d=r['dataset']
    begin=now();us=wall()
    stats=Counter()
    folder=WORK/run_id/'spool'/s
    folder.mkdir(parents=True,exist_ok=False)
    service=LiveFeatures(d+'/'+s)
    stats['init_s']=now()-begin
    start=now()
    cnt=0
    for j,(events,texts) in enumerate(batches(r,stats)):
        check(not (WORK/run_id/'pause').exists(),'interrupted before next input pack')
        stats['read_s']+=now()-start
        obs=wall()
        rows,g,h,t=service.observe(events)
        stats.update(t)
        before=now()
        f=folder/('%06d.npz'%j)
        save_pack(f,texts,h,g,rows,events,model_id)
        n=len(h['sid'])
        cnt+=len(rows)
        rec=dict(scene=s,dataset=d,run_id=run_id,model_id=model_id,index=j,rows=len(rows),admitted=n,
                 raw_ready_us=obs,watermark=events[-1][0],sid=dig(h['sid']),path=f.name,
                 sha=sha(f),timing=t,ready_us=wall())
        save(f.with_suffix('.json'),rec)
        stats['out_s']+=now()-before;stats['admitted']+=n;stats['packs']+=1
        stats['max_rows']=max(stats['max_rows'],len(rows))
        stats['max_tail']=max(stats['max_tail'],len(service.gate.tail))
        start=now()
    check(cnt==r['rows']==stats['rows'] and cnt>0,'producer not complete')
    out=dict(scene=s,dataset=d,run_id=run_id,model_id=model_id,begin_us=us,end_us=wall(),
             wall_s=now()-begin,**stats)
    save(folder/'done.json',out)
    print('producer',s,cnt,stats['admitted'],round(out['wall_s'],3),flush=True)
    return out
