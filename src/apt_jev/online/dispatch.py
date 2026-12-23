"""Durable per-domain FIFO, bounded GPU submissions, small independent commits.
No old scores and no features outside the current run are ever loaded.
"""
from collections import Counter
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import zstandard as zst
from apt_jev.shadow.core import *
from apt_jev.shadow import review_live,site_batch,delivery,review
from .source import catalog
from .ingress import wall

BATCH=512
POLICY=Path(__file__).resolve().parents[3]/'artifacts/policy.json'
def warm():
    review.overlay.native_table()
    review.transaction_refinement.table()
    review.residual_policy.table()
    review.residual_review.table()
    review.evidence_review.all_states()

class Pack:
    def __init__(self,path,meta):
        check(sha(path)==meta['sha'],'corrupt queue entry')
        with np.load(path,allow_pickle=False) as z:
            self.h={k:z[k] for k in review_live.HISTORY}
            self.records=orjson.loads(zst.ZstdDecompressor().decompress(z['_payload'].tobytes()))
            self.at=z['_at']
            self.reason=z['_reason']
            self.ordinal=z['_ordinal']
        self.n=n=len(self.h['sid'])
        check(len(self.records)==n==meta['admitted'] and dig(self.h['sid'])==meta['sid'],'corrupt packet')
        check(not n or (np.diff(self.at)>0).all() and (self.reason!=0).all(),'bad route order')
        self.meta=meta

    def take(self,start,baseline=False):
        check(0<=start<self.n or start==self.n==0,'invalid slice')
        stop=min(self.n,start+BATCH)
        span=slice(start,stop)
        right=self.meta['rows'] if stop==self.n else int(self.at[stop-1])+1
        left=0 if not start else int(self.at[start-1])+1
        h={k:a[span] for k,a in self.h.items()}
        records=self.records[span]
        states=[];raw=[];model=[];streams=[]
        for src,(body,original,request,stream) in zip(h['source'].tolist(),records,strict=True):
            states.append(dict(source=src,log=body))
            raw.append(body if original is None else original)
            model.append(dict(source=src,log=body if baseline or request is None else request))
            streams.append(stream)
        sid=h['sid']
        request_sha=hashlib.sha256(sid.tobytes()+orjson.dumps(model)).hexdigest()
        return dict(batch='%06d_%05d'%(self.meta['index'],start//BATCH),ids=sid,states=states,raw=raw,request=model,
                    streams=np.array(streams,'i4'),ordinal=self.ordinal[span],reason=self.reason[span],h=h,
                    start=start,stop=stop,count=right-left,request_sha=request_sha,meta=self.meta)

class Lane:
    def __init__(self,root,spec):
        self.root=root;self.s=spec['scene'];self.d=spec['dataset']
        self.dir=root/'spool'/self.s
        self.input_name=root.name
        self.baseline=True
        self.ptr=self.index=0
        self.data=None
        self.finished=False
        self.window=review_live.ReviewWindow(self.d+'/'+self.s,POLICY,sha(POLICY))
        self.turn=0
        self.wait=None
        self.facts=Counter()

    def poll(self):
        if self.finished:return False
        if self.data is None:
            f=self.dir/('%06d.json'%self.index)
            if not f.exists():
                if (self.dir/'done.json').is_file():
                    done=read(self.dir/'done.json')
                    if done['packs']==self.index:self.finished=True
                    else:check(f.exists() and done['packs']>self.index,'missing sealed spool entry '+self.s)
                return False
            meta=read(f)
            check(meta['index']==self.index and meta['scene']==self.s and meta['run_id']==self.input_name,'crossed queue identity')
            self.data=Pack(f.with_suffix('.npz'),meta)
        if self.wait is None:self.wait=now()
        return True

    def priority(self):
        flags=self.data.reason[self.ptr:self.ptr+BATCH]
        return (int(np.count_nonzero(flags&28)),len(flags))
    def next(self,turn):
        q=self.data.take(self.ptr,self.baseline)
        self.turn=turn;self.wait=None
        self.ptr=q['stop']
        if self.ptr==self.data.n:
            self.index+=1;self.ptr=0;self.data=None
        return q

def pick(lanes,turn,clock):
    # Keep admission order inside each domain. Every fourth turn goes to
    # the least recently served head, also enforced at 120 s of head wait.
    oldest=min(lanes,key=lambda a:(a.turn,a.wait,a.s))
    if turn%4==0 or clock-oldest.wait>=120:return oldest
    def score(l):
        risk,size=l.priority()
        age=max(0,clock-l.wait)
        return (min(1,risk/max(size,1))+.25*min(1,age/60),-l.turn,l.s)
    return max(lanes,key=score)

def run_score(engine,lane,item,contract,resuming):
    n=len(item['ids'])
    base=lane.root/'scores'/lane.s/item['batch']
    stamp=base.with_suffix('.json');f=base.with_suffix('.npz')
    signature=dict(run_id=lane.root.name,scene=lane.s,batch=item['batch'],sha=item['request_sha'],
                   spool=item['meta']['sha'],contract=contract,n=n)
    if stamp.is_file():
        check(resuming,'unexpected previously scored job')
        record=read(stamp)
        check(record['binding']==signature and record['digest']==sha(f),'invalid resumed request')
        with np.load(f,allow_pickle=False) as z:
            check(np.array_equal(item['ids'],z['sid']),'bad ids')
            return z['p'],record
    before=wall()
    if n:
        p=engine.score(item['request'])
        stats=engine.last.copy()
    else:
        p=np.empty(0,'f8');stats=dict(rows=0,score_s=0.)
    finish=wall()
    check(p.shape==(n,) and p.dtype==np.float64 and np.all(np.isfinite(p)&(p>=0)&(p<=1)),'invalid engine output')
    savez(f,sid=item['ids'],p=p)
    record=dict(binding=signature,digest=sha(f),begin_us=before,done_us=finish,stats=stats)
    save(stamp,record)
    return p,record

def commit(lane,item,p,record,release):
    start=now()
    root=lane.root
    sid=item['ids']
    t=record['done_us']
    # Use real score completion, all witnesses must have been observed by this time.
    result=site_batch.publish_batch(lane.window,item['batch'],sid,item['states'],item['raw'],p,t,t,
            history=item['h'],root=root/'delivery',streams=item['streams'],reason=item['reason'],
            release=release,raw_count=item['count'],txt=os.getenv('APT_JEV_TXT')=='1')
    check(result['mode']=='site' and result['manifest']['review_applied'],'degraded decision')
    folder=result['folder']; m=result['manifest']
    verdict=result['site']
    exported=np.zeros(len(sid),bool)
    lookup={s.decode():i for i,s in enumerate(sid)}
    check(len(lookup)==len(sid),'duplicate key')
    with (folder/'events.jsonl').open('rb') as rows:
        for line in rows:
            group=orjson.loads(line)
            check(group['mode']=='site' and group['scope']==lane.window.domain and
                  group['batch_id']==item['batch'] and group['hit_count']==len(group['hits']),'mismatched group')
            for hit in group['hits']:
                i=lookup[hit['event_id']]
                check(hit['attack_score']==p[i] and not exported[i] and hit['redacted_log']==item['raw'][i] and
                      hit['score_visible_us']==t and hit['selected'] is True,'handoff mismatch')
                exported[i]=True
    check(np.array_equal(verdict,exported) and int(verdict.sum())==m['counts']['final_positive'],'incomplete handoff')
    alert=int(verdict.sum())
    v={k:result.get(k,np.zeros(0,bool)) for k in ('base','source_history','paired','guarded','verified')}
    check(all(x.shape==sid.shape and x.dtype==bool for x in v.values()),'incomplete stages')
    dest=root/'commits'/lane.s/(item['batch']+'.json')
    prediction=dest.with_suffix('.npz')
    payload=dict(sid=sid,ordinal=item['ordinal'],source=item['h']['source'],exported=exported,**v)
    if dest.is_file():
        orig=read(dest)
        check(sha(prediction)==orig['prediction'] and orig['manifest']==sha(folder/'manifest.ready.json'),'stale publication')
        with np.load(prediction) as z:
            check(all(np.array_equal(a,z[k]) for k,a in payload.items()),'resume decision drift')
        return orig
    savez(prediction,**payload)
    info=dict(dataset=lane.d,scene=lane.s,batch=item['batch'],rows=item['count'],admitted=len(sid),
              alerts=alert,base=int(v['base'].sum()),bytes=m['files'][0]['bytes'],groups=m['groups'],
              score=record,raw_ready_us=item['meta']['raw_ready_us'],ready_us=item['meta']['ready_us'],
              prediction=sha(prediction),manifest=sha(folder/'manifest.ready.json'),review_s=now()-start,
              committed_us=wall())
    save(dest,info)
    return info

def dispatch(root,engine,producer,release,resuming=False,*,specs):
    fingerprint=hashlib.sha256(orjson.dumps(engine.contract,option=orjson.OPT_SORT_KEYS)).hexdigest()
    lanes=[Lane(root,r) for r in specs]
    batches=0;progress=Counter();receipts={};started=now()
    def collect(future):
        if not future:return
        r=future.result()
        key=r['scene']+'/'+r['batch']+'.json'
        check(key not in receipts,'duplicate job')
        receipts[key]=sha(root/'commits'/key)
        for k in ('rows','admitted','alerts','base','bytes','groups'):progress[k]+=r[k]
        progress['batches']+=1
        progress['score_s']+=r['score']['stats']['score_s']
        progress['review_s']+=r['review_s']
        if progress['batches']%5==1:
            save(root/'progress.json',dict(**progress,wall_s=now()-started,updated_us=wall(),engine=dict(engine.metrics)))
            print('committed',release,progress['batches'],progress['rows'],progress['admitted'],round(progress['score_s'],2),flush=True)
    with ThreadPoolExecutor(1) as pool:
        pending=None
        while True:
            if producer is not None:
                check(producer.poll() in (None,0),'producer stopped')
            check(not (root/'pause').exists(),'paused after last committed batch')
            active=[a for a in lanes if a.poll()]
            if not active:
                collect(pending);pending=None
                if all(l.finished for l in lanes):break
                if producer is None or producer.poll()==0:
                    check((root/'input_seal.json').is_file(),'no complete producer')
                    for a in lanes:check((a.dir/'done.json').exists(),'missing producer receipt')
                time.sleep(.12)
                continue
            batches+=1
            lane=pick(active,batches,now())
            item=lane.next(batches)
            check(item['meta']['model_id']==release=='APT-Jev','input release mismatch')
            p,score=run_score(engine,lane,item,fingerprint,resuming)
            collect(pending)
            pending=pool.submit(commit,lane,item,p,score,release)
        collect(pending)
    if producer is not None:check(producer.wait(timeout=120)==0,'source worker')
    source=read(root/'input_seal.json')
    check(source['totals']['rows']==progress['rows']==sum(q['rows'] for q in specs) and
          source['totals']['admitted']==progress['admitted'],'not full coverage')
    end=wall()
    summary=dict(**progress,dispatch_s=now()-started,receipts=receipts,end_us=end,source_sha=sha(root/'input_seal.json'),
                 release=release,engine=engine.contract,session_metrics=engine.metrics,resumed=resuming)
    check(len(receipts)==len(list((root/'commits').glob('*/*.json'))),'unexpected commits')
    save(root/'progress.json',dict(**progress,wall_s=now()-started,updated_us=wall(),engine=dict(engine.metrics)))
    save(root/'sealed.json',summary)
    print('complete',progress,flush=True)
    return summary
