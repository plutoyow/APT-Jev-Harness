"""Atomic offline JSONL/TXT handoff with per-window reconciliation and readback."""
from collections import defaultdict
from apt_jev.cases import group
from apt_jev.parse_event import _AUDIT
from .core import *

SCHEMA='apt.evidence.v1'
def encode(obj):
    return orjson.dumps(obj,option=orjson.OPT_APPEND_NEWLINE)

def group_rows(x,raw,streams):
    # A Linux audit transaction is scoped by domain AND physical stream.
    # Keep transfer/forwarding copies separate without a unique witness.
    keys=x['entity'].copy()
    for i in np.flatnonzero(x['site'] & (x['source']=='linux.audit')):
        match=_AUDIT.search(raw[i])
        if match:
            name=str(streams[i])+'\0'+match[2]
            keys[i]=int.from_bytes(hashlib.blake2b(name.encode(),digest_size=8).digest(),'little') or 1
    return group(x['site'],x['ts'],keys,x['donors'],gap_s=300,max_s=1800)

def split_hits(rows,max_hits=20,byte_limit=64000):
    batch=[];size=0
    for row in rows:
        cost=len(encode(row))
        if batch and (len(batch)>=max_hits or cost+size>byte_limit):
            yield batch
            batch=[];size=0
        batch.append(row);size+=cost
    if batch:yield batch

def counts(raw,admitted,positive):
    return dict(received_unique=raw,quarantine=0,gate_pending=0,not_admitted=raw-admitted,
                admitted=admitted,score_pending=0,review_pending=0,final_negative=admitted-positive,
                final_positive=positive,exported_unique_hits=positive)

def check_counts(c):
    check(all(v>=0 for v in c.values()) and c['received_unique']==c['quarantine']+c['gate_pending']+
          c['not_admitted']+c['admitted'] and c['admitted']==c['score_pending']+c['review_pending']+
          c['final_negative']+c['final_positive'] and c['final_positive']==c['exported_unique_hits'] and
          not any(c[k] for k in ('gate_pending','quarantine','score_pending','review_pending')),'incomplete window')

def publish(folder,meta,records,txt=False):
    ready=folder/'manifest.ready.json'
    check_counts(meta['counts'])
    if ready.exists():
        m=read(ready)
        check(all(m[k]==v for k,v in meta.items()),'different revision, new run id required')
        verify(folder,m)
        return m
    files=[]
    path=folder/'events.jsonl'
    with atomic(path) as f:
        n=hits=0
        for record in records:
            check(record['scope']==meta['scope'] and record['batch_id']==meta['batch_id'] and
                  len(record['hits'])==record['hit_count']>0,'bad output record')
            f.write(encode(record));n+=1;hits+=record['hit_count']
        check(hits==meta['counts']['exported_unique_hits'],'missing exports')
    def info(p):
        return dict(path=p.name,bytes=p.stat().st_size,sha256=sha(p))
    files.append(info(path))
    if txt:
        t=folder/'events.txt'
        with path.open('rb') as data,atomic(t) as f:
            for line in data:
                obj=orjson.loads(line)
                f.write(('[%s %s #%s]\n'%(obj['scope'],obj['group_id'],obj['segment'])).encode())
                for a in obj['hits']:
                    f.write(('%s %s %.8f %s '%(a['event_id'],a['source'],a['attack_score'],','.join(a['reasons']))).encode())
                    f.write(encode(a['redacted_log']))
        files.append(info(t))
    final=dict(meta,files=files,segments=n,status='complete',primary=path.name)
    save(ready,final)
    return final

def verify(folder,m):
    check_counts(m['counts'])
    check(m['status']=='complete' and m['primary']=='events.jsonl' and
          [d['path'] for d in m['files']] in (['events.jsonl'],['events.jsonl','events.txt']),'invalid files')
    for f in m['files']:
        p=folder/f['path']
        check(p.stat().st_size==f['bytes'] and sha(p)==f['sha256'],'bad file digest')
