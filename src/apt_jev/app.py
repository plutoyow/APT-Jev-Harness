"""Single-model offline runner. All mutable files live beneath SHADOW_HOME."""
import argparse
import hashlib
import json
import os
import re
import sys
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from .shadow.core import ROOT, WORK, check, sha, read, save, locked, now, atomic

APP = Path(__file__).resolve().parents[2]
LOCK = APP/'configs/release.json'
VERSION = '1.0.0'


def trusted():
    # Verify runtime assets before importing the model loaders.
    check(os.environ.get('PYTHONHASHSEED') == '42', 'PYTHONHASHSEED=42 required')
    for line in (APP/'RUNTIME.sha256').read_text().splitlines():
        digest, name = line.split('  ', 1)
        path = APP/name
        check(not path.is_symlink() and path.resolve().is_relative_to(APP)
              and path.is_file() and sha(path) == digest, 'unexpected runtime asset: '+name)
    cfg = read(LOCK)
    from .links import BASE
    check(cfg['version']==VERSION and cfg['model']=='APT-Jev' and cfg['threshold']==BASE
          and cfg['harness']=='APT-Jev Harness' and cfg['budget']==8192, 'unrecognized release')
    return cfg


def describe(specs):
    return [{k:q[k] for k in ('scene','dataset','rows','digest','source_ids')} for q in specs]


def intake(root, specs, workers, resume):
    from .online.ingress import prepare,wall
    marker = root/'input_seal.json'
    if marker.exists():
        check(resume, 'existing spool requires --resume')
        seal = read(marker)
        check(sha(marker)==read(root/'input_receipt.json')['sha'], 'input seal mismatch')
        check(seal['run_id']==root.name and seal['model_id']=='APT-Jev', 'wrong spool')
        return seal
    start=wall()
    jobs=[]
    ready=[]
    for spec in specs:
        s=spec['scene']
        folder=root/'spool'/s
        if folder.exists():
            check(resume,'spool already exists')
            if (folder/'done.json').exists():
                ready.append(read(folder/'done.json'))
                continue
            # Never mix incomplete state with a fresh domain.
            check(not (root/'scores').exists(), 'partial input with scores')
            folder.rename(root/('incomplete-'+str(wall())+'-'+s))
        jobs.append((spec,root.name,'APT-Jev'))
    if jobs:
        with ProcessPoolExecutor(min(workers,len(jobs))) as pool:
            for future in as_completed([pool.submit(prepare,j) for j in jobs]):
                record=future.result()
                ready.append(record)
                print('input',record['scene'],record['rows'],record['admitted'],flush=True)
    counts={m['scene']:m['rows'] for m in specs}
    check(len(ready)==len(specs) and {r['scene']:r['rows'] for r in ready}==counts,'missing domain')
    check(all(r['run_id']==root.name and r['model_id']=='APT-Jev' for r in ready),'bad producer metadata')
    totals={k:sum(a.get(k,0) for a in ready) for k in
            ('rows','admitted','packs','raw_bytes','source_sort_s','gate_s','base_s','evidence_s','out_s')}
    end=wall()
    data=dict(run_id=root.name,model_id='APT-Jev',begin_us=start,end_us=end,workers=workers,
              wall_s=(end-start)/1e6,totals=totals,scenes=sorted(ready,key=lambda x:x['scene']))
    save(marker,data)
    save(root/'input_receipt.json',dict(sha=sha(marker)))
    return data


def inspect_spool(root, specs, seal):
    """Check fresh ID and ordinal coverage before allocating any GPU."""
    import numpy as np
    from .shadow.core import dig
    sealed={x['scene']:x for x in seal['scenes']}
    for spec in specs:
        key=spec['scene']
        folder=root/'spool'/key
        m=sealed[key]
        check(m==read(folder/'done.json') and m['rows']==spec['rows'] and m['dataset']==spec['dataset'],'wrong scope')
        seen=np.zeros(m['rows'],dtype=bool)
        ids=np.empty(m['rows'],'S40')
        count=0
        for i in range(m['packs']):
            f=folder/('%06d.npz'%i)
            record=read(f.with_suffix('.json'))
            check(record['run_id']==root.name and record['scene']==key and record['dataset']==m['dataset']
                  and record['index']==i and record['model_id']=='APT-Jev' and record['sha']==sha(f),'invalid spool manifest')
            with np.load(f,allow_pickle=False) as z:
                idx=z['_all_ord'];a=z['_all_sid'];mask=z['_all_gate']
                check(len(idx)==record['rows']==len(np.unique(idx)) and (idx>=0).all() and not seen[idx].any(),
                      'duplicate input ordinal')
                check(mask.dtype==bool and mask.shape==idx.shape==a.shape and np.array_equal(idx[mask],z['_ordinal'])
                      and np.array_equal(a[mask],z['sid']) and dig(a[mask])==record['sid']
                      and int(mask.sum())==record['admitted'],'changed admissions')
                seen[idx]=True
                ids[idx]=a
                count+=int(mask.sum())
        check(count==m['admitted'] and seen.all() and dig(ids)==spec['source_ids'],'incomplete spool')


def publish(root):
    """Validate every signed microbatch, then atomically publish a single JSONL."""
    from .shadow import delivery
    seal=read(root/'sealed.json')
    check(seal['source_sha']==sha(root/'input_seal.json') and seal['release']=='APT-Jev','unbound final seal')
    counts=dict(rows=0,admitted=0,base=0,alerts=0,groups=0)
    path=root/'events.jsonl'
    with atomic(path) as stream:
        for key,digest in sorted(seal['receipts'].items()):
            receipt=root/'commits'/key
            check(sha(receipt)==digest,'invalid commit receipt')
            rec=read(receipt)
            check(key==rec['scene']+'/'+rec['batch']+'.json' and sha(receipt.with_suffix('.npz'))==rec['prediction'],
                  'invalid committed record')
            folder=root/'delivery'/rec['dataset']/rec['scene']/rec['batch']/'r1'
            ready=folder/'manifest.ready.json'
            check(sha(ready)==rec['manifest'],'invalid delivery receipt')
            meta=read(ready)
            delivery.verify(folder,meta)
            check(meta['review_applied'] and meta['counts']['final_positive']==rec['alerts'],'inconsistent APT-Jev Harness delivery')
            with (folder/'events.jsonl').open('rb') as f:
                for block in iter(lambda:f.read(1048576),b''):
                    stream.write(block)
            for k in counts:counts[k]+=rec[k]
        check(all(seal[k]==v for k,v in counts.items()) and seal['batches']==len(seal['receipts']),'export counts')
    return {**counts,'file':path.name,'sha256':sha(path),'release':VERSION,
            'batches':seal['batches'],'score_s':seal['score_s'],'review_s':seal['review_s'],
            'threshold':read(LOCK)['threshold'],'resumed':seal['resumed'],'sealed_sha256':sha(root/'sealed.json')}


def execute(args,root):
    from .online import dispatch,engine,source
    from .online.ingress import wall
    begin=wall()
    if (root/'complete.json').exists():
        check(args.resume, 'completed run, use new run id')
        verify(root)
        return
    specs=source.catalog(args.input)
    binding=dict(config=sha(LOCK),runtime=sha(APP/'RUNTIME.sha256'),sources=describe(specs),
                 txt=os.environ.get('APT_JEV_TXT')=='1')
    slot=root/'identity.json'
    if slot.exists():
        check(args.resume and read(slot)==binding,'run exists or release/input changed')
    else:
        check(not args.resume and not root.exists(),'new run id required')
        save(slot,binding)
    check(not (root/'pause').exists(),'paused, remove pause marker to resume')
    seal=intake(root,specs,args.workers,args.resume)
    inspect_spool(root,specs,seal)
    print('PREPARED',seal['totals'],flush=True)
    if args.action=='prepare':return
    if not (root/'sealed.json').exists():
        dispatch.warm()
        with engine.open_engine(args.device) as gpu:
            check(gpu.contract['weights_sha256']==read(LOCK)['weights_sha256'],'unexpected model')
            save(root/'session.json',dict(start_us=begin,scoring_us=wall(),engine=gpu.contract,
                                        startup=gpu.startup,device=args.device))
            dispatch.dispatch(root,gpu,None,'APT-Jev',args.resume,specs=specs)
    result=publish(root)
    end=wall()
    result.update(input_sha256=sha(slot),begin_us=begin,end_us=end,session_s=(end-begin)/1e6,
                  input_s=seal['wall_s'],run_id=args.run_id)
    save(root/'complete.json',result)
    print('COMPLETE',json.dumps(result,ensure_ascii=False),flush=True)


def verify(root):
    data=read(root/'complete.json')
    check(data['sha256']==sha(root/'events.jsonl') and data['sealed_sha256']==sha(root/'sealed.json')
          and sha(root/'identity.json')==data['input_sha256'] and data['release']==VERSION,'invalid delivery')
    print('VERIFIED',json.dumps(data,ensure_ascii=False))


def main():
    parser=argparse.ArgumentParser(description='APT-Jev V1.0.0 | Offline log screening')
    parser.add_argument('action',choices=['run','prepare','validate','verify','preflight','status'])
    parser.add_argument('--input',default=os.getenv('APT_JEV_INPUT','/input'))
    parser.add_argument('--run-id',default='default')
    parser.add_argument('--workers',type=int,choices=range(1,9),default=4)
    parser.add_argument('--device',type=int,default=0)
    parser.add_argument('--resume',action='store_true')
    parser.add_argument('--txt',action='store_true',help='also write per-batch events.txt')
    args=parser.parse_args()
    check(re.fullmatch('[A-Za-z0-9_-]{1,60}',args.run_id),'bad run id')
    check(ROOT!=APP and ROOT!=Path('/'),'set SHADOW_HOME to a writable output volume')
    os.environ['APT_JEV_TXT']='1' if args.txt else '0'
    os.umask(0o077)
    for sub in ('tmp','work','status'):(ROOT/sub).mkdir(exist_ok=True,parents=True)
    root=WORK/args.run_id
    if args.action=='status':
        for name in ('complete','progress','input_seal','identity'):
            path=root/(name+'.json')
            if path.exists():
                rec=read(path)
                print(name, json.dumps(rec.get('totals',rec),ensure_ascii=False))
                return
        raise ValueError('run not found')
    trusted()
    if args.action=='verify':return verify(root)
    if args.action=='validate':
        from .online.source import catalog
        print(json.dumps(describe(catalog(args.input)),ensure_ascii=False))
        return
    if args.action=='preflight':
        from .online import engine,dispatch
        from .online.ingress import LiveFeatures
        dispatch.warm()
        LiveFeatures('local/selftest')
        report=engine.preflight()
        print('CPU READY',report['contract']['weights_sha256'],report['report']['samples'])
        return
    with locked('run-'+args.run_id):execute(args,root)

if __name__=='__main__':
    main()
