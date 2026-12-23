"""Supplementary audit evidence for forwarded Audit records lacking a serial.

The native capture is an index of prior execution receipts, never a verdict donor.
Match the entire ordered bundle including PID, argv and path attributes. Require a
unique prior receipt, an already established host/stream correspondence and a
separate history of successful, noninteractive executions on that host. Absence,
multiplicity, corruption or conflict abstains. No backward propagation to native rows.
Only use after the forwarded bundle has ended. Row and event-time limits are
offline bounds, not an ingest-latency measurement.
"""
from collections import OrderedDict
from array import array
import hashlib
import numpy as np
from .audit_context import _parse,SOURCES

class Bundle:
    def __init__(self, i, t, header, at):
        self.start=i
        self.t=t
        self.parts=[(1,header)]
        self.pos=[at]
    def add(self,i,t,r,b,at):
        if not 0<=t-self.t<=2_000_000 or i-self.start>64 or len(self.parts)>=20:
            return False
        prev=self.parts[-1][0]
        if (prev,r) not in ((1,2),(2,3),(3,4),(4,4),(4,5)):
            return False
        self.parts.append((r,b))
        self.pos.append(at)
        return True
    def receipt(self):
        h=hashlib.blake2b(digest_size=24)
        for role,body in self.parts:
            data=body.encode('utf-8')
            h.update(bytes([role])+len(data).to_bytes(4,'little')+data)
        return h.digest()

def routine(tx):
    from .audit_behavior import _call,_part
    _,actor=_call(tx.parts[0][1])
    if actor is None or len(tx.parts)!=4+actor[-1]:
        return None
    argv=None;parts=[]
    for r,b in tx.parts[1:]:
        p=_part(r,b)
        if p is None:return None
        k,args,hashval=p
        if r==2:argv=args
        if r==5 and (not argv or args!=argv):return None
        if r==4 and k!=len(parts)-2:return None
        parts.append(hashval)
    return actor,tuple(parts)

def build(events):
    from pathlib import Path
    from . import audit_behavior
    if hashlib.sha256(Path(audit_behavior.__file__).read_bytes()).hexdigest()!='3e1af21b19be4e85c539e834047f059ecd1fbcb0a28ca547bfb7c8766cc41348':
        raise ValueError('Recheck the transaction parser before projecting receipts')
    ids=array('q'); linked=array('f');consistent=array('f');confirmed=array('f')
    pending=OrderedDict(); receipts=OrderedDict()
    contacts={};peers={};prior=OrderedDict()
    def bind(bank,key,other,t):
        peer,n,last=bank.get(key,(other,0,0))
        if peer!=other:
            bank[key]=(None,0,t)
            return False
        if t<=last:return False
        bank[key]=(other,n+1,t)
        return n>=3
    for i,s,log,scope in events:
        if s not in SOURCES:continue
        native=s=='linux.audit'
        at=-1
        item=_parse(s,log)
        if item is None:continue
        r,b,t,host,_,serial=item
        if not t or (native and (scope<=0 or not serial)) or (not native and not host):
            continue
        if not native:
            at=len(ids)
            ids.append(i);linked.append(0);consistent.append(0);confirmed.append(0)
        key=(scope,serial) if native else ('forward',host)
        b=b.split('\x1d',1)[0].strip()
        if not b or len(b)>=1950:
            pending.pop(key,None)
            continue
        if r==1:
            pending[key]=Bundle(i,t,b,at)
            if len(pending)>4096:pending.popitem(last=False)
            continue
        tx=pending.get(key)
        if tx is None:continue
        if not tx.add(i,t,r,b,at):
            pending.pop(key)
            continue
        if r!=5:continue
        pending.pop(key)
        k=tx.receipt()
        if native:
            # Duplicate complete transactions, even on another stream, cannot vote.
            receipts[k]=(scope,tx.t) if k not in receipts else None
            if len(receipts)>1_000_000:receipts.popitem(last=False)
            continue
        witness=receipts.get(k)
        if not witness:continue
        stream,when=witness
        if not 0<=tx.t-when<=2_000_000:continue
        receipts[k]=None
        for idx in tx.pos:linked[idx]=1.
        ok1=bind(contacts,host,stream,t)
        ok2=bind(peers,stream,host,t)
        if not(ok1 and ok2):continue
        sig=routine(tx)
        if not sig:continue
        name=(stream,host,sig)
        last,first,count=prior.get(name,(0,t,0))
        if t<=last:continue
        if t-last>3_600_000_000:first,count=t,0
        if count>=3 and last-first>=60_000_000:
            for idx in tx.pos:consistent[idx]=1.
        if count>=8 and last-first>=300_000_000:
            for idx in tx.pos:confirmed[idx]=1.
        prior[name]=(t,first,count+1)
        if len(prior)>65536:prior.popitem(last=False)
    return dict(row=np.frombuffer(ids,dtype=np.int64),f2_linked=np.frombuffer(linked,dtype=np.float32),
                f2_consistent=np.frombuffer(consistent,dtype=np.float32),
                f2_confirmed=np.frombuffer(confirmed,dtype=np.float32))
