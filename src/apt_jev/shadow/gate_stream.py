"""Incremental event_gate kernel for event-time microbatches.

One state object per trusted domain. Inputs must come from an idempotent,
watermarked source: once a timestamp is committed no earlier or equal epoch
may follow. Never split one timestamp across calls. The replay adapter uses
an external stable merge to simulate that condition on unordered archives.
The kernel retains only key summaries and a rolling temporal tail, with no
ordinal resets at file or batch boundaries. Cumulative key dictionaries are
unbounded over distinct identities, as in the frozen policy.
"""
from collections import defaultdict
import numpy as np
from event_gate import behavior, gate_bank, config, text_risk
from event_gate import audit_route as audit, syslog_route as syslog
from event_gate.gate_raw import models
from event_gate.gate import route, require
from event_gate.parse_event import _AUDIT, parse

# Prepared tuples are clock, physical ordinal, ID, source, seconds, body, stream, keys.
def prepare(i,ident,source,log,stream):
    require(isinstance(ident,str) and 0<len(ident.encode())<=40 and i>=0,'event identifier')
    if source=='linux.audit':
        head=audit.HEADER.match(log)
        m=_AUDIT.search(log)
        ms=int(head[2])*1000+int(((head[3] or '')+'000')[:3]) if head else 0
        return [ms,i,ident,source,int(m[3]) if m else 0,log,stream,None]
    sec=parse(source,log,'')[0]
    keys=gate_bank.safe(source,log)
    return [int(keys[14]),i,ident,source,int(sec),log,stream,keys]

class GateStream:
    def __init__(self):
        self.cfg=config()
        self.text,self.model=models()
        gate_bank.support(-1)
        self.watermark=None
        self.h={k:{} for k in ('edge','common','fine','context','entity','peer','session','pid','network')}
        self.tail=np.empty(0,dtype=behavior.TYPE)
        self.j_tail=np.empty(0,dtype='f8')
        self.l_tail=np.empty(0,dtype='f4')
        self.ecar=None
        self.audit={}
        self.syslog={}

    def cumulative(self,x,cols):
        # Correct the lifetime H_* values truncated by a bounded S_* tail.
        for name,index in self.h.items():
            order=np.argsort(x[name],kind='stable')
            keys=x[name][order]; tm=x['millis'][order]
            begin=np.r_[0,np.flatnonzero(keys[1:]!=keys[:-1])+1]
            end=np.r_[begin[1:]-1,len(keys)-1]
            group=np.repeat(np.arange(len(begin)),end-begin+1)
            old=np.empty((len(begin),3),dtype='i8')
            for j,(k,first,last) in enumerate(zip(keys[begin].tolist(),begin.tolist(),end.tolist())):
                old_n,old_first,old_last=index.get(k,(0,int(tm[first]),0))
                old[j]=(old_n,old_first,old_last)
                if k:index[k]=(old_n+last-first+1,old_first,int(tm[last]))
            count=old[group,0]+np.arange(len(keys))-begin[group]
            age=tm-old[group,1]
            gap=tm-np.roll(tm,1)
            gap[begin]=tm[begin]-old[:,2]
            valid=(keys!=0)&(tm>0)
            stem='H_'+name+'_'
            cols[stem+'count'][order]=np.where(valid,count,-1)
            cols[stem+'age'][order]=np.where(valid,age,-1)
            cols[stem+'gap'][order]=np.where(valid&(count>0),gap,-1)

    def ordinary(self,keys,sec,lex):
        n=len(keys); m=len(self.tail)
        x=np.concatenate((self.tail,keys))
        X,names=gate_bank.materialize(x,-1,np.arange(m,m+n))
        cols=dict(zip(names,X.T,strict=True))
        self.cumulative(keys,cols)
        pick=[names.index(k) for k in self.model.feature_name()]
        j=self.model.predict(np.ascontiguousarray(X[:,pick]),num_threads=1)
        all_j=np.r_[self.j_tail,j];all_lex=np.r_[self.l_tail,lex]
        gate_cols={k:np.r_[np.zeros(m,'f4'),cols[k]] for k in
                   ('T_kind_p','T_kind_n','T_common_p','T_common_n','H_edge_count','H_edge_age')}
        src=x['src']
        linux=(np.zeros(0,bool),np.zeros(int((src==5).sum()),bool))
        reason=route(src,np.r_[np.ones(m,'i8'),sec],x,all_lex,all_j,gate_cols,linux,self.cfg)[m:].copy()
        if self.ecar is not None:
            # A strictly prior ECAR can survive longer than the seed/sequence tail.
            seen=(keys['millis']>self.ecar)&(keys['millis']-self.ecar<=self.cfg['ecar_fresh_ms'])
            reason[seen]&=np.uint8(253)
        e=keys['millis'][(keys['src']==1)&(keys['millis']>0)]
        if len(e):self.ecar=int(e[-1])
        at=max(0,min(len(x)-8,np.searchsorted(x['millis'],int(x['millis'][-1])-30000)))
        self.tail=x[at:].copy()
        self.j_tail=all_j[at:].copy()
        self.l_tail=all_lex[at:].copy()
        return reason,j

    def apply(self,batch):
        """Commit one or more complete event-time buckets in stable order."""
        require(len(batch)>0,'empty batch')
        require(self.watermark is None or batch[0][0]>self.watermark,'late or split clock bucket')
        require(all((a[0],a[1])<(b[0],b[1]) for a,b in zip(batch,batch[1:])),'non-monotonic batch')
        n=len(batch)
        reason=np.zeros(n,'u1')
        ids=np.empty(n,'S40');ordinals=np.empty(n,'i8')
        src=np.empty(n,'u1');ms=np.empty(n,'i8')
        keys=np.empty(n,behavior.TYPE)
        sec=np.zeros(n,'i8')
        refs=np.empty(n,'i4');docs={}
        sy=[];tx={}
        for i,(clock,ordinal,ident,source,second,log,stream,features) in enumerate(batch):
            ids[i]=ident.encode();ordinals[i]=ordinal
            if source=='linux.audit':
                src[i]=4;ms[i]=second*1000
                head=audit.HEADER.match(log)
                match=_AUDIT.search(log)
                key=(stream,match[2]) if stream and match else (0,i)
                fields,rows=tx.setdefault(key,({},[]))
                rows.append(i)
                if head:fields.setdefault(head[1],[]).append(log[head.end():])
                else:fields['malformed']=['']
            else:
                keys[i]=tuple(features)
                src[i]=features[16]
                sec[i]=second
                ms[i]=clock if clock>0 else second*1000
                if src[i]==5:sy.append((syslog.features(log,second),i))
                descriptor=text_risk.describe(source,log)
                refs[i]=docs.setdefault(descriptor,len(docs))
        for (stream,_),(fields,rows) in sorted(tx.items(),key=lambda item:item[1][1][-1]):
            stamp=batch[rows[0]][0]
            f=audit.make_feature(stream,stamp,fields)
            if f[5] or not stamp or audit.early(audit.observe(self.audit,f[4],stamp,600000)[0],8):
                reason[rows]=32
        for (stamp,actor,template,exact,guard),i in sorted(sy,key=lambda pair:pair[0][0]):
            if guard or not stamp or syslog.keep(syslog.observe(self.syslog,template,stamp),4):
                reason[i]=64
        normal=src!=4
        scores=np.ones(n,'f4');temporal=np.zeros(n,'f8')
        if normal.any():
            scores[normal]=text_risk.infer(self.text,list(docs))[refs[normal]]
            flags,j=self.ordinary(keys[normal],sec[normal],scores[normal])
            reason[normal]|=flags
            temporal[normal]=j
        self.watermark=batch[-1][0]
        return dict(ordinal=ordinals,sid=ids,src=src,millis=ms,gate=reason!=0,reason=reason,
                    text=scores,J=temporal)

    def batches(self,events,target=32768):
        require(target>0,'positive batch size')
        buffered=[]
        for event in events:
            if len(buffered)>=target and event[0]>buffered[-1][0]:
                yield self.apply(buffered)
                buffered=[]
            buffered.append(event)
        if buffered:yield self.apply(buffered)

