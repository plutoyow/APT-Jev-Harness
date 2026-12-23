"""APT-Jev Harness CPU service-transaction witnesses on admitted rows. 

Only complete, non-interactive, unprivileged-transition audit bundles are eligible.
A forwarder cannot establish local history or provide the first observation.
Unknown identity, an incomplete bundle or an ambiguous receipt yields no witness.
This is delayed evidence available at PROCTITLE. Keep existing alert guards.
"""
from collections import OrderedDict
from pathlib import Path
import re
import time

import numpy as np

from apt_jev.audit_context import SOURCES, _parse
from apt_jev.audit_behavior import _decode
from apt_jev.audit_routine import _member, _subject
from apt_jev.audit_context_link import _bound, _readonly
from apt_jev.recurring_audit import _fields, _put, _LOADER
from apt_jev.audit_mirror import Bundle

_SEC = 1_000_000
_UNSET = '4294967295'
_PID = re.compile('[1-9][0-9]{0,6}')
_X86 = ('c000003e', '59')


def _unchanged(body):
    f = _fields(body)
    # BPRM_FCAPS may be present even when no capability changes.
    return (set(f) == {'fver','fp','fi','fe','frootid','old_pp','old_pi','old_pe','old_pa','pp','pi','pe','pa'}
            and all(f[k] == '0' for k in ('fver','fp','fi','fe','frootid'))
            and all(re.fullmatch('[a-fA-F0-9]{1,32}', f[k]) and f[k] == f['old_'+k]
                    for k in ('pp','pi','pe','pa')))


def _classify(tx):
    raw = tx.parts
    if len(raw) > 1 and raw[1][0] == 8:
        if not _unchanged(raw[1][1]):
            return None
        raw = raw[:1]+raw[2:]
    if [k for k,_ in raw] != [1,2,3,4,4,4,5]:
        return None
    fields = [_fields(b) for k,b in raw]
    if not all(fields):
        return None
    f = fields[0]
    a = _subject(raw[0][1])
    if not a or a[1:3] != _X86 or a[-1] != 3:
        return None
    ids = a[0]
    if (ids[-2:] != (_UNSET,_UNSET) or _UNSET in ids[:2]
            or not all(k in f for k in ('suid','fsuid','sgid','fsgid'))
            or not all(_PID.fullmatch(f.get(k,'')) for k in ('ppid','pid'))
            or f['pid'] == f['ppid']):
        return None
    exe = a[-2]
    app = exe.rsplit('/',1)[-1]
    argv = _member(5,raw[-1][1])
    args = fields[1]
    if (not argv or len(argv)>6 or len(args)!=len(argv)+1 or args.get('argc')!=str(len(argv))
            or any(not x or _decode(args.get('a'+str(i),''))!=x for i,x in enumerate(argv))):
        return None
    cwd = _member(3,raw[2][1])
    if not cwd or not re.fullmatch(r'/(?:var/(?:lib|cache)(?:/[a-zA-Z0-9_+-]+)*|var/ossec|var/backups|usr(?:/[a-zA-Z0-9_+-]+)*)?',cwd):
        return None
    paths = tuple(_member(4,b) for _,b in raw[3:6])
    if any(not p or p[0]!=str(i) or p[4]!='0100755' or not re.fullmatch('[0-9a-fA-F]+:[0-9a-fA-F]+',p[2])
           or not _PID_INODE.fullmatch(p[3]) or fields[i+3].get('ogid')!='0'
           or fields[i+3].get('cap_frootid','0')!='0' for i,p in enumerate(paths)):
        return None
    if (dict(fields[3],item='1')!=fields[4] or paths[0][1]!=exe or argv[0] not in (exe,app)
            or not _LOADER.fullmatch(paths[2][1]) or paths[2][2:4]==paths[0][2:4]):
        return None
    # Restricted read-only service probes and system workers. No dynamic shell.
    weak = False
    if exe=='/usr/lib/systemd/systemd-userwork':
        if cwd!='/' or len(argv)!=2 or not re.fullmatch('x{8,32}',argv[1]):
            return None
    elif exe in ('/usr/bin/'+app,'/bin/'+app):
        if app=='run-parts':
            if argv[1:] not in (('--list','/etc/dhcp/dhclient-enter-hooks.d'),
                                ('--list','/etc/dhcp/dhclient-exit-hooks.d')):
                return None
        elif app=='sleep' and argv[1:]==('60',):
            weak = True
        elif app=='date' and argv[1:] in (('+%s',),('+%H%M',)):
            weak = True
        elif app=='hostname' and not argv[1:]:
            weak = True
        elif app in ('sort','sed','last') and (app,argv[1:]) in (
                ('sort',('-k','4','-g')),('sed',('1,2d',)),('last',('-n','20'))):
            if cwd!='/var/ossec':
                return None
            weak = True
        elif app=='ps' or not _readonly(app,argv[1:]):
            return None
    else:
        return None
    return (a,cwd,argv,paths),f['pid'],f['ppid'],weak


_PID_INODE = re.compile('[1-9][0-9]{0,19}')


def _observe(bank,key,pid,stamp):
    prior = bank.get(key,())
    if prior and (stamp<=prior[-1][0] or pid in {p for _,p in prior}):
        return 0
    if prior and stamp-prior[-1][0]>6*3600*_SEC:
        prior=()
    if not prior or stamp-prior[-1][0]>=_SEC:
        _put(bank,key,(*prior[-8:],(stamp,pid)))
    if len(prior)>=3 and stamp-prior[0][0]>=60*_SEC:
        return 2
    return int(len(prior)>=2)


def classify(events, n):
    pending,receipts,history = (OrderedDict() for _ in range(3))
    peers,hosts,clock = {},{},{}
    levels = np.zeros(n,'u1')
    previous=-1
    for pos,ordinal,source,text,scope in events:
        if pos<=previous or pos>=n:
            raise ValueError('audit order')
        previous=pos
        item=_parse(source,text)
        if not item:
            continue
        role,body,t,host,boot,serial=item
        native=source==SOURCES[0]
        if not t or (native and (not serial or not scope)) or (not native and not host):
            continue
        stream=source,scope if native else 0,host,boot
        key=stream,serial
        body=body.partition('\x1d')[0].strip()
        clock[stream]=max(clock.get(stream,0),t)
        if not body or len(body)>=1950 or t<clock[stream]:
            _put(pending,key,None,4096)
            continue
        if role==1:
            tx=Bundle(ordinal,t,body,pos)
            _put(pending,key,None if serial and key in pending else tx,4096)
            continue
        tx=pending.get(key)
        if not tx:
            continue
        prev=tx.parts[-1][0]
        if role==8 and prev==1 and _unchanged(body) and 'BPRM_FCAPS' in text and 0<=t-tx.t<=2*_SEC and ordinal-tx.start<=64:
            tx.parts.append((8,body));tx.pos.append(pos)
            continue
        if prev==8 and role==2 and 0<=t-tx.t<=2*_SEC and ordinal-tx.start<=64:
            tx.parts.append((2,body));tx.pos.append(pos)
        elif not tx.add(ordinal,t,role,body,pos):
            pending[key]=None
            continue
        if role!=5:
            continue
        pending[key]=None
        digest=tx.receipt()
        if native:
            result=_classify(tx)
            if result is None:
                continue
            detail,pid,ppid,weak=result
            rank=_observe(history,(stream,detail),pid,t)
            if detail[0][-2]=='/usr/lib/systemd/systemd-userwork':
                rank=min(rank,_observe(history,('parent',stream,detail,ppid),pid,t))
            if weak:
                rank=min(rank,1)
            _put(receipts,digest,None if digest in receipts else (stream,t,serial,rank))
        else:
            row=receipts.get(digest)
            if not row:
                continue
            receipts[digest]=None
            sensor,stamp,ident,rank=row
            if (not 0<=tx.t-stamp<=t-stamp<=2*_SEC or serial and serial!=ident
                    or sensor[2] and sensor[2]!=host or boot and sensor[3]!=boot):
                continue
            e=_bound(peers,sensor,host,t)
            f=_bound(hosts,host,sensor,t)
            if not (e and f):
                continue
        levels[tx.pos]=rank
    return levels
