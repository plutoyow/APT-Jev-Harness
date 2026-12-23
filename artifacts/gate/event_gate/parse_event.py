"""Label-independent event features from the frozen B request. No annotations needed.

Return UTC second, host, kind, actor, object, detail, transaction, priority.
Scope joins by dataset + scenario; audit transactions also require source_file.
Do not coalesce unknown timestamps. Non-transaction sources use an empty transaction.
"""
import calendar
import hashlib
import html
import json
import re
from datetime import datetime
from functools import lru_cache

_AUDIT = re.compile(r'\btype=([^\s]+)\s+msg=audit\(((\d+)(?:\.\d+)?:\d+)\):?\s*')
_AFIELD = re.compile(r'\b(pid|ppid|uid|acct|auid|exe|comm|name|syscall|SYSCALL|cwd|op|success|res|unit|addr|nametype|dev|inode|item|a0)=(?:"([^"]*)"|([^\s]+))')
_EVENT = re.compile(r'<EventID\b[^>]*>(\d+)<')
_TIME = re.compile(r"""SystemTime=['"]([0-9T: -]{19})""")
_COMP = re.compile(r'<Computer>([^<]+)')
_FIELDS = re.compile(r"""<Data\s+Name=['"]([^'"]+)['"]\s*>([^<]*)""")
_LOG = re.compile(r'^(?:<\d+>\d+\s+)?(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?\s+(\S+)\s+(\S+)\s*(.*)',re.S)
_WEB = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)]\s+"(\S+)\s+(\S+)[^"]*"\s+(\d+)')
_PRI = {'EXECVE':100,'PROCTITLE':95,'SYSCALL':75,'SOCKADDR':67,'PATH':60,'CWD':40}
_ZKEYS = {
    'dns': ('proto','query','qtype_name','rcode_name','answers'),
    'http': ('method','host','uri','status_code','user_agent'),
    'ssl': ('server_name','version','cipher','established','validation_status'),
    'ssh': ('auth_success','client','server','direction'),
    'files': ('source','filename','mime_type','sha256','md5','fuid'),
    'smtp': ('mailfrom','rcptto','subject','msg_id'),
    'dhcp': ('mac','assigned_addr','host_name','domain','msg_types'),
    'kerberos': ('client','service','request_type','success','error_msg'),
    'smb_files': ('action','path','name','size'),
    'smb_mapping': ('path','service','share_type'),
    'dce_rpc': ('endpoint','operation','named_pipe'),
    'ntlm': ('username','hostname','domainname','success'),
    'weird': ('name','addl','notice'),
    'quic': ('server_name','version','client_protocols'),
}

def _s(x):
    return x if type(x) is str else ('' if x is None else str(x))

def _digest(s):
    return hashlib.blake2s(s.encode('utf-8','surrogatepass'),digest_size=12).hexdigest()

@lru_cache(1024)
def _host(sf):
    p=sf.replace('\\','/').split('/')
    return (p[-3] if len(p)>2 and p[-2]=='bash_history' else p[-2] if len(p)>1 else sf).lower()

@lru_cache(32768)
def _time(s):
    try:
        return calendar.timegm(datetime.fromisoformat(s).utctimetuple())
    except (ValueError,OverflowError):
        return 0

@lru_cache(32768)
def _webtime(s):
    try:
        return int(datetime.strptime(s,'%d/%b/%Y:%H:%M:%S %z').timestamp())
    except (ValueError,OverflowError):
        return 0

def _pid(x):
    x=_s(x).strip().lower()
    if not x: return ''
    try: return str(int(x,16 if x.startswith('0x') else 10))
    except ValueError: return ''

def _audit(s,sf):
    m=_AUDIT.match(s) or _AUDIT.search(s)
    if not m: return
    k,tr,sec=m.groups()
    body=s[m.end():]
    if k=='PROCTITLE':
        a=''; obj=body.partition('=')[2].strip('"'); detail=''
    elif k=='EXECVE':
        match=_AFIELD.search(body)
        a=''; obj=(match[2] or match[3] or '') if match else ''; detail=body
    elif k=='CWD':
        a=''; obj=body.partition('=')[2].strip('"'); detail=''
    else:
        v={f:u or w for f,u,w in _AFIELD.findall(body)}
        a=v.get('pid','')
        if k=='SYSCALL':
            obj=v.get('exe') or v.get('comm','')
            detail='/'.join((v.get('SYSCALL',v.get('syscall','')),v.get('success',''),v.get('uid',''),v.get('ppid','')))
        elif k=='PATH':
            obj=v.get('name',''); detail='/'.join((v.get('nametype',''),v.get('dev',''),v.get('inode',''),v.get('item','')))
        else:
            obj=v.get('unit') or v.get('acct') or v.get('exe') or v.get('addr','')
            detail=_digest(body)
    return int(sec),_host(sf),k,a,obj,detail,tr,_PRI.get(k,50)

def _windows(src,s):
    eid=_EVENT.search(s); tm=_TIME.search(s); cm=_COMP.search(s)
    if not eid or not tm or not cm: return
    ts=_time(tm[1]); h=cm[1].lower(); k=eid[1]
    v=dict(_FIELDS.findall(s)); g=v.get
    sys=src=='windows.sysmon'
    if (sys and k=='1') or (not sys and k=='4688'):
        pid=_pid(g('ProcessId' if sys else 'NewProcessId'))
        image=html.unescape(g('Image' if sys else 'NewProcessName','')).strip().lower()
        if not pid or not image: return
        cmd=html.unescape(g('CommandLine',''))
        return ts,h,'process.create',pid,image,cmd,'',(85 if sys else 65)+(15 if cmd and cmd!='-' else 0)
    if (sys and k=='3') or (not sys and k=='5156'):
        a=(g('Image') or g('Application','')).lower()
        dest=g('DestinationIp') or g('DestAddress','')
        port=g('DestinationPort') or g('DestPort','')
        addr=g('SourceIp') or g('SourceAddress','')
        if not a or not dest or not port or not addr: return
        return ts,h,k,a,dest+':'+port,'/'.join((addr,g('Protocol',''),g('Initiated') or g('Direction',''))),'',55
    if sys:
        a=(g('Image') or g('SourceImage','')).lower()
        obj=(g('TargetFilename') or g('TargetObject') or g('TargetImage') or g('ImageLoaded') or g('QueryName') or '').lower()
        detail='|'.join(g(f,'') for f in ('ProcessGuid','SourceProcessGUID','SourceProcessGuid','TargetProcessGUID','TargetProcessGuid','EventType','GrantedAccess','Details','QueryStatus','QueryResults','User','Hashes','StartAddress'))
    else:
        a=(g('SubjectUserName') or g('TargetUserName') or g('ProcessName','')).lower()
        obj=(g('ServiceName') or g('TargetServerName') or g('ProcessName') or g('TargetUserName') or '').lower()
        detail='|'.join(g(f,'') for f in ('TargetDomainName','SubjectDomainName','SubjectLogonId','TargetLogonId','LogonType','IpAddress','WorkstationName','Workstation','Status','SubStatus','PrivilegeList','ProcessId','NetworkAddress'))
    if not a or not obj: detail=_digest(s)
    return ts,h,k,a,obj,detail,'',55

def _ecar(v):
    ts=int(v['timestamp_ms'])//1000; h=_s(v['hostname']).lower()
    k=(v['object']+'.'+v['action']).lower(); p=v.get('properties') or {}
    if k=='flow.connect':
        a=_s(p['src_ip']); obj=_s(p['dst_ip'])+':'+_s(p['dst_port'])
        detail=_s(p['protocol'])+'/'+_s(p.get('direction'))
    elif k=='process.create':
        a=_pid(v.get('pid')); obj=_s(p.get('image_path')).lower(); detail=_s(p.get('command_line'))
    else:
        a=_s(p.get('image_path') or v.get('principal') or v.get('actorID') or v.get('pid')).lower()
        obj=_s(p.get('file_path') or p.get('registry_key') or p.get('target_image_path') or p.get('target_process_uuid') or p.get('src_ip') or v.get('objectID')).lower()
        detail='|'.join(_s(f) for f in (v.get('pid'),p.get('command_line'),p.get('registry_value'),p.get('target_pid'),p.get('granted_access'),p.get('outcome'),p.get('logon_id')))
    if not h or not a or not obj: return
    return ts,h,k,a,obj,detail,'',80 if p.get('command_line') else 55

def _zeek(src,v,s):
    ts=int(float(v['ts'])); k=src[5:]
    if k=='conn':
        host=_s(v['id.orig_h']); a=_s(v['id.resp_h']); obj=_s(v['id.resp_p'])
        if not host or not a or not obj: return
        detail='/'.join((_s(v.get('proto')),_s(v.get('service')),_s(v.get('conn_state'))))
        return ts,host,k,a,obj,detail,'',55
    host=_s(v.get('id.orig_h') or v.get('tx_hosts') or v.get('client_addr') or v.get('peer'))
    a=_s(v.get('id.resp_h') or v.get('rx_hosts') or v.get('server_addr'))
    obj=_s(v.get('id.resp_p') if 'id.resp_p' in v else v.get('id') or v.get('fuid'))
    keys=_ZKEYS.get(k)
    detail='|'.join(_s(v.get(f)) for f in keys) if keys else ''
    if not host or not a or not detail.strip('|'): detail=_digest(s)
    return ts,host,k,a,obj,detail,'',55

def parse(source: str, log: str, source_file: str) -> tuple:
    s=log if type(log) is str else _s(log)
    row=None
    try:
        if source=='linux.audit': row=_audit(s,source_file)
        elif source=='windows.ecar': row=_ecar(json.loads(s))
        elif source in ('windows.sysmon','windows.security'): row=_windows(source,s)
        elif source.startswith('zeek.'): row=_zeek(source,json.loads(s),s)
        elif source=='linux.bash_history':
            head,_,cmd=s.partition('\n')
            if head[1:].isdigit() and cmd: row=(int(head[1:]),_host(source_file),'shell',source_file,cmd,'','',80)
        elif source=='linux.syslog':
            m=_LOG.match(s)
            if m: row=(_time(m[1]+('' if m[2] in (None,'Z') else m[2])),m[3].lower(),'syslog',m[4],_digest(m[5]),'','',45)
        elif source=='web.access':
            m=_WEB.match(s)
            if m: row=(_webtime(m[2]),_host(source_file),'access',m[1],m[4],m[3]+'/'+m[5],'',55)
    except (KeyError,TypeError,ValueError,AttributeError,OverflowError,RecursionError):
        pass
    return row or (0,_host(source_file or ''),source+'.unparsed','','',_digest(s),'',0)
