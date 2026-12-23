from pathlib import Path
from functools import lru_cache
from time import perf_counter
import hashlib, json, orjson, re
import numpy as np


from .sources import SOURCE_ID
from .parse_event import _COMP, _EVENT, _FIELDS, _LOG, _WEB, _time

KEYS = ['kind', 'family', 'common', 'fine', 'actor', 'service', 'object', 'entity', 'edge', 'context', 'network', 'session', 'pid', 'peer']

TYPE = np.dtype([(k, 'i8') for k in KEYS] + [('millis', 'i8'), ('type', 'u1'), ('src', 'u1')])

VOL = re.compile('\\b(?:[0-9a-f]{8}-[0-9a-f-]{27,}|[0-9a-f]{16,}|0x[0-9a-f]+|[0-9]{4,})\\b|s-1-5-21-(?:[0-9]+-){3}[0-9]+')

USER = re.compile('/users/[^/]+/')

TM = re.compile('SystemTime=[\'\\"]([0-9T: -]{19})(?:\\.(\\d+))?')

HEX = re.compile('\\b(?:[0-9a-f]{12,}|[0-9]+)\\b')

def H(*args):
    return hash(args) or 1

@lru_cache(120000)
def norm(s):
    return USER.sub('/users/*/', VOL.sub('#', str(s).lower().replace(chr(92), '/')))

@lru_cache(120000)
def img(s):
    return norm(s).rsplit('/', 1)[-1]

@lru_cache(10000)
def scope(ip):
    v = str(ip).lower().removeprefix('::ffff:')
    if v.startswith(('127.', '::1', 'localhost')):
        return 'loop'
    if v.startswith(('192.168.', '10.', 'fe80:', 'fc', 'fd')):
        return 'lan'
    if v.startswith('172.') and v.split('.')[1].isdigit() and (16 <= int(v.split('.')[1]) < 32):
        return 'lan'
    if v.startswith(('224.', '239.', 'ff', '255.')):
        return 'multi'
    return 'other' if v else '-'

def port(p):
    p = str(p)
    return 'high' if p.isdecimal() and int(p) >= 49152 else p

def aspid(x):
    if not x:
        return ''
    try:
        return str(int(str(x), 16 if str(x).startswith('0x') else 10))
    except ValueError:
        return str(x)

def keys(source, log):
    s = SOURCE_ID[source]
    if s == 4:
        return (0,) * 15 + (0, 4)
    host = k = a = o = de = peer = pid = session = client = serv = pn = proto = direction = ''
    ms = t = 0
    if s == 1:
        obj = orjson.loads(log)
        k = (obj['object'] + '.' + obj['action']).lower()
        host = obj['hostname'].lower()
        ms = int(obj['timestamp_ms'])
        v = obj.get('properties') or {}
        g = v.get
        session = g('logon_id') or ''
        pid = aspid(obj.get('pid'))
        if k == 'flow.connect':
            client = g('src_ip')
            peer = g('dst_ip')
            pn = g('dst_port')
            proto = g('protocol')
            direction = g('direction') or ''
            t = 1
        elif k.startswith('user_session'):
            t = 3
            a = obj.get('principal') or ''
            o = g('src_ip') or ''
            de = (g('logon_type'), g('outcome'))
        else:
            t = 2
            a = g('image_path') or ''
            o = g('file_path') or g('registry_key') or g('target_image_path') or g('parent_image_path') or g('service_name') or ''
            de = g('command_line') or g('granted_access') or g('registry_value') or ''
    elif s in (2, 3):
        m = _COMP.search(log)
        h = _EVENT.search(log)
        dt = TM.search(log)
        if not (m and h and dt):
            raise ValueError
        host = m[1].lower()
        k = h[1]
        ms = _time(dt[1]) * 1000 + int(((dt[2] or '') + '000')[:3])
        v = dict(_FIELDS.findall(log))
        g = v.get
        session = g('TargetLogonId') or g('SubjectLogonId') or g('LogonId') or ''
        pid = aspid(g('NewProcessId') or g('ProcessId') or g('ProcessID') or g('SourceProcessId'))
        if s == 2 and k == '5156' or (s == 3 and k == '3'):
            t = 1
            a = g('Image') or g('Application') or ''
            client = g('SourceIp') or g('SourceAddress')
            peer = g('DestinationIp') or g('DestAddress')
            pn = g('DestinationPort') or g('DestPort')
            proto = g('Protocol')
            direction = g('Initiated') or g('Direction') or ''
        elif s == 2 and k not in ('4688', '4689', '4696'):
            t = 3
            a = g('TargetUserName') or g('SubjectUserName') or ''
            o = g('ServiceName') or g('IpAddress') or g('ProcessName') or ''
            de = (g('LogonType'), g('Status'), g('AuthenticationPackageName'))
        else:
            t = 2
            a = g('NewProcessName') or g('Image') or g('SourceImage') or g('ProcessName') or ''
            o = g('TargetFilename') or g('TargetObject') or g('TargetImage') or g('ImageLoaded') or g('QueryName') or g('ParentImage') or g('ParentProcessName') or ''
            de = g('CommandLine') or g('GrantedAccess') or g('Details') or g('QueryStatus') or ''
    elif s >= 8:
        v = orjson.loads(log)
        g = v.get
        ms = int(1000 * float(g('ts', 0)))
        k = source[5:]
        client = g('id.orig_h') or ''
        peer = g('id.resp_h') or ''
        pn = g('id.resp_p')
        proto = g('proto')
        host = client or str(g('tx_hosts') or g('peer') or '')
        if s == 8:
            t = 1
            direction = (g('service'), g('conn_state'))
            de = (g('history'), g('orig_pkts'), g('resp_pkts'))
        else:
            t = 4
            a = g('method') or g('qtype_name') or g('mime_type') or g('version') or g('command') or ''
            o = g('query') or g('host') or g('server_name') or g('filename') or g('source') or ''
            de = (g('rcode_name'), g('status_code'), g('uri'), g('established'), g('validation_status'))
    elif s == 5:
        m = _LOG.match(log)
        if not m:
            raise ValueError
        host = m[3].lower()
        ms = _time(m[1] + ('' if m[2] in (None, 'Z') else m[2])) * 1000
        k = 'syslog'
        t = 5
        a = m[4].partition('[')[0]
        o = HEX.sub('*', m[5].lower())[:190]
        de = ''
    else:
        k = source
        t = 6
        a = source
        o = norm(log)[:140]
        host = ''
    if t == 1:
        client = str(client or '').lower()
        peer = str(peer or '').lower()
        pn = port(pn)
        proto = {'6': 'tcp', '17': 'udp'}.get(str(proto), str(proto).lower())
        a = img(a)
        o = (pn, proto, scope(client), scope(peer))
        serv = (pn, proto)
        family = (a, pn)
        common = (a, o, direction)
        fine = (common, de)
        edge = (host, k, a, client, peer, pn, proto, direction)
    else:
        a = img(a) if t == 2 else norm(a)
        o = norm(o)
        de = norm(de)
        family = (a,)
        common = (a, o)
        fine = (common, de)
        if t == 3:
            family = (de,)
            common = (a, de)
        if t == 4:
            family = (a, port(pn))
            common = (a, de)
        edge = (host, k, a, o, de, peer)
    entity = H('host', host) if host else 0
    net = H(client, peer, str(pn), proto) if client and peer else 0
    return (H(s, k), H(s, k, family), H(s, k, common), H(s, k, fine), H(s, a), H(s, k, serv or a), H(s, k, o), entity, H(s, edge), H(host, a or peer or k), net, H(host, str(session)) if host and session and (str(session) not in ('0', '0x0', '-', '0x3e7', '0x3e4', '0x3e5')) else 0, H(host, pid) if host and pid and (pid not in ('0', '4')) else 0, H(peer) if peer else 0, ms, t, s)

def safe(s, l):
    try:
        return keys(s, l)
    except (TypeError, KeyError, ValueError, IndexError, AttributeError, OverflowError):
        return (0,) * 15 + (0, SOURCE_ID[s])
