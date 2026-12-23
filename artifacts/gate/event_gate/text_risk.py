from pathlib import Path
from functools import lru_cache
from time import perf_counter
import hashlib, json, orjson, re
import numpy as np


import html

XML = re.compile('<Data\\s+Name=[\'"]([^\'"<>]+)[\'"]\\s*>([^<]*)')

EID = re.compile('<EventID\\b[^>]*>(\\d+)<')

WORD = re.compile('[a-z][a-z0-9_-]{1,39}')

EXT = re.compile('\\.([a-z]{1,8})$')

NUM = re.compile('\\d+')

BIN = re.compile('^[a-z][a-z0-9 _.-]{0,65}\\.(?:exe|com|scr|bat|ps1|cmd|dll|sys|msi|vbs)$')

SYSLOG = re.compile('^(?:<\\d+>\\d+\\s+)?\\S+\\s+\\S+\\s+([a-zA-Z._-]+)')

MARKS = ('system32', 'windows', 'program files', 'programdata', 'appdata', 'local', 'roaming', 'temp', 'tmp', 'downloads', 'desktop', 'public', 'users', 'syswow64', 'systemroot', 'systemapps', 'winsxs', 'runonce', 'currentversion', 'services', 'policies', 'startup', 'software', 'drivers', 'microsoft', 'tasks', 'prefetch', 'documents', 'recent', 'recycle', 'cache', 'installer', 'powershell', 'office', 'bin', 'sbin', 'home')

CMD = frozenset('powershell pwsh cmd reg rundll32 mshta wscript cscript certutil bitsadmin sc schtasks whoami tasklist net ipconfig systeminfo netstat wevtutil wmic curl wget python sh bash downloadstring webclient invoke-expression invoke-webrequest hidden bypass encodedcommand noprofile executionpolicy frombase64string base64 create delete add query start stop config get copy move echo load write read run install shell user localgroup group process service system file network windowstyle command encoded script scripts exe dll ps1 bat js tmp vbs css txt xml zip http https execonfig programdata system32 windows appdata public program temp profile users desktop downloads browser rundll32 dllhost svchost conhost nginx sshd sudo cron crond apache systemd dbus daemon rsyslog kernel session started stopped opened closed refused failed denied error accepted invalid warning disconnected password authentication auth login logout root ssh opened restart scheduled finished'.split())

CATS = ('direction', 'protocol', 'initiated', 'eventtype', 'signed', 'signaturestatus', 'grantedaccess', 'integritylevel', 'logontype', 'authenticationpackagename', 'tokenelevationtype', 'status', 'querystatus', 'outcome', 'logon_type', 'session_type', 'status_code', 'granted_access')

NET = ('proto', 'service', 'conn_state', 'history', 'qtype_name', 'rcode_name', 'method', 'status_code', 'mime_type', 'source', 'version', 'cipher', 'established', 'resumed', 'local_orig', 'local_resp', 'is_orig', 'rejected', 'certificate.key_type', 'certificate.sig_alg', 'certificate.key_alg', 'basic_constraints.ca', 'host_cert', 'client_cert', 'AA', 'TC', 'RD', 'RA', 'ip_proto')

BUCKETS = ('orig_bytes', 'resp_bytes', 'orig_pkts', 'resp_pkts', 'orig_ip_bytes', 'resp_ip_bytes', 'request_body_len', 'response_body_len', 'seen_bytes', 'total_bytes', 'missing_bytes', 'overflow_bytes')

KNOWN_PORTS = {20, 21, 22, 23, 25, 53, 67, 68, 80, 88, 110, 123, 135, 137, 138, 139, 143, 161, 389, 443, 445, 464, 465, 500, 514, 587, 636, 993, 995, 1433, 1521, 3128, 3268, 3269, 3306, 3389, 5353, 5355, 5432, 5985, 5986, 8080, 8443}

def bucket(x):
    try:
        return int(max(0, float(x))).bit_length()
    except (TypeError, ValueError, OverflowError):
        return -1

def port(x):
    try:
        p = int(x)
    except (ValueError, TypeError):
        return 'na'
    if p in KNOWN_PORTS:
        return str(p)
    return 'sys' if p < 1024 else 'app' if p < 49152 else 'dyn'

@lru_cache(65536)
def path_features(role, path):
    p = html.unescape(path).strip().strip('"').lower().replace(chr(92), '/')
    leaf = p.rsplit('/', 1)[-1]
    ext = EXT.search(leaf)
    tags = [role + 'ext=' + (ext[1] if ext else 'nil'), role + 'depth=' + str(min(p.count('/'), 10))]
    tags.extend((role + 'dir=' + m.replace(' ', '_') for m in MARKS if m in p))
    name = NUM.sub('#', leaf.replace(' ', '_')) if BIN.fullmatch(leaf) else ''
    if name:
        tags.append(role + 'image=' + name)
    if p.startswith('//'):
        tags.append(role + 'unc')
    if any((k in p for k in ('/tmp/', '/temp/', '/downloads/', '/appdata/', '/public/'))):
        tags.append(role + 'writable')
    return (name, ' '.join(tags))

@lru_cache(32768)
def cli_features(cmd):
    t = html.unescape(cmd).lower()
    tags = ['clilen=' + str(bucket(len(t))), 'argc=' + str(bucket(t.count(' ')))]
    tags.extend(('arg=' + w for w in sorted(CMD.intersection(WORD.findall(t)))))
    tags.extend(('sym=' + str(i) for (i, m) in enumerate(('|', '&&', '>', ';', '%', '-', '/', chr(92), '"', '=', ':/', '$', '..')) if m in t))
    return ' '.join(tags)

def shape(tags, v):
    if v is None:
        return
    t = str(v)
    tags.extend(('namelen=' + str(bucket(len(t))), 'depth=' + str(min(8, t.count('.'))), 'digits=' + str(bucket(sum((x.isdigit() for x in t)))), 'hyphens=' + str(bucket(t.count('-'))), 'maxlabel=' + str(bucket(max(map(len, t.split('.')))))))

def clean_cat(v):
    s = str(v).lower().strip()
    return s.replace(' ', '_') if len(s) <= 45 and (not any((x in s for x in ('/', '\\', '@', ':', '\n')))) else 'other'

def describe(src, log):
    tags = ['s=' + src]
    name = ''
    kind = src
    if src.startswith('windows.'):
        if src == 'windows.ecar':
            try:
                v = orjson.loads(log)
                f = v.get('properties') or {}
                kind = src + '.' + str(v['object']).lower() + '.' + str(v['action']).lower()
            except (orjson.JSONDecodeError, KeyError, AttributeError, TypeError):
                return ('unknown', '', 'unparsed')
        else:
            m = EID.search(log)
            if not m:
                return ('unknown', '', 'unparsed')
            kind = src + '.' + m[1]
            f = {key.lower(): val for (key, val) in XML.findall(log)}
        image = f.get('image_path') or f.get('image') or f.get('application') or f.get('newprocessname') or f.get('processname') or f.get('sourceimage')
        parent = f.get('parent_image_path') or f.get('parentimage') or f.get('parentprocessname')
        obj = f.get('targetfilename') or f.get('targetobject') or f.get('file_path') or f.get('registry_key') or f.get('target_image_path') or f.get('targetimage') or f.get('imageloaded')
        if image and image != '-':
            (name, x) = path_features('bin', str(image))
            tags.append(x)
            if name:
                tags.append('kindbin=' + kind + '@' + name)
        if parent and parent != '-':
            (p, x) = path_features('par', str(parent))
            tags.append(x)
            if p and name:
                tags.append('pair=' + p + '@' + name)
        if obj and obj != '-':
            (ob, x) = path_features('obj', str(obj))
            tags.append(x)
            if ob and name:
                tags.append('objpair=' + name + '@' + ob)
        cmd = f.get('command_line') or f.get('commandline')
        if cmd and cmd != '-':
            tags.append(cli_features(str(cmd)))
        for key in CATS:
            if key in f:
                tags.append(key + '=' + clean_cat(f[key]))
        dsp = f.get('destinationport') or f.get('destport') or f.get('dst_port')
        if dsp is not None:
            dp = port(dsp)
            sp = port(f.get('sourceport') or f.get('src_port'))
            tags.extend(('dp=' + dp, 'sp=' + sp, 'flow=' + kind + '@' + sp + '@' + dp, 'binport=' + name + '@' + dp))
        if 'queryname' in f:
            shape(tags, f['queryname'])
    elif src.startswith('zeek.'):
        try:
            v = orjson.loads(log)
        except orjson.JSONDecodeError:
            return ('unknown', '', 'unparsed')
        if not isinstance(v, dict):
            return ('unknown', '', 'unparsed')
        tags.extend((k + '=' + clean_cat(v[k]) for k in NET if k in v))
        tags.extend((k + '=' + str(bucket(v[k])) for k in BUCKETS if k in v))
        if 'id.resp_p' in v:
            dp = port(v.get('id.resp_p'))
            sp = port(v.get('id.orig_p'))
            tags.extend(('dp=' + dp, 'sp=' + sp, 'flow=' + kind + '@' + sp + '@' + dp))
        if src == 'zeek.conn':
            (a, b) = (bucket(v.get('orig_bytes')), bucket(v.get('resp_bytes')))
            tags.extend(('imbalance=' + str(max(-8, min(8, a - b))), 'flowbytes=' + str(a) + '@' + str(b)))
        if src in {'zeek.dns', 'zeek.ssl', 'zeek.http'}:
            shape(tags, v.get('query') or v.get('server_name') or v.get('host'))
        if 'uri' in v:
            path = str(v['uri']).partition('?')[0]
            ext = EXT.search(path.lower())
            tags.extend(('urilen=' + str(bucket(len(path))), 'uridepth=' + str(bucket(path.count('/'))), 'urifile=' + (ext[1] if ext else 'nil')))
    elif src == 'linux.syslog':
        match = SYSLOG.match(log)
        tags.append(cli_features(log[match.end():] if match else ''))
        if match and match[1].lower() in CMD:
            tags.append('service=' + match[1].lower())
    elif src == 'linux.bash_history':
        tags.append(cli_features(log.partition('\n')[2]))
    elif src == 'web.access':
        q = log.split('"')
        if len(q) >= 3:
            a = q[1].split()
            if a and a[0] in ('GET', 'POST', 'HEAD', 'OPTIONS', 'PUT', 'DELETE'):
                tags.append('method=' + a[0])
            tags.append('urlsize=' + str(bucket(len(q[1]))))
            status = q[2].strip().split()
            if status and status[0].isdigit():
                tags.append('httpcode=' + status[0][:3])
    else:
        return ('unknown', '', 'unparsed')
    tags.append('kind=' + kind)
    return (kind, name, ' '.join(tags))

def infer(bundle, items):
    (encoder, logit, model, kinds, common) = bundle
    x = encoder.transform([v[2] for v in items])
    p = logit.predict_proba(x)[:, 1]
    q = model.predict(x, num_threads=1)
    floor = np.fromiter((1.0 if k not in kinds else 0.25 if n and n not in common else 0.0 for (k, n, _) in items), dtype=np.float64, count=len(items))
    return np.maximum(0.45 * p + 0.55 * q, floor).astype(np.float32)
