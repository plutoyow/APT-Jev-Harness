"""audit complete execution recurrence, partitioned by native stream and stamp.

Only live, prior and span_s are prefix fields. weak, strong, direct and wrapper
are retrospective; they cover the transaction when PROCTITLE validates it.
A 64-row bound and two seconds of partition event clock are not wall time.
A stream partition identifies a file, not necessarily a machine or boot.
"""
from array import array
from collections import OrderedDict
from functools import lru_cache
import re

import numpy as np

from .audit_context import SOURCES, _FIELDS, _parse
from .audit_behavior import _decode, _unsafe, _prior, _commit

_INTERPRETER = re.compile(r'(?:ba|da|k|z)?sh|python[0-9.]*|perl|ruby|node')
_PLAIN = re.compile(r'[-A-Za-z0-9_./=+:]+(?: +[-A-Za-z0-9_./=+:]+)*')
_CONFLICT = re.compile(r'\b(?:rm|mv|cp|dd|kill|reboot|shutdown|tee|truncate|'
                       r'mkfs|chattr|source|exec|exit|export|trap|env|nohup|busybox)\b|'
                       r'/dev/|/var/run/|/sys/|/opt/\.', re.I)


def _safe(value):
    return not _unsafe(value) and not _CONFLICT.search(value)


def _wrapper(path):
    return bool(_INTERPRETER.fullmatch(path.rsplit('/', 1)[-1]))


def _object(path):
    return (path.startswith('/') and _PLAIN.fullmatch(path)
            and (_safe(path) or (_wrapper(path) and _safe(path.rsplit('/', 1)[0] + '/'))))


def _fields(body):
    if len(body) >= 1950:
        return {}
    pairs = _FIELDS.findall(body)
    f = dict(pairs)
    return f if len(f) == len(pairs) else {}


def _subject(body):
    f = _fields(body)
    g = f.get
    if (g('success') != 'yes' or g('exit') != '0' or g('tty') != '(none)'
            or not g('arch') or not g('syscall', '').isdigit()
            or g('SYSCALL', 'execve' if (g('arch'), g('syscall')) == ('c000003e', '59')
                 else '') != 'execve'
            or (g('arch') == 'c000003e' and g('syscall') != '59')):
        return None
    ids = tuple(g(k, '') for k in ('uid', 'gid', 'auid', 'ses'))
    if (not all(x.isdecimal() for x in ids) or g('euid') != ids[0]
            or g('egid') != ids[1] or any(g(k, ids[0]) != ids[0] for k in ('suid', 'fsuid'))
            or any(g(k, ids[1]) != ids[1] for k in ('sgid', 'fsgid'))):
        return None
    count = g('items', '')
    exe = _decode(g('exe', ''))
    if not _object(exe) or not count.isdecimal() or len(count) > 2 or not 1 <= int(count) <= 16:
        return None
    return ids, g('arch'), g('syscall'), g('subj'), exe, int(count)


@lru_cache(8192)
def _member(role, body):
    f = _fields(body)
    if role == 2:
        count = f.get('argc', '')
        if not count.isdecimal() or len(count) > 2 or not 1 <= int(count) <= 48 or len(f) != int(count) + 1:
            return None
        args = tuple(_decode(f.get('a' + str(i), '')) for i in range(int(count)))
        if all(args) and all(_PLAIN.fullmatch(x) for x in args) and all(_safe(x) for x in args[1:]):
            if _safe(args[0]) or _INTERPRETER.fullmatch(args[0]) or _object(args[0]):
                return args
    elif role == 3:
        cwd = _decode(f.get('cwd', ''))
        if len(f) == 1 and cwd.startswith('/') and _safe(cwd):
            return cwd
    elif role == 4:
        name = _decode(f.get('name', ''))
        if (f.get('nametype') == 'NORMAL' and _object(name) and f.get('ouid') == '0'
                and all(f.get(k) == '0' for k in ('cap_fp', 'cap_fi', 'cap_fe'))
                and re.fullmatch(r'0100[0-7][0145][0145]|0120[0-7]{3}', f.get('mode', ''))
                and f.get('dev') and f.get('inode', '').isdecimal()):
            return f.get('item'), name, f['dev'], f['inode'], f['mode']
    elif role == 5 and len(f) == 1:
        return tuple(_decode(f.get('proctitle', '')).rstrip('\0').split('\0'))
    return None


def _finish(subject, members, title):
    exe, count = subject[-2:]
    if len(members) != count + 2 or title != members[0]:
        return None
    names = {p[1] for p in members[2:]}
    if exe not in names or not any(p[-1].startswith('0100') for p in members[2:]):
        return None
    if '/' in title[0] and title[0] not in names:
        return None
    if title[0].rsplit('/', 1)[-1] not in {p.rsplit('/', 1)[-1] for p in names}:
        return None
    wrapper = _wrapper(exe)
    if wrapper:
        # Permit only one literal shell invocation or a separately audited script.
        literal = (len(title) == 3 and title[1] == '-c' and exe.endswith('sh')
                   and not title[2].startswith(('-', '.', '/dev/'))
                   and '=' not in title[2].split()[0])
        script = len(title) >= 2 and title[1] in names and title[1] != exe
        if not (literal or script):
            return None
    elif _wrapper(title[0]):
        return None
    return wrapper


def build(events):
    """Consume (raw_row, source, log[, positive_stream_id]) once per recording."""
    rows, prior, span, live = array('q'), array('f'), array('f'), array('f')
    delayed = {k: array('f') for k in ('weak', 'strong', 'wrapper', 'direct')}
    pending, history, clock = OrderedDict(), OrderedDict(), {}
    for event in events:
        i, source, log = event[:3]
        if source not in SOURCES:
            continue
        if i < 0 or (rows and i <= rows[-1]):
            raise ValueError('audit requires increasing physical row IDs')
        pos = len(rows)
        rows.append(i)
        prior.append(-1)
        span.append(-1)
        live.append(0)
        for col in delayed.values():
            col.append(0)
        if source != SOURCES[0]:
            continue
        stream = event[3] if len(event) == 4 else 0
        stream = int(stream) if isinstance(stream, (int, np.integer)) and stream > 0 else 0
        role, body, now, host, boot, serial = _parse(source, log)
        if not (now and serial and (stream or (host and boot))):
            continue
        scope = stream, host, boot
        key = scope, serial
        latest = clock[scope] = max(now, clock.get(scope, 0))
        if key not in pending:
            subject = _subject(body) if role == 1 and now == latest else None
            pending[key] = (i, subject, [], [pos]) if subject else None
            if len(pending) > 4096:
                pending.popitem(last=False)
            continue
        tx = pending[key]
        if tx is None:
            continue
        start, subject, members, indices = tx
        n = len(members)
        expected = 2 if not n else 3 if n == 1 else 4 if n < subject[-1] + 2 else 5
        member = _member(role, body) if role == expected else None
        if (i - start > 64 or latest - now > 2_000_000 or not member
                or (role == 4 and member[0] != str(n - 2))):
            pending[key] = None
            continue
        indices.append(pos)
        if role != 5:
            members.append(member)
            continue
        pending[key] = None
        wrapper = _finish(subject, members, member)
        if wrapper is None:
            continue
        signature = scope, subject, tuple(members)
        count, seconds = _prior(history, signature, now)
        prior[pos], span[pos] = count, seconds
        _commit(history, signature, now)
        confident = count >= 6 and seconds >= 300
        if confident or (not wrapper and count >= 3 and seconds >= 60):
            live[pos] = 1
            category = 'wrapper' if wrapper else 'direct'
            for j in indices:
                delayed['weak'][j] = delayed[category][j] = 1
                delayed['strong'][j] = int(confident)
    _member.cache_clear()
    return dict(row=np.frombuffer(rows, dtype=np.int64),
                **{'r2_' + k: np.frombuffer(v, dtype=np.float32) for k, v in
                   dict(delayed, prior=prior, span_s=span, live=live).items()})
