"""Recording-local audit evidence. All outputs except delayed are causal.

A positive fourth field is a collector stream partition, never a host or boot.
Native joins require an exact audit timestamp AND serial within that partition
(or a supplied node+boot). Forwarded, serial-less records never join. actor
denotes repeated successful subject/operation, chain denotes a matching prefix
of repeated completed executions and fragment denotes a repeated standalone
syslog payload. Only chain can be strong. Evidence is not a disposition.

delayed marks the entire matching native transaction at PROCTITLE, including
earlier members. Its bounds are raw row distance and observed event clock
within the same partition, not a wall-clock guarantee. Never use it live.
"""
from array import array
from collections import OrderedDict
from functools import lru_cache
import hashlib
import re

import numpy as np

from .audit_context import SOURCES, _CAUTION, _FIELDS, _parse

_COLUMNS = ('role', 'scoped', 'joined', 'success', 'risk', 'prior', 'span_s',
            'weak', 'strong', 'actor', 'chain', 'fragment', 'delayed')
_SYSTEM = ('/usr/bin/', '/usr/sbin/', '/bin/', '/sbin/', '/lib/', '/lib64/',
           '/usr/lib/', '/usr/lib64/', '/usr/libexec/')
_RISK = re.compile(r'(?:^|[\s/])(?:ba|da|k|z)?sh(?:$|\s)|'
                   r'\b(?:python[\d.]*|perl|ruby|node|nc|sftp|scp|base64|eval|'
                   r'ptrace|chroot|systemctl|crontab|iptables|setuid|setgid)\b|'
                   r'\.\./|/proc/|/root/|/home/|/run/user/|/etc/|'
                   r'://|[|;&`<>]|\$\(|\b(?:\d{1,3}\.){3}\d{1,3}\b', re.I)
_HEX = re.compile(r'(?:[a-fA-F0-9]{2})+')
_LIMIT = 65536
_MAX_GAP = 6 * 3600 * 1_000_000
_UNKNOWN = (-1, -1)


def _unsafe(s):
    return not s or _CAUTION.search(s) or _RISK.search(s) or '\ufffd' in s


def _decode(s):
    if len(s) >= 2 and s[0] == s[-1] == '"':
        return s[1:-1]
    if _HEX.fullmatch(s):
        return bytes.fromhex(s).decode('utf-8', 'replace')
    return ''


def _call(body):
    """Identity includes effective IDs, session, executable and ABI+operation."""
    pairs = _FIELDS.findall(body)
    f = dict(pairs)
    if len(pairs) != len(f) or len(body) >= 1950:
        return -1, None
    success = {'yes': 1, 'no': 0}.get(f.get('success'), -1)
    uid, gid = f.get('uid', ''), f.get('gid', '')
    exe = f.get('exe', '').strip('"')
    op, arch = f.get('syscall'), f.get('arch')
    count = f.get('items', '')
    if (success != 1 or f.get('exit') != '0' or f.get('tty') != '(none)'
            or not uid.isdecimal() or f.get('euid') != uid or not gid.isdecimal()
            or any(f.get(k, uid) != uid for k in ('suid', 'fsuid'))
            or any(f.get(k, gid) != gid for k in ('egid', 'sgid', 'fsgid'))
            or not exe.startswith(_SYSTEM) or _unsafe(exe)
            or not count.isdecimal() or len(count) > 2 or not 1 <= int(count) <= 16
            or (arch, op) != ('c000003e', '59') or f.get('SYSCALL', 'execve') != 'execve'):
        return success, None
    return success, (uid, gid, f.get('auid'), f.get('ses'), exe, arch, op, int(count))


@lru_cache(8192)
def _part(role, body):
    """Validate and decode all arguments before crediting an execution."""
    if not body or len(body) >= 1950:
        return None
    fields = _FIELDS.findall(body)
    f = dict(fields)
    if len(f) != len(fields):
        return None
    item = -1
    argv = None
    if role == 2:
        argc = f.get('argc', '')
        if not argc.isdecimal() or len(argc) > 2 or not 1 <= int(argc) <= 32:
            return None
        argv = tuple(_decode(f.get('a' + str(j), '')) for j in range(int(argc)))
        if len(f) != len(argv) + 1 or not all(argv) or any('\0' in x for x in argv):
            return None
        value = ' '.join(argv)
    elif role == 3:
        value = _decode(f.get('cwd', ''))
        if len(f) != 1 or not value.startswith('/'):
            return None
    elif role == 4:
        value = _decode(f.get('name', ''))
        index = f.get('item', '')
        if (not index.isdecimal() or len(index) > 2 or int(index) >= 16
                or f.get('nametype') != 'NORMAL' or f.get('ouid') != '0'
                or not value.startswith(_SYSTEM)
                or f.get('cap_fe') != '0' or f.get('cap_fp') != '0'
                or f.get('cap_fi') != '0'
                or not re.fullmatch(r'0100[0-7][0145][0145]|0120[0-7]{3}', f.get('mode', ''))):
            return None
        item = int(index)
    elif role == 5:
        argv = tuple(_decode(f.get('proctitle', '')).rstrip('\0').split('\0'))
        if len(f) != 1 or not all(argv):
            return None
        value = ' '.join(argv)
    else:
        return None
    if _unsafe(value):
        return None
    return item, argv, hashlib.blake2b(body.encode('utf-8', 'replace'), digest_size=16).digest()


def _prior(history, key, now):
    prev = history.get(key)
    if prev is None or now - prev[0] > _MAX_GAP:
        return 0, 0
    last, first, count = prev
    if now <= last:
        return _UNKNOWN
    return count, min(86400, (now - first) / 1e6)


def _commit(history, key, now):
    last, first, count = history.get(key, (0, now, 0))
    if count and now - last < 1_000_000:
        return  # One observation per second at most, ignoring duplicate bursts.
    if now - last > _MAX_GAP:
        first, count = now, 0
    history[key] = now, first, min(65535, count + 1)
    history.move_to_end(key)
    if len(history) > _LIMIT:
        history.popitem(last=False)


class _Transaction:
    def __init__(self, row, pos, subject, success):
        self.row = row
        self.positions = [pos]
        self.keys = [(subject,)]
        self.success = success
        self.argv = None
        self.items = subject[-1][-1] if success == 1 else 0

    def append(self, pos, role, part):
        n = len(self.keys)
        expected = 2 if n == 1 else 3 if n == 2 else 4 if n < 3 + self.items else 5
        if role != expected or part is None or self.success != 1:
            return False
        item, argv, digest = part
        if role == 2:
            self.argv = argv
        if (role == 4 and item != n - 3) or (role == 5 and argv != self.argv):
            return False
        self.positions.append(pos)
        self.keys.append(self.keys[-1] + (digest,))
        return True


def build(events):
    """Consume (raw_row, source, log[, positive_stream_id]) in publication order."""
    rows, values, delayed = array('q'), array('f'), array('f')
    pending, history, clock = OrderedDict(), OrderedDict(), {}
    for event in events:
        i, source, log = event[:3]
        if source not in SOURCES:
            continue
        if i < 0 or (rows and i <= rows[-1]):
            raise ValueError('audit requires increasing physical row IDs')
        stream = event[3] if len(event) == 4 else 0
        stream = int(stream) if isinstance(stream, (int, np.integer)) and stream > 0 else 0
        pos = len(rows)
        rows.append(i)
        delayed.append(0)
        obs = _parse(source, log)
        if obs is None:
            values.extend((-1, 0, 0, -1, -1, -1, -1, 0, 0, 0, 0, 0))
            continue
        role, body, now, host, boot, serial = obs
        native = source == SOURCES[0]
        scope = (source, stream, host, boot)
        scoped = bool(now and ((serial and (stream or (host and boot))) if native else host))
        joined = actor = chain = fragment = strong = False
        count, span = _UNKNOWN
        success = risk = -1
        subject = part = None
        if role == 1:
            success, subject = _call(body)
            risk = int(subject is None)
        elif role in (2, 3, 4, 5):
            part = _part(role, body)
            risk = int(part is None)
        if scoped and native:
            latest = clock[scope] = max(now, clock.get(scope, 0))
            key = scope, serial
            tx = pending.get(key)
            if key not in pending and role == 1 and subject and now == latest:
                tx = _Transaction(i, pos, (scope, subject), success)
                pending[key] = tx
                count, span = _prior(history, tx.keys[0], now)
                actor = count >= 8 and span >= 300
            elif (tx is not None and latest - now <= 2_000_000 and i - tx.row <= 64
                  and tx.append(pos, role, part)):
                joined = True
                success = tx.success
                count, span = _prior(history, tx.keys[-1], now)
                chain = count >= 3 and span >= 60
                strong = count >= 8 and span >= 300
                if role == 5:
                    if strong:
                        for p in tx.positions:
                            delayed[p] = 1
                    for prefix in tx.keys:
                        _commit(history, prefix, now)
                    pending[key] = None
            else:
                if tx is not None or key in pending:
                    risk = 1
                pending[key] = None  # Tombstone duplicate, out-of-order or incomplete records.
            if len(pending) > 4096:
                pending.popitem(last=False)
        elif scoped and not native:
            if subject or (part and role in (2, 4, 5)):
                key = scope, role, subject or part[-1]
                count, span = _prior(history, key, now)
                _commit(history, key, now)
                actor = role == 1 and count >= 8 and span >= 300
                fragment = role != 1 and count >= 8 and span >= 300
        values.extend((role, scoped, joined, success, risk, count, span,
                       actor or chain or fragment, strong, actor, chain, fragment))
    _part.cache_clear()
    matrix = np.frombuffer(values, dtype=np.float32).reshape(-1, len(_COLUMNS) - 1)
    return dict(row=np.frombuffer(rows, dtype=np.int64),
                a2_delayed=np.frombuffer(delayed, dtype=np.float32),
                **{'a2_' + k: matrix[:, j] for j, k in enumerate(_COLUMNS[:-1])})
