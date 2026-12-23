"""Offline context links for already-alerting, complete, read-only executions.

Each sparse link targets the EXECVE in its own channel, never a process name,
session or another execution. The consumer must require that anchor to remain
an alert after all other decisions and must reapply its original protection
mask. Neither the first executable PATH nor any action row is emitted. This
does not assert that an observed query (e.g. process discovery) is harmless.

Completion may cover earlier records in the same 64-row bundle. Matching a
forwarded copy requires a prior unique native receipt, within two seconds of
event time, plus an established bijection. Physical cross-file lag is unbounded.
"""
from array import array
from collections import OrderedDict
import re

import numpy as np

from .audit_context import SOURCES, _parse
from .audit_mirror import Bundle
from .audit_routine import _member, _safe, _subject
from .recurring_audit import _fields, _LOADER, _put, _query, _SENSITIVE

_SECOND = 1_000_000
_GAP = 6 * 3600 * _SECOND
_REGULAR = re.compile(r'0100[57][15][15]')
# A regular service CWD can accompany a query without being a candidate
# for attachment itself. None of the admitted query grammars takes a path
# operand. Both recorded binary paths must be absolute system paths.
_CWD = re.compile(r'/(?:((?:usr|var)(?:/[A-Za-z0-9_+-][A-Za-z0-9_.+-]*)*))?')
_ATTACH_CWD = re.compile(r'/(?:usr|var/(?:lib|cache))(?:/|$)')
_PRIVATE = re.compile(r'/(?:backups?|log|mail|spool|tmp|run|www|lock|crash|keys?|secrets?|'
                      r'credentials?|private|shadow|homes?|root|sudoers|cron(?:\.[a-z]+)?)(?:/|$)', re.I)
_PID = re.compile(r'[1-9][0-9]{0,6}')
# Only literal switches with no output filename, commands, scripts or operands.
_FLAGS = {'uname': r'-[asnrvmpio]+', 'uptime': r'-[ps]', 'df': r'-[hikmPT]+',
          'free': r'-[bhkmgwt]+', 'nproc': r'--all', 'arch': r'--version'}


def _readonly(app, args):
    if app in _FLAGS:
        return not args or (len(args) == 1 and re.fullmatch(_FLAGS[app], args[0]))
    if app == 'ps':
        return len(args) == 2 and args[0] == '-p' and _PID.fullmatch(args[1])
    return _query(app, args)


def _objects(tx):
    """Validate the full argv, title and every object, including retained ones."""
    if len(tx.parts) not in (6, 7):
        return None
    call = tx.parts[0][1]
    actor = _subject(call)
    if (not actor or actor[-1] != len(tx.parts)-4
            or actor[1:3] not in (('c000003e', '59'), ('c00000b7', '221'))):
        return None
    uid, gid, login, session = actor[0]
    if (login != '4294967295' or session != login or uid == login or gid == login):
        return None
    exe = actor[-2]
    app = exe.rsplit('/', 1)[-1]
    if exe not in ('/bin/'+app, '/usr/bin/'+app):
        return None
    argv = _member(2, tx.parts[1][1])
    if not argv or not _readonly(app, argv[1:]) or _member(5, tx.parts[-1][1]) != argv:
        return None
    cwd = _member(3, tx.parts[2][1])
    if (not cwd or not _CWD.fullmatch(cwd) or not _safe(cwd.rstrip('/') + '/')
            or _SENSITIVE.search(cwd) or _PRIVATE.search(cwd)):
        return None
    fields = [_fields(body) for _, body in tx.parts]
    if not all(fields):
        return None
    pid, ppid = (fields[0].get(k, '') for k in ('pid', 'ppid'))
    if not _PID.fullmatch(pid) or not _PID.fullmatch(ppid) or pid == ppid:
        return None
    paths = []
    for j, (_, body) in enumerate(tx.parts[3:-1]):
        path = _member(4, body)
        f = fields[j+3]
        if (not path or path[0] != str(j) or not _REGULAR.fullmatch(path[-1])
                or not re.fullmatch('[0-9a-fA-F]+:[0-9a-fA-F]+', path[2])
                or not re.fullmatch('[1-9][0-9]{0,19}', path[3])
                or f.get('ogid', '0') != '0' or f.get('cap_frootid', '0') != '0'):
            return None
        paths.append(path[1:])
    binary, loader = paths[0], paths[-1]
    if (binary[0] not in ('/bin/'+app, '/usr/bin/'+app) or argv[0] not in (binary[0], app)
            or not _LOADER.fullmatch(loader[0]) or binary[1:3] == loader[1:3]):
        return None
    if len(paths) == 3:
        first, second = fields[3:5]
        if {**first, 'item': '1'} != second:
            return None
    return actor, pid, binary, loader, cwd


def _stable(bank, key, t, pid):
    """Three prior, separated executions by distinct processes. Never count replays."""
    last, pids = bank.get(key, (0, ()))
    if t - last > _GAP:
        pids = ()
    if t <= last or pid in pids:
        return False
    established = len(pids) == 3
    if t - last >= _SECOND:
        _put(bank, key, (t, (*pids[-2:], pid)))
    return established


def _bound(mapping, key, peer, t):
    before, count, last = mapping.get(key, (peer, 0, 0))
    if before != peer:
        mapping[key] = None, 0, t
        return False
    if t <= last:
        return False
    mapping[key] = peer, count+1, t
    return count >= 3


def build(events):
    """Consume one recording in physical order and emit only candidate contexts."""
    rows, anchors, roles, copies = array('q'), array('q'), array('B'), array('B')
    pending, history, receipts = OrderedDict(), OrderedDict(), OrderedDict()
    clock, sensors, hosts = {}, {}, {}
    previous = -1
    for i, source, log, scope in events:
        if i <= previous:
            raise ValueError('raw rows must be strictly increasing')
        previous = i
        if source not in SOURCES:
            continue
        obs = _parse(source, log)
        if not obs:
            continue
        role, body, t, host, boot, serial = obs
        native = source == SOURCES[0]
        if (not t or (not native and not host)
                or (native and (not serial or not isinstance(scope, (int, np.integer)) or scope <= 0))):
            continue
        stream = source, int(scope) if native else 0, host, boot
        key = stream, serial
        body = body.partition('\x1d')[0].strip()
        latest = clock[stream] = max(t, clock.get(stream, 0))
        if not body or len(body) >= 1950 or t < latest:
            _put(pending, key, None, 4096)
            continue
        if role == 1:
            duplicate = key in pending and serial is not None
            _put(pending, key, None if duplicate else Bundle(i, t, body, i), 4096)
            continue
        tx = pending.get(key)
        if tx is None or not tx.add(i, t, role, body, i):
            if serial or tx:
                _put(pending, key, None, 4096)
            continue
        if role != 5:
            continue
        pending[key] = None
        if native:
            parsed = _objects(tx)
            if not parsed:
                continue
            actor, pid, binary, loader, cwd = parsed
            subject = stream, actor, binary
            path_ok = _stable(history, (subject, 'path'), t, pid)
            loader_ok = _stable(history, (subject, 'loader', loader), t, pid)
            cwd_ok = ((cwd == '/' or _ATTACH_CWD.match(cwd) is not None)
                      and _stable(history, (subject, 'cwd', cwd), t, pid))
            flags = loader_ok, path_ok, cwd_ok
            digest = tx.receipt()
            item = stream, t, serial, flags
            _put(receipts, digest, item if digest not in receipts else None)
        else:
            digest = tx.receipt()
            item = receipts.get(digest)
            if not item:
                continue
            receipts[digest] = None
            sensor, stamp, ref, flags = item
            if (not 0 <= tx.t-stamp <= t-stamp <= 2*_SECOND or (serial and ref != serial)
                    or (sensor[2] and host != sensor[2]) or (boot and boot != sensor[3])):
                continue
            a = _bound(sensors, sensor, host, t)
            b = _bound(hosts, host, sensor, t)
            if not (a and b):
                continue
        # Item zero stays with the alert. Item one must duplicate it exactly.
        loader_ok, path_ok, cwd_ok = flags
        for at, kind, emit in ((2, 3, cwd_ok), (4, 2, path_ok and len(tx.parts) == 7),
                               (-2, 1, loader_ok)):
            if emit:
                rows.append(tx.pos[at])
                anchors.append(tx.pos[1])
                roles.append(kind)
                copies.append(not native)

    # Concurrent transactions can finish out of original context row order.
    row = np.frombuffer(rows, dtype=np.int64)
    order = np.argsort(row, kind='stable')
    role = np.frombuffer(roles, dtype=np.uint8)[order]
    return dict(row=row[order], anchor=np.frombuffer(anchors, dtype=np.int64)[order],
                cl_loader=role == 1, cl_path=role == 2, cl_workdir=role == 3,
                cl_forward=np.frombuffer(copies, dtype=np.bool_)[order])
