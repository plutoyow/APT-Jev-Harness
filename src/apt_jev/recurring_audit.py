"""Offline Linux query evidence per recording. All votes require full transactions.

Native rows use a collector stream and the exact kernel stamp + serial. A
serial-less forwarded copy additionally requires a unique, already observed
native receipt and prior one-to-one stream/host matches. It never increments
the operation history. The 64-row bound is per bundle. Forwarded and native
files can be far apart in physical order, so copies use a two-second event
clock bound and a bounded receipt cache, never a claim about live latency.

A rapid series of different 'ps -p' targets may be process discovery. The
separate probe diagnostic is deliberately excluded from BOTH query votes.
"""
from array import array
from collections import OrderedDict
import re

import numpy as np

from .audit_context import SOURCES, _parse, _FIELDS
from .audit_behavior import _decode
from .audit_mirror import Bundle
from .audit_routine import _member, _subject, _safe

_COLUMNS = ('strict', 'wide', 'risk', 'native', 'forward', 'query', 'probe',
            'wrapper', 'prior', 'span_s')
_QUERY = {'apt-config', 'dpkg', 'dpkg-query'}
_PROBE = re.compile(r'(/(?:usr/)?bin/ps) -p ([1-9][0-9]{0,6}) > /dev/null 2>&1')
_LOADER = re.compile(r'/(?:usr/)?lib(?:64)?/(?:[a-z0-9_-]+/)?ld-linux[-a-z0-9_.]+\.so\.\d+')
_KEY = re.compile(r'[A-Za-z][A-Za-z0-9.-]*(?:::[A-Za-z0-9.-]+)+(?:/[fdbi])?')
_PACKAGE = re.compile(r'[a-z0-9][a-z0-9.+-]{0,99}(?::[a-z0-9-]+)?')
_SENSITIVE = re.compile(r'auth|secret|token|passwd|password|proxy|credential|hook|'
                        r'pre-invoke|post-invoke|private|ssh|sudo|keyring|\.\.', re.I)
_TS = 1_000_000
_GAP = 24 * 3600 * _TS


def _put(bank, key, value, limit=65536):
    bank[key] = value
    bank.move_to_end(key)
    if len(bank) > limit:
        bank.popitem(last=False)


def _query(app, args):
    """Closed grammar. No command execution, option injection or mutation."""
    if any(_SENSITIVE.search(x) for x in args):
        return False
    if app == 'apt-config':
        return (len(args) == 3 and args[0] == 'shell'
                and re.fullmatch('[A-Za-z_][A-Za-z_0-9]{0,63}', args[1])
                and _KEY.fullmatch(args[2]))
    if app == 'dpkg' and args in (('--print-architecture',), ('--print-foreign-architectures',)):
        return True
    return (app in ('dpkg', 'dpkg-query') and len(args) in (2, 3)
            and args[0] in ('--status', '-s') and (len(args) == 2 or args[1] == '--')
            and _PACKAGE.fullmatch(args[-1]))


def _fields(body):
    # Do not accept trailing garbage, hidden duplicate fields or bad quoting.
    fields = {}
    pos = 0
    for match in _FIELDS.finditer(body):
        if body[pos:match.start()].strip() or match[1] in fields:
            return {}
        fields[match[1]] = match[2]
        pos = match.end()
    return fields if not body[pos:].strip() else {}


def _validate(tx):
    if len(tx.parts) != 7 or any(not _fields(b) for _, b in tx.parts):
        return None
    body = tx.parts[0][1]
    actor = _subject(body)
    if not actor or actor[-1] != 3 or actor[1:3] not in (('c000003e', '59'), ('c00000b7', '221')):
        return None
    uid, gid, auid, session = actor[0]
    f = _fields(body)
    if (auid != '4294967295' or session != auid or uid == auid or gid == auid
            or not all(re.fullmatch('[1-9][0-9]{0,6}', f.get(k, '')) for k in ('pid', 'ppid'))
            or f['pid'] == f['ppid']):
        return None
    exe = actor[-2]
    app = exe.rsplit('/', 1)[-1]
    if app not in _QUERY | {'dash', 'sh', 'ps'} or exe not in ('/bin/'+app, '/usr/bin/'+app):
        return None
    argv = _member(5, tx.parts[-1][1])
    cwd = _member(3, tx.parts[2][1])
    if (not argv or not cwd or not re.fullmatch(r'/[-a-zA-Z0-9_./+:]*', cwd)
            or not _safe(cwd.rstrip('/') + '/') or _SENSITIVE.search(cwd)):
        return None
    args = _fields(tx.parts[1][1])
    if (len(argv) > 5 or args.get('argc') != str(len(argv)) or len(args) != len(argv)+1
            or any(_decode(args.get('a'+str(j), '')) != a or not a for j, a in enumerate(argv))):
        return None
    paths = tuple(_member(4, b) for _, b in tx.parts[3:6])
    if any(not path or path[0] != str(j) or path[4] not in ('0100755', '0120777')
           for j, path in enumerate(paths)):
        return None
    first, second, loader = paths
    if (not _LOADER.fullmatch(loader[1]) or loader[4] != '0100755'
            or first[4] != '0100755' or first[1] != second[1]):
        return None
    shell = app in ('dash', 'sh')
    name = 'sh' if shell else app
    if (first[1] not in ('/bin/'+name, '/usr/bin/'+name) or argv[0] not in (name, first[1])
            or (not shell and first[1:] != second[1:])):
        return None
    identity = actor, cwd, paths
    if shell:
        match = _PROBE.fullmatch(argv[2]) if len(argv) == 3 and argv[1] == '-c' else None
        if not match:
            return None
        kind, detail = 'wrapper', match.groups()
    elif app == 'ps':
        if (len(argv) != 3 or argv[1] != '-p' or not re.fullmatch('[1-9][0-9]{0,6}', argv[2])
                or argv[0] != first[1]):
            return None
        kind, detail = 'child', (argv[0], argv[2])
    elif _query(app, argv[1:]):
        kind, detail = 'query', argv
    else:
        return None
    return kind, detail, identity, f['pid'], f['ppid']


def _observe(bank, key, now, pid):
    """Return previous distinct execution count and elapsed time, excluding now."""
    first, last, count, prev = bank.get(key, (now, 0, 0, None))
    if now <= last or (pid == prev and now - last < 60*_TS):
        return 0, 0
    if now - last > _GAP:
        first, count = now, 0
    _put(bank, key, (first, now, min(65535, count+1), pid))
    return count, min(86400, max(0, last-first)/_TS)


def build(events):
    """Return delayed evidence on complete bundles, never bare CWD or PATH."""
    rows = array('q')
    columns = {k: array('f') for k in _COLUMNS}
    pending, receipts, wrappers = OrderedDict(), OrderedDict(), OrderedDict()
    exact, family, probes = OrderedDict(), OrderedDict(), OrderedDict()
    peers, hosts, clock = {}, {}, {}

    def mark(tx, **values):
        for name, val in values.items():
            for p in tx.pos:
                columns[name][p] = val

    def bind(bank, key, peer, t):
        known, n, last = bank.get(key, (peer, 0, 0))
        if known != peer:
            bank[key] = None, 0, t
            return False
        if t <= last:
            return False
        bank[key] = peer, n+1, t
        return n >= 3

    for i, source, log, scope in events:
        if source not in SOURCES:
            continue
        if i < 0 or (rows and i <= rows[-1]):
            raise ValueError('raw row IDs must be strictly increasing')
        item = _parse(source, log)
        if not item:
            continue
        role, body, t, host, boot, serial = item
        native = source == SOURCES[0]
        pos = len(rows)
        rows.append(i)
        for name in columns:
            columns[name].append(name == 'risk')
        if not t or (native and (not serial or not isinstance(scope, (int, np.integer)) or scope <= 0)):
            continue
        if not native and not host:
            continue
        stream = (source, int(scope) if native else 0, host, boot)
        key = stream, serial
        latest = clock[stream] = max(clock.get(stream, 0), t)
        body = body.partition('\x1d')[0].strip()
        if not body or len(body) >= 1950 or t < latest:
            _put(pending, key, None, 4096)
            continue
        if role == 1:
            duplicate = key in pending and serial is not None
            _put(pending, key, None if duplicate else Bundle(i, t, body, pos), 4096)
            continue
        tx = pending.get(key)
        if tx is None:
            if serial:
                _put(pending, key, None, 4096)
            continue
        if not tx.add(i, t, role, body, pos):
            pending[key] = None
            continue
        if role != 5:
            continue
        pending[key] = None
        digest = tx.receipt()
        if not native:
            witness = receipts.get(digest)
            if not witness:
                continue
            receipts[digest] = None
            sensor, stamp, original_pos, ref = witness
            if (not 0 <= t-stamp <= 2*_TS
                    or (serial and serial != ref)):
                continue
            a = bind(peers, sensor, host, t)
            b = bind(hosts, host, sensor, t)
            if a and b:
                mark(tx, forward=1, **{k: columns[k][original_pos] for k in
                     ('query', 'wide', 'strict', 'risk', 'prior', 'span_s')})
            continue
        result = _validate(tx)
        if not result:
            continue
        kind, detail, identity, pid, ppid = result
        mark(tx, native=1)
        if kind == 'query':
            actor_key = stream, identity, detail[1]
            count, span = _observe(exact, (actor_key, detail), t, pid)
            n, seconds = _observe(family, actor_key, t, pid)
            strict = count >= 2 and span >= 300
            wide = strict or (count >= 1 and n >= 3 and seconds >= 1)
            mark(tx, query=1, risk=0, prior=count, span_s=span, strict=strict, wide=wide)
            _put(receipts, digest, (stream, t, pos, serial) if digest not in receipts else None)
        elif kind == 'wrapper':
            _put(wrappers, (stream, pid), (tx, detail, identity, ppid), 4096)
        else:
            parent = wrappers.pop((stream, ppid), None)
            if not parent:
                continue
            shell, request, wrapper_id, caller = parent
            if (detail != request or identity[0][0] != wrapper_id[0][0]
                    or identity[1] != wrapper_id[1] or not 0 <= t-shell.t <= 2*_TS
                    or i-shell.start > 64):
                continue
            n, seconds = _observe(probes, (stream, wrapper_id, caller, identity), t, pid)
            mark(shell, wrapper=1, probe=n >= 8 and seconds >= 1, prior=n, span_s=seconds)
            mark(tx, probe=n >= 8 and seconds >= 1, prior=n, span_s=seconds)

    return dict(row=np.frombuffer(rows, dtype=np.int64),
                **{'ra_'+k: np.frombuffer(v, dtype=np.float32) for k, v in columns.items()})
