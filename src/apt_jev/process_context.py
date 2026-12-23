"""process Windows host and process history on full recording timelines.

Time is the original event clock, with microsecond resolution. Histories
exclude equal timestamps. Process instances are scoped by capture, source
and machine. A PID is not a durable identity. It can corroborate a known
image but cannot activate a strong association on its own. Unknown clocks,
ambiguous generations and missing fields do not authorize a downgrade.
"""
from collections import Counter
from html import unescape
from itertools import groupby
from operator import attrgetter, index
import re
from typing import NamedTuple

import numpy as np

from .dns_context import CLOCK, _id, _xml_time, loads, US, HOUR
from .parse_event import _COMP, _EVENT, _FIELDS, _pid


SOURCES = ('windows.ecar', 'windows.security', 'windows.sysmon')
OTHER, CREATE, STOP, FILE, REGISTRY, MODULE = range(6)
_ROLES = {'1': CREATE, '5': STOP, '7': MODULE, '11': FILE, '12': REGISTRY,
          '13': REGISTRY, '14': REGISTRY, '15': FILE, '23': FILE, '26': FILE}
_GUID = re.compile(r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|[0-9a-f]{32}')
_COLS = ('valid', 'host', 'guid', 'pid', 'image', 'user', 'target', 'create',
         'stop', 'file', 'registry', 'module', 'linked', 'pid_match', 'parent',
         'conflict', 'age_s', 'actor_n', 'role_n', 'same_n', 'gap_s', 'span_s',
         'repeat', 'stable')


class Event(NamedTuple):
    row: int
    t: int
    host: int
    guid: int
    parent: int
    pid: int
    image: int
    user: int
    kind: int
    role: int
    target: int
    detail: int


def _guid(value):
    v = _id(value)
    if v.startswith('{') and v.endswith('}'):
        v = v[1:-1]
    if v.strip('-0') and _GUID.fullmatch(v):
        return v.replace('-', '')
    return ''


def _parse(row, source, log, intern):
    if source == 'windows.ecar':
        v = loads(log)
        obj, action = _id(v.get('object')), _id(v.get('action'))
        if obj == 'flow' or not obj or not action:
            return None
        p = v.get('properties') or {}
        host = _id(v.get('hostname'))
        scope = (source, v.get('tenant_id'), v.get('sensor_id'), host)
        t = int(v.get('timestamp_ms') or 0) * 1000
        code = obj + '.' + action
        role = {'process.create': CREATE, 'process.terminate': STOP,
                'module.load': MODULE}.get(code, {'file': FILE, 'registry': REGISTRY}.get(obj, OTHER))
        guid = _guid(v.get('objectID') if role in (CREATE, STOP) else v.get('actorID'))
        parent = _guid(v.get('actorID')) if role == CREATE else ''
        pid = _pid(v.get('pid'))
        image = _id(p.get('image_path'))
        user = _id(v.get('principal'))
        target = _id(p.get('file_path') or p.get('registry_key') or p.get('target_image_path'))
        detail = tuple(p.get(k) for k in ('command_line', 'registry_value', 'logon_id',
                                           'granted_access', 'outcome', 'hashes'))
    else:
        eid = _EVENT.search(log)
        if not eid:
            return None
        code = eid[1]
        sysmon = source == 'windows.sysmon'
        if (sysmon and code in ('3', '22')) or (not sysmon and code == '5156'):
            return None
        machine, clock = _COMP.search(log), CLOCK.search(log)
        host = _id(machine[1]) if machine else ''
        scope = (source, host)
        t = _xml_time(clock[1]) if clock else 0
        g = dict(_FIELDS.findall(log)).get
        role = _ROLES.get(code, OTHER) if sysmon else {'4688': CREATE, '4689': STOP}.get(code, OTHER)
        guid = _guid(g('ProcessGuid') or g('ProcessGUID') or g('SourceProcessGUID') or g('SourceProcessGuid'))
        parent = _guid(g('ParentProcessGuid') or g('ParentProcessGUID')) if role == CREATE else ''
        if not sysmon and role == CREATE:
            pid = _pid(g('NewProcessId'))
            image = _id(g('NewProcessName'))
        else:
            pid = _pid(g('ProcessId') or g('ProcessID') or g('SourceProcessId'))
            image = _id(g('Image') or g('SourceImage') or g('ProcessName'))
        user = _id(g('User') or g('SourceUser') or g('SubjectUserSid'))
        target = _id(g('TargetFilename') or g('TargetObject') or g('ImageLoaded') or g('TargetImage'))
        detail = tuple(g(k) for k in ('EventType', 'Details', 'NewName', 'Hashes',
                                        'GrantedAccess', 'CommandLine', 'SignatureStatus'))
    if role in (CREATE, STOP):
        target = image
    return Event(row, t if 0 < t <= 2**63-1 else 0, intern(scope) if host else 0,
                 intern(guid), intern(parent), int(pid) if pid and 0 < int(pid) < 2**32 else 0,
                 intern(unescape(image)), intern(user), intern((source, code)), role,
                 intern(unescape(target)), intern(detail) if any(detail) else 0)


class History:
    """One vote per distinct earlier timestamp; expire after an hour of silence."""
    __slots__ = ('count', 'first', 'last')

    def __init__(self, t):
        self.count, self.first, self.last = 1, t, t

    def add(self, t):
        if t - self.last > HOUR:
            self.__init__(t)
        elif t > self.last:
            self.count += 1
            self.last = t


def _history(bank, key, t):
    prev = bank.get(key)
    return prev if prev and t - prev.last <= HOUR else None


def build(events):
    """Return one finite numeric vector per retained event, indexed in raw order."""
    rows, pool = [], {}
    def intern(v):
        return pool.setdefault(v, len(pool) + 1) if v else 0

    for i, source, raw in events:
        if source not in SOURCES:
            continue
        try:
            e = _parse(index(i), source, raw, intern)
        except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
            continue
        if e is not None:
            rows.append(e)
    del pool
    rows.sort(key=attrgetter('row'))
    keys = np.fromiter((e.row for e in rows), dtype=np.int64, count=len(rows))
    if len(keys) and (keys[0] < 0 or np.any(keys[1:] <= keys[:-1])):
        raise ValueError('invalid or duplicate process ordinal')
    output = np.zeros((len(rows), len(_COLS)), dtype=np.float32)
    instances, pids, closed = {}, {}, set()
    stats = {}
    order = sorted(range(len(rows)), key=lambda i: rows[i].t)
    for t, group in groupby(order, key=lambda i: rows[i].t):
        updates, starts, stops = [], [], []
        for i in group:
            e = rows[i]
            active = bool(t and e.host)
            begin, stop = e.role == CREATE, e.role == STOP
            output[i, :12] = (active, bool(e.host), bool(e.guid), bool(e.pid), bool(e.image),
                              bool(e.user), bool(e.target), begin, stop, e.role == FILE,
                              e.role == REGISTRY, e.role == MODULE)
            output[i, 16:22] = -1
            if not active:
                continue

            gk, pk = (e.host, e.guid), (e.host, e.pid)
            born = instances.get(gk)
            running = pids.get(pk)
            parent = instances.get((e.host, e.parent))
            # A newer incarnation of the same PID or a stop vetoes the old join.
            clash = bool(e.guid and (gk in closed or (born and begin)
                         or (born and born.pid and e.pid and e.pid != born.pid)
                         or (born and born.image and e.image and e.image != born.image)
                         or (not begin and running and running.guid and running.guid != e.guid)))
            linked = bool(born and not begin and not clash and t - born.t <= 24 * HOUR)
            weak = bool(not clash and not begin and running and e.image and running.image == e.image
                        and t - running.t <= HOUR)
            parent_ok = bool(parent and e.parent != e.guid and t - parent.t <= 24 * HOUR)
            output[i, 12:17] = (linked, weak, parent_ok, clash, (t - born.t) / US if linked else -1)
            if not begin and e.guid and not clash:
                actor = ('a', gk, born.t if born else 0)
                prev = _history(stats, actor, t)
                output[i, 17] = prev.count if prev else 0
                updates.append(actor)
                if e.target and e.image and e.user and e.role in (FILE, REGISTRY, MODULE):
                    key = ('e', actor, e.kind, e.image, e.user, e.target, e.detail)
                    history = _history(stats, key, t)
                    output[i, 19] = 0
                    if history:
                        gap, span = (t - history.last) / US, (history.last - history.first) / US
                        repeated = history.count >= 8 and span >= 60 and gap <= 300
                        stable = bool(repeated and linked and weak and born.image == e.image
                                      and born.user and born.user == e.user)
                        output[i, 19:] = (history.count, gap, span, repeated, stable)
                    updates.append(key)
            if e.image:
                role = ('r', e.host, e.kind, e.image, e.user)
                prev = _history(stats, role, t)
                output[i, 18] = prev.count if prev else 0
                updates.append(role)
            if begin:
                starts.append(e)
            if stop:
                stops.append(e)
        # Apply lifecycle changes only after every co-timed row has been scored.
        for key in updates:
            if key in stats:
                stats[key].add(t)
            else:
                stats[key] = History(t)
        for e in stops:
            gk, pk = (e.host, e.guid), (e.host, e.pid)
            if e.guid:
                closed.add(gk)
                born = instances.pop(gk, None)
                if born and pids.get((e.host, born.pid)) is born:
                    del pids[e.host, born.pid]
            prior = pids.get(pk)
            if prior and (not e.guid or prior.guid == e.guid):
                del pids[pk]
                if prior.guid:
                    instances.pop((e.host, prior.guid), None)
                    closed.add((e.host, prior.guid))
        if starts:
            counts = Counter((e.host, e.pid) for e in starts if e.pid)
            duplicate = Counter((e.host, e.guid) for e in starts if e.guid)
            for e in starts:
                pk, gk = (e.host, e.pid), (e.host, e.guid)
                prior = pids.pop(pk, None)
                if prior and prior.guid:
                    instances.pop((e.host, prior.guid), None)
                    closed.add((e.host, prior.guid))
                if counts[pk] > 1 or duplicate[gk] > 1 or gk in instances or gk in closed:
                    if e.guid:
                        previous = instances.pop(gk, None)
                        if previous and pids.get((e.host, previous.pid)) is previous:
                            del pids[e.host, previous.pid]
                        closed.add(gk)
                    continue
                if e.guid:
                    instances[gk] = e
                if e.pid:
                    pids[pk] = e
    return {'row': keys, **{'process_ctx_' + name: output[:, n].copy() for n, name in enumerate(_COLS)}}
