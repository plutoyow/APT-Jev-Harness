"""Causal Windows evidence for residual alerts, scoped to one recording.

Keep every 1108 on the independent health channel, including malformed rows.
Only a repeated, structurally verified processing failure is a candidate for
removal from the *host-behaviour* queue. Never infer that a failed audit was
benign. A change in failed event, publisher or error starts a separate series.

A process GUID, PID, image and principal must agree on each Sysmon operation.
Strict evidence requires an earlier process creation. Wide evidence may also
use a process already running at capture start with a longer exact history.
No lifecycle event is itself eligible. No paths or identities are exported.
"""
from collections import deque
from operator import index
import re
from xml.etree import ElementTree as ET

import numpy as np

from .dns_context import HOUR, US, _id, _xml_time
from .parse_event import _COMP, _EVENT, _FIELDS
from .process_context import _guid


SOURCES = ('windows.security', 'windows.sysmon')
_COLS = ('health', 'file', 'registry', 'process', 'valid', 'linked', 'conflict',
         'risk', 'prior', 'span_s', 'gap_s', 'strict', 'wide')
# Protect service configuration, persistence, secrets and audit controls.
_SENSITIVE = re.compile(
    r'\\(?:services|security|sam|lsa|policies|policy|classes|clsid|winlogon|'
    r'run[^\\]*|startup|shell|command|tasks?|schedule|environment|autorun[^\\]*|'
    r'image file execution options|appinit[^\\]*|app paths|drivers|defender|'
    r'windows defender|eventlog|firewall[^\\]*|credentials?|secrets?|passwords?|'
    r'public|temp|downloads|desktop|recycle\.bin|windows|system32)(?:\\|$)', re.I)
_INTERPRETER = re.compile(
    r'\\(?:cmd|powershell(?:_ise)?|pwsh|cscript|wscript|mshta|rundll32|'
    r'regsvr32|msiexec|reg|schtasks|wmic|certutil|bitsadmin|sc|net|net1)\.exe$', re.I)
_UNSAFE = re.compile(r'[\x00-\x1f/<>|*?"]|(?:^|\\)\.{1,2}(?:\\|$)|[ .](?:\\|$)|\\\\')
_CLOCK = re.compile(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?(?:Z|\+00:00)')
# Failure of a log clear, audit change or agent stop must remain visible twice.
_AUDIT_CHANGE = {1100, 1101, 1102, 1104, 1108, 4719, 4902, 4904, 4905, 4906, 4907}


def _number(s, bits=32):
    if s and len(s) <= 20 and s.isascii() and s.isdecimal() and 0 < int(s) < 2**bits:
        return int(s)
    return 0


def _one(node, name):
    children = node.findall('{*}' + name)
    if len(children) != 1:
        raise ValueError('missing or ambiguous element')
    return children[0]


def _value(node, name):
    elem = _one(node, name)
    if len(elem) or not elem.text:
        raise ValueError('missing text')
    return elem.text


def _parse(raw, code, health):
    if '<!' in raw:
        raise ValueError('unsupported XML declaration')
    doc = ET.fromstring(raw)
    system = _one(doc, 'System')
    if _value(system, 'EventID') != code:
        raise ValueError('event identity')
    channel = _value(system, 'Channel').lower()
    provider = _one(system, 'Provider').get('Name', '').lower()
    expected = ('security', 'microsoft-windows-eventlog') if health else (
        'microsoft-windows-sysmon/operational', 'microsoft-windows-sysmon')
    if (channel, provider) != expected:
        raise ValueError('unverified channel')
    clock = _one(system, 'TimeCreated').get('SystemTime', '')
    t = _xml_time(clock) if _CLOCK.fullmatch(clock) else 0
    host = _id(_value(system, 'Computer'))
    rid = _number(_value(system, 'EventRecordID'), 64)
    if not (host and t and rid):
        raise ValueError('unverifiable identity')
    if health:
        proc = _number(_one(system, 'Execution').get('ProcessID'))
        failure = _one(_one(doc, 'UserData'), 'EventProcessingFailure')
        pub = _id(_value(failure, 'PublisherID'))
        error = _number(_value(failure, 'ErrorCode'))
        failed = _value(failure, 'EventID')
        if (len(failure) != 3 or not pub or not proc or not error
                or not re.fullmatch(r'0|[1-9]\d{0,4}', failed) or int(failed) > 65535):
            raise ValueError('incomplete failure')
        return host, t, rid, (proc, pub, error, int(failed))
    fields = {}
    for element in _one(doc, 'EventData'):
        name = element.get('Name')
        if not name or name in fields or len(element):
            raise ValueError('ambiguous fields')
        fields[name] = element.text or ''
    return host, t, rid, fields


def _operation(code, g):
    """Only simple data files and typed, non-sensitive registry operations."""
    if _id(g.get('RuleName')) or g.get('NewName') or g.get('Hashes'):
        return None
    target = g.get('TargetFilename' if code == '11' else 'TargetObject', '')
    if not target or _UNSAFE.search(target) or _SENSITIVE.search(target):
        return None
    if code == '11':
        if (not re.fullmatch(r'[a-z]:\\[^:]+\.(?:log|etl|state|tmp)', target, re.I)
                or g.get('Details') or g.get('EventType') or g.get('TargetObject')):
            return None
    else:
        if not re.fullmatch(r'HK(?:U|LM|CU)\\[^:]+', target, re.I) or g.get('TargetFilename'):
            return None
        if code == '12':
            if g.get('EventType') != 'CreateKey' or g.get('Details'):
                return None
        elif (g.get('EventType') != 'SetValue' or
              not re.fullmatch(r'DWORD \(0x[0-9a-fA-F]{8}\)', g.get('Details', ''))):
            return None
    # Include all reported operation attributes except recording timestamps.
    return code, tuple(sorted((k, v) for k, v in g.items() if k not in ('UtcTime', 'CreationUtcTime')))


def _observe(bank, key, t, health, linked):
    times = bank.setdefault(key, deque())
    while times and times[0] < t - HOUR:
        times.popleft()
    if not times or times[-1] < t:
        times.append(t)
    # A burst of co-timed records supplies exactly one vote to later records.
    n = len(times) - 1
    span = (times[-2] - times[0]) / US if n else 0
    gap = (t - times[-2]) / US if n else -1
    mature = n >= 8 and span >= 60 and gap <= 300
    strict = mature and (health or linked)
    wide = (n >= 4 and span >= 15 and gap <= 600) if health or linked else mature
    return n, span, gap, strict, wide


def build(events):
    """Consume strictly increasing raw ordinals. Neither sort nor read ahead."""
    rows, vectors = [], []
    banks, clocks, live, pids, retired = {}, {}, {}, {}, set()
    last = -1
    for row, source, raw in events:
        row = index(row)
        if row <= last:
            raise ValueError('non-increasing raw ordinal')
        last = row
        if source not in SOURCES or not isinstance(raw, str):
            continue
        health = source == SOURCES[0]
        match = _EVENT.search(raw)
        if not match:
            continue
        code = match[1]
        if code not in (('1108',) if health else ('1', '5', '11', '12', '13')):
            continue
        rows.append(row)
        out = [health, code == '11', code in ('12', '13'), code in ('1', '5'),
               False, False, False, True, 0, 0, -1, False, False]
        vectors.append(out)
        try:
            host, t, rid, payload = _parse(raw, code, health)
        except (ET.ParseError, ValueError, TypeError, LookupError, OverflowError):
            # Truncated lifecycle XML cannot prove that an old PID is still live.
            if not health and code in ('1', '5'):
                machine = _COMP.search(raw)
                host = _id(machine[1]) if machine else ''
                # Partial extraction may invalidate state but cannot activate it.
                fields = dict(_FIELDS.findall(raw))
                guid = _guid(fields.get('ProcessGuid'))
                pid = _number(fields.get('ProcessId'))
                if host and guid and pid:
                    affected = {(host, guid), pids.get((host, pid))} - {None}
                else:
                    affected = {key for key in live if not host or key[0] == host}
                for key in affected:
                    retired.add(key)
                    state = live.pop(key, None)
                    if state:
                        pids.pop((key[0], state[0]), None)
            continue
        scope = source, host
        out[4] = True
        prev_t, prev_id = clocks.get(scope, (0, 0))
        if t < prev_t or rid <= prev_id:
            out[6] = True
            # A rollback with increasing record ordinals starts a fresh epoch.
            # Discard its boundary row and every vote from the former epoch.
            banks.pop(scope, None)
            if rid > prev_id:
                clocks[scope] = t, rid
            if not health:
                for key in [key for key in live if key[0] == host]:
                    retired.add(key)
                    pids.pop((host, live.pop(key)[0]), None)
            continue
        clocks[scope] = t, rid
        bank = banks.setdefault(scope, {})
        if health:
            if payload[-1] not in _AUDIT_CHANGE:
                out[7] = False
                out[8:] = _observe(bank, payload, t, True, False)
            continue

        g = payload
        guid, pid = _guid(g.get('ProcessGuid')), _number(g.get('ProcessId'))
        image, user = _id(g.get('Image')), _id(g.get('User'))
        key, pk = (host, guid), (host, pid)
        prior = live.get(key)
        owner = pids.get(pk)
        if owner and owner != key:
            retired.add(owner)
            live.pop(owner, None)
            pids.pop(pk)
            if code != '1':
                retired.add(key)
        if (code == '5' or key in retired or not (pid and guid and image and user)
                or (prior and (code == '1' or prior[:3] != (pid, image, user)))):
            out[6] = code != '5' or not prior or prior[:3] != (pid, image, user)
            retired.add(key)
            if prior:
                live.pop(key)
                pids.pop((host, prior[0]), None)
            continue
        if not prior:
            prior = (pid, image, user, t, code == '1')
            live[key] = prior
            pids[pk] = key
        linked = bool(prior[4] and prior[3] < t <= prior[3] + 24 * HOUR)
        out[5] = linked
        if (code == '1' or (prior[4] and not linked) or t > prior[3] + 24 * HOUR
                or not re.fullmatch(r'[a-z]:\\[^:]+\.exe', image) or _UNSAFE.search(image)
                or _INTERPRETER.search(image) or _SENSITIVE.search(image)):
            continue
        operation = _operation(code, g)
        if operation is None:
            continue
        out[7] = False
        out[8:] = _observe(bank, operation, t, False, linked)
    data = np.asarray(vectors, dtype=np.float32).reshape((-1, len(_COLS)))
    return {'row': np.asarray(rows, dtype=np.int64),
            **{'hw_' + name: data[:, j].copy() for j, name in enumerate(_COLS)}}
