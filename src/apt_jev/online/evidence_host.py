"""Persistent counterpart of host_residual.build(), including malformed lifecycle vetoes."""
from operator import index
import re
from xml.etree import ElementTree as ET

from apt_jev.host_residual import (
    SOURCES, HOUR, _EVENT, _COMP, _FIELDS, _id, _guid, _parse, _number,
    _operation, _observe, _AUDIT_CHANGE, _UNSAFE, _SENSITIVE, _INTERPRETER,
)


def windows(state, events, emit, watermark_us):
    banks, clocks, live, pids, retired = state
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
        prev_t, prev_id = clocks.get(scope, (0, 0))
        if t > watermark_us or t < prev_t or rid <= prev_id:
            # A rollback with increasing record ordinals starts a fresh epoch.
            # Discard its boundary row and every vote from the former epoch.
            banks.pop(scope, None)
            if rid > prev_id and t <= watermark_us:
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
                if _observe(bank, payload, t, True, False)[3]:
                    emit("health", row)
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
        if (code == '1' or (prior[4] and not linked) or t > prior[3] + 24 * HOUR
                or not re.fullmatch(r'[a-z]:\\[^:]+\.exe', image) or _UNSAFE.search(image)
                or _INTERPRETER.search(image) or _SENSITIVE.search(image)):
            continue
        operation = _operation(code, g)
        if operation is None:
            continue
        if _observe(bank, operation, t, False, linked)[3] and linked:
            emit("endpoint", row)
