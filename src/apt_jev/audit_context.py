"""audit. Prefix-only Linux audit features, scoped to one recording per build.

Input order is the simulated publication order. A late event never borrows
future state. Exact repeated payload counts without a host are descriptive
recording-level statistics ONLY. They cannot provide transaction or actor
evidence. The source of a remote login ("hostname=") is not the sensor ID.

Roles: 1 SYSCALL, 2 EXECVE, 3 CWD, 4 PATH, 5 PROCTITLE, 6 SOCKADDR,
7 EOE, 8 other audit record. Numbers are categorical. Unknowns are -1.
"""
from array import array
from collections import OrderedDict
from functools import lru_cache
import hashlib
import re

import numpy as np

from .parse_event import _LOG, _time

SOURCES = ('linux.audit', 'linux.syslog')
_COLUMNS = ('audit', 'role', 'host', 'serial', 'joinable', 'tx_prior', 'tx_subject',
            'subject', 'success', 'priv_change', 'sensitive', 'repeat', 'span_s',
            'regular', 'strength')
_ROLE = {'SYSCALL': 1, 'EXECVE': 2, 'CWD': 3, 'PATH': 4, 'PROCTITLE': 5,
         'SOCKADDR': 6, 'EOE': 7}
# Only trusted structured prefixes are parsed as envelope fields. A boot
# identifier must be supplied by collection; never search the free text for it.
_HEADER = re.compile(
    r'^(?:node=([\w.:-]+)\s+)?(?:boot_id=([a-fA-F0-9-]{16,64})\s+)?'
    r'type=([A-Z0-9_]+)\s+msg=audit\((\d{1,11})(?:\.(\d{1,9}))?:(\d{1,20})\):?\s*')
# Forwarders may retain just the RFC5424 envelope and the role.
_FORWARD = re.compile(r'^(?:\S+\s+-\s+-\s+)?(?:type=)?([A-Z][A-Z0-9_]*)(?:\s+|$)')
_RFC = re.compile(r'^(?:<\d+>\d+\s+)?(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)(?:\.(\d+))?')
_FIELDS = re.compile(r'(?:^|\s)([\w]+)=("[^"]*"|\x27[^\x27]*\x27|\S+)')
_CAUTION = re.compile(
    r'(?:https?://|/dev/(?:tcp|udp)/|/(?:tmp|var/tmp|dev/shm)/|'
    r'/(?:etc/(?:shadow|sudoers|passwd|cron)|\.ssh/)|\b(?:sudo|su|ssh|curl|wget|'
    r'netcat|ncat|socat|chmod|chown|mount|insmod|useradd|usermod|passwd|setcap)\b)', re.I)
_MISSING = {'', '-', '?', 'unknown', '(none)', '(null)', 'localhost', 'localhost.localdomain'}
_GAP_LIMIT = 600_000_000
_HISTORY_CAP = 65536
_TX_CAP = 4096


def _micros(sec, fraction):
    return sec * 1_000_000 + int(((fraction or '') + '000000')[:6]) if sec > 0 else 0


def _parse(source, text):
    """Return role, body, arrival proxy, host, boot, audit stamp+serial."""
    syslog = source == SOURCES[1]
    host = ''
    now = 0
    if syslog:
        env = _LOG.match(text)
        if not env or env[4].partition('[')[0].rstrip(':').lower() not in ('audit', 'auditd'):
            return None
        host = env[3].lower()
        if host in _MISSING:
            host = ''
        # Python 3.10 cannot parse ISO 8601 Z or the compact UTC offset.
        offset = env[2] or ''
        if offset == 'Z':
            offset = '+00:00'
        elif len(offset) == 5:
            offset = offset[:3] + ':' + offset[3:]
        now = _micros(_time(env[1] + offset), _RFC.match(text)[2])
        text = env[5]
        # RFC5424's PROCID, MSGID and NILVALUE structured-data fields.
        bits = text.split(None, 3)
        if len(bits) == 4 and bits[1:3] == ['-', '-']:
            text = bits[3]
    m = _HEADER.match(text)
    if m:
        node = (m[1] or '').lower()
        if node in _MISSING:
            node = ''
        if not syslog:
            host = node
            now = _micros(int(m[4]), m[5])
        elif node and node != host:
            host = ''  # contradictory envelope, no identity-dependent evidence
        serial = (m[4], m[5], m[6]) if int(m[4]) > 0 else None
        return _ROLE.get(m[3], 8), text[m.end():], now, host, m[2], serial
    if syslog:
        f = _FORWARD.match(text)
        if f:
            return _ROLE.get(f[1], 8), text[f.end():], now, host, None, None
    return -1, '', now, host, None, None


@lru_cache(4096)
def _context(role, body):
    """Extract only bounded behavioural fields, never PID alone as a subject."""
    success = changed = -1
    subject = None
    if role == 1:
        values = {}
        for k, v in _FIELDS.findall(body):
            if k in values:
                return None, -1, -1, 1
            values[k] = v.strip('"\x27')
        get = values.get
        result = get('success')
        success = 1 if result == 'yes' else 0 if result == 'no' else -1
        uid, euid = get('uid', ''), get('euid', '')
        if uid.isdecimal() and euid.isdecimal():
            changed = int(uid != euid)
        exe, op = get('exe', ''), get('syscall') or get('SYSCALL')
        if exe.startswith('/') and op and changed >= 0:
            subject = (uid, euid, get('auid'), get('ses'), exe, op)
    check = body
    if role == 5 and body.startswith('proctitle='):
        value = body[10:]
        if len(value) < 4096 and len(value) % 2 == 0 and value.isalnum():
            try:
                check = bytes.fromhex(value).replace(b'\0', b' ').decode('utf-8', 'replace')
            except ValueError:
                pass
    return subject, success, changed, int(len(body) >= 1950 or bool(_CAUTION.search(check)))


def _observe(history, key, now):
    """Previous distinct observations and their span. Reset after inactivity."""
    prior = history.get(key)
    if prior is None or now - prior[0] > _GAP_LIMIT:
        if prior is None and len(history) >= _HISTORY_CAP:
            history.popitem(last=False)
        history[key] = (now, now, 1, 0, 0)
        return 0, 0, 0
    last, first, n, expected, stable = prior
    gap = now - last
    if gap <= 0:
        # No credit for duplicates, clock rollback or out-of-order messages.
        return -1, -1, -1
    if expected and abs(gap - expected) <= max(30000, expected * .20):
        stable = min(255, stable + 1)
        expected = (7 * expected + gap) // 8
    else:
        expected, stable = gap, 0
    history[key] = now, first, min(n + 1, 65535), expected, stable
    history.move_to_end(key)
    return n, min((now - first) / 1_000_000, 86400), stable


def build(events):
    """Consume (raw row, source, log) once. No cross-source transaction joins.

    tx_prior counts earlier members of an explicitly scoped transaction, never
    future members. tx_subject indicates an earlier, unambiguous SYSCALL actor.
    strength describes the repetition of successful operations by a subject.
    """
    row = array('q')
    data = array('f')
    transactions, history = OrderedDict(), OrderedDict()
    for i, source, log in events:
        if source not in SOURCES:
            continue
        if row and i <= row[-1]:
            raise ValueError('audit requires increasing physical row IDs')
        row.append(i)
        obs = _parse(source, log)
        if obs is None:
            data.extend((0, -1, 0, 0, 0, -1, -1, -1, -1, -1, -1, -1, -1, -1, 0))
            continue
        role, body, now, host, boot, serial = obs
        subject, success, changed, caution = _context(role, body)
        join = bool(host and boot and serial and now)
        prior_n = prior_subject = -1
        if join:
            key = (source, host, boot, serial)
            prev = transactions.get(key)
            if prev is None or now - prev[0] > 120_000_000:
                prev = (now, now, 0, 0, False)
            start, latest, count, has_actor, seen_call = prev
            if now < latest or has_actor < 0 or (role == 1 and seen_call):
                # Ambiguous or reused transaction. Do not inherit the old actor.
                transactions[key] = (start, max(now, latest), count, -1, seen_call)
                join = False
            else:
                prior_n, prior_subject = count, has_actor
                transactions[key] = (start, now, min(count + 1, 65535),
                                     int(has_actor or subject is not None), seen_call or role == 1)
            if role == 7:
                del transactions[key]
            elif len(transactions) > _TX_CAP:
                transactions.popitem(last=False)
        repeats = span = regular = -1
        strength = 0.
        if now and role in (1, 2, 3, 4, 5, 6) and body and len(body) < 1950:
            # A recording-level count of identical fragments is allowed even
            # without host identity. It must never vote for a strong join.
            payload = hashlib.blake2b(body.encode('utf-8', 'replace'), digest_size=16).digest()
            repeats, span, regular = _observe(history, (source, host, boot, role, payload), now)
            if host and subject and success == 1 and changed == 0 and not caution:
                n, seconds, cadence = _observe(history, (source, host, boot, role, subject), now)
                if n >= 8 and seconds >= 60 and cadence >= 4:
                    strength = 1. if n >= 32 and cadence >= 8 else .5
        data.extend((1, role, int(bool(host)), int(bool(serial)), int(join),
                     prior_n, prior_subject, int(subject is not None), success, changed,
                     caution, repeats, span, regular, strength))
    _context.cache_clear()
    matrix = np.frombuffer(data, dtype=np.float32).reshape(-1, len(_COLUMNS))
    return dict(row=np.frombuffer(row, dtype=np.int64),
                **{'audit_ctx_' + name: matrix[:, j] for j, name in enumerate(_COLUMNS)})
