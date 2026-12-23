from pathlib import Path
from functools import lru_cache
from time import perf_counter
import hashlib, json, orjson, re
import numpy as np




K = ('template', 'history', 'sequence', 'combined', 'conservative')

HEADER = re.compile('^type=(\\w+)\\s+msg=audit\\((\\d+)(?:\\.(\\d+))?:(\\d+)\\):?\\s*')

FIELD = re.compile('\\b(auid|uid|euid|tty|ses|SYSCALL|syscall|success|exe|comm|key|name|nametype|mode|ouid|ogid|inode|dev|items)=(?:"([^"]*)"|(\\S+))')

HEX = re.compile('[0-9A-Fa-f]{2,}')

RISK = re.compile('(?:https?://|/dev/(?:tcp|udp)/|/(?:tmp|var/tmp|dev/shm)/|(?:^|[ /])(?:sudo|su|scp|sftp|ssh|curl|wget|nc|ncat|socat|chmod|chown|mount|insmod|useradd|usermod|base64|openssl|passwd|crontab|setcap)(?:\\s|$)|\\b(?:eval|exec)\\s|\\.ssh/|/etc/(?:shadow|sudoers|passwd|cron)|[a-zA-Z0-9+/]{96,}={0,2})', re.I)

VARIABLE = re.compile('(?<![\\w.])(?:\\d{10,}|[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})(?![\\w.])')

DT = np.dtype([('ms', 'i8'), ('stream', 'i8'), ('actor', 'i8'), ('template', 'i8'), ('full', 'i8'), ('guard', '?'), ('background', '?'), ('times', 'i4')])

def decode(s):
    if s.startswith('"'):
        return s.strip('"')
    if len(s) % 2 == 0 and HEX.fullmatch(s):
        try:
            return bytes.fromhex(s).decode('utf-8', 'replace').replace('\x00', ' ').strip()
        except ValueError:
            pass
    return s

def attributes(s):
    return {k: q or u or '' for (k, q, u) in FIELD.findall(s)}

def make_feature(stream, stamp, items):
    kinds = tuple(sorted(items))
    sc = attributes(items.get('SYSCALL', [''])[0])
    kind = sc.get('SYSCALL', sc.get('syscall', ''))
    actor = hash((stream, sc.get('auid'), sc.get('uid'), sc.get('euid'), sc.get('tty'), sc.get('ses')))
    exe = sc.get('exe', sc.get('comm', ''))
    cwd = items.get('CWD', [''])[0]
    proctitle = decode(items.get('PROCTITLE', [''])[0].partition('=')[2])
    argv = tuple(items.get('EXECVE', ()))
    command = proctitle or ' '.join(argv)
    paths = tuple(sorted((x for x in items.get('PATH', ()))))
    template = hash((stream, kind, exe, VARIABLE.sub('<id>', command), sc.get('success'), kinds))
    exact = hash((actor, template, argv, proctitle, cwd, paths, sc.get('key'), sc.get('items')))
    complete = stamp > 0 and stream and exe and command and cwd and (len(argv) == 1) and (len(items.get('SYSCALL', ())) == 1) and (len(items.get('PROCTITLE', ())) == 1) and (sc.get('items') == str(len(paths))) and paths and (sc.get('success') == 'yes') and set(kinds).issubset({'SYSCALL', 'PROCTITLE', 'EXECVE', 'CWD', 'PATH'}) and sc.get('uid') and (sc.get('euid') == sc.get('uid')) and (sc.get('tty') == '(none)') and (sc.get('auid') in ('4294967295', 'unset', '-1'))
    guard = not complete or bool(RISK.search(command)) or any((len(s) > 1950 for lst in items.values() for s in lst))
    return (stamp, stream, actor, template, exact, guard, bool(complete), len(paths))

def observe(table, key, now, reset):
    (last, n) = table.get(key, (-10 ** 15, 0))
    n = 1 if now - last > reset else n + 1
    table[key] = (now, n)
    return (n, now - last)

def early(n, minimum):
    return n <= minimum or n & n - 1 == 0

def decide(ft, close):
    order = np.lexsort((close, ft['ms']))
    result = np.zeros((len(ft), len(K)), bool)
    templates = {}
    entities = {}
    sequences = {}
    context = {}
    cadence = {}
    active = {}
    refresh = {}
    fields = [ft[k].tolist() for k in ('ms', 'actor', 'template', 'full', 'guard')]
    (stamps, actors, templates_in, exacts, guards) = fields
    for j in order.tolist():
        (ms, actor, t, e) = (stamps[j], actors[j], templates_in[j], exacts[j])
        if not ms:
            result[j] = True
            continue
        (prev2, prev1, previous) = context.get(actor, (0, 0, 0))
        if ms - previous > 30000:
            prev2 = prev1 = 0
        context[actor] = (prev1, t, ms)
        if guards[j]:
            active[actor] = ms + 30000
            result[j] = True
            continue
        (nt, _) = observe(templates, t, ms, 3600000)
        (ne, gap) = observe(entities, e, ms, 600000)
        (ns, _) = observe(sequences, (actor, prev2, prev1, t), ms, 600000)
        kt = early(nt, 4)
        kh = early(ne, 8)
        ks = early(ns, 4)
        union = kt or kh or ks
        if ne == 1 or ns == 1:
            active[actor] = ms + 30000
        (expected, nstable) = cadence.get(e, (0, 0))
        if ne == 1:
            expected = nstable = 0
        elif expected and abs(gap - expected) <= max(30, expected * 0.2) and (gap > 0):
            nstable += 1
            expected = 0.875 * expected + 0.125 * gap
        else:
            expected = gap
            nstable = 0
        cadence[e] = (expected, nstable)
        safe = union or ne <= 32 or nstable < 8 or (ms <= active.get(actor, 0)) or (ms - refresh.get(e, 0) >= 900000)
        if safe:
            refresh[e] = ms
        result[j] = (kt, kh, ks, union, safe)
    return result
