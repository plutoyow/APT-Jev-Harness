from pathlib import Path
from functools import lru_cache
from time import perf_counter
import hashlib, json, orjson, re
import numpy as np




NAMES = ('template', 'history', 'sequence', 'combined', 'conservative')

PRI = re.compile('<(\\d{1,3})>\\d+')

FRACTION = re.compile('\\.(\\d+)')

FLOATING = re.compile('\\b(?:0x[a-fA-F\\d]+|[a-fA-F\\d]{12,}|\\d+\\.\\d+|\\d+|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})\\b')

SECURITY = re.compile('\\b(?:auth(?:entication|orization)?|unauthori[sz]ed|invalid user|password|login|logout|logon|session|credentials?|privilege[s]?|account|access denied|permission denied|denied by|publickey|certificate|signature|integrity|command|improper|malicious|intrusion|exploit|compromised|tamper(?:ing)?|avc|proctitle|auid|syscall|nametype|execve|argc|cwd|euid|cap_fver|terminal|escalat(?:e|ion))\\b|/etc/(?:shadow|passwd|sudoers|cron)|/\\.ssh/|/(?:tmp|var/tmp|dev/shm)/|https?://', re.I)

DT = np.dtype([('ms', 'i8'), ('actor', 'i8'), ('template', 'i8'), ('exact', 'i8'), ('guard', '?')])

@lru_cache(40000)
def content(body):
    return (hash(FLOATING.sub('#', body.casefold())), bool(SECURITY.search(body)))

def features(text, second):
    line = text.split(None, 7)
    if len(line) != 8 or not second:
        return (0, 0, 0, 0, True)
    (prefix, date, host, app, pid, msgid, header, body) = line
    m = PRI.fullmatch(prefix)
    if not m or host == '-' or app == '-' or (not body):
        return (0, 0, 0, 0, True)
    pri = int(m[1])
    timepart = FRACTION.search(date)
    ms = second * 1000 + (int((timepart[1] + '000')[:3]) if timepart else 0)
    (template, protected) = content(body)
    actor = hash((host.casefold(), app, pri, msgid))
    exact = hash((actor, pid, header, body))
    guard = protected or pri // 8 in (4, 10) or pri % 8 <= 2 or (len(text) >= 1950) or (header != '-')
    return (ms, actor, hash((actor, template)), exact, guard)

def observe(table, key, ms, ttl=3600000):
    (last, n) = table.get(key, (-10 ** 15, 0))
    n = 1 if ms - last > ttl else n + 1
    table[key] = (ms, n)
    return n

def keep(n, threshold):
    return n <= threshold or n & n - 1 == 0

def route(ft):
    order = np.argsort(ft['ms'], kind='stable')
    results = np.zeros((len(ft), len(NAMES)), bool)
    rows = ft.tolist()
    templates = {}
    exact = {}
    seq = {}
    recent = {}
    refresh = {}
    active = {}
    for i in order.tolist():
        (ms, actor, t, key, guard) = rows[i]
        if not ms:
            results[i] = True
            continue
        (prev2, prev1, last) = recent.get(actor, (0, 0, 0))
        if ms - last > 60000:
            prev2 = prev1 = 0
        recent[actor] = (prev1, t, ms)
        if guard:
            active[actor] = ms + 30000
            results[i] = True
            continue
        nt = observe(templates, t, ms)
        nh = observe(exact, key, ms)
        ns = observe(seq, (actor, prev2, prev1, t), ms)
        kt = keep(nt, 4)
        kh = keep(nh, 8)
        ks = keep(ns, 4)
        both = kt or kh or ks
        if nh == 1 or ns == 1:
            active[actor] = ms + 30000
        conservative = both or nh <= 32 or ms <= active.get(actor, 0) or (ms - refresh.get(key, 0) >= 900000)
        if conservative:
            refresh[key] = ms
        results[i] = (kt, kh, ks, both, conservative)
    return results
