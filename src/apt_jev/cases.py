"""Conservative case grouping after per-event decisions.

Call separately for every observation scope, with times, scoped keys and
witnesses from *the same* links.analyze call. A donor ordinal is meaningful
only inside that scope. Never concatenate recordings or persist bare ordinals
as cross-recording IDs. The durable ID is (scope, ID of the anchor event).

Only summarize() accepts labels. Case-level results are distinct from raw
event counts and must not be used to lower the reported event false alarm rate.
"""
import math
import numpy as np


def _binary(x, name):
    v = np.asarray(x)
    if v.ndim != 1 or (v.size and (v.dtype.kind not in "biuf" or
                                  not np.all((v == 0) | (v == 1)))):
        raise ValueError(f"{name} must be a 1-D binary array")
    return v.astype(bool, copy=False)


def _integers(x, name):
    a = np.asarray(x)
    if not a.size:
        return a.astype(np.int64)
    if a.dtype.kind not in "iu":
        # Mixed small and >2**63 Python ints can otherwise be rounded to floats.
        if name == "entity" and isinstance(x, (list, tuple)) and all(
                isinstance(i, (int, np.integer)) and 0 <= i < 2**64 for i in x):
            return np.asarray(x, dtype=np.uint64)
        raise ValueError(f"{name} must contain integer values")
    return a


def _window(seconds):
    if not math.isfinite(seconds) or seconds < 0:
        raise ValueError("Case windows must be non-negative finite seconds")
    return round(seconds * 1_000_000)


def group(active, ts, entity, donors, *, gap_s=300, max_s=1800):
    """Return earliest row ordinal by (event time, row ordinal), or -1 for inactive.

    Unknown times are singletons. A zero key never selects a case. An explicit
    earlier *active* witness can still identify a case, e.g. a confirmed ECAR
    relation without a process ID. That join cannot alias a new key onto the
    original case or create transitive chains across unrelated keys. Ambiguous
    donor cases are left separate. Strong identity takes precedence over links.

    Input timestamps are integer microseconds. Window limits are inclusive.
    """
    active = _binary(active, "active")
    ts, keys = _integers(ts, "ts"), _integers(entity, "entity")
    witnesses = _integers(donors, "donors")
    gap, span = _window(gap_s), _window(max_s)
    n = len(active)
    if ts.shape != (n,) or keys.shape != (n,) or np.any(keys < 0):
        raise ValueError("One timestamp and unsigned entity key required per row")
    if witnesses.ndim == 1:
        witnesses = witnesses[:, None]
    if (witnesses.ndim != 2 or witnesses.shape[0] != n or
            np.any(witnesses < -1) or np.any(witnesses >= n)):
        raise ValueError("Witnesses must be scoped row ordinals or -1")
    has_link = np.any(witnesses >= 0, axis=1)

    cases = np.full(n, -1, dtype=np.int64)
    selected = np.flatnonzero(active)
    order = selected[np.argsort(ts[selected], kind="stable")]
    latest = {}  # strong key -> (anchor row, time of last same-key evidence)
    for i in order:
        now, key = int(ts[i]), int(keys[i])
        root = -1
        if now <= 0:
            cases[i] = i
            continue
        if key and key in latest:
            first, prev = latest[key]
            if now - prev <= gap and now - int(ts[first]) <= span:
                root = first

        if root < 0 and has_link[i]:
            for j in witnesses[i]:
                j = int(j)
                if j < 0 or cases[j] < 0:
                    continue
                earlier, first = int(ts[j]), int(cases[j])
                if earlier <= 0 or not 0 < now - earlier <= gap or now - int(ts[first]) > span:
                    continue
                # A previous direct attachment is not itself an independent key.
                if j != first and (not keys[j] or keys[j] != keys[first]):
                    continue
                if root >= 0 and root != first:
                    root = -1
                    break
                root = first

        if root < 0:
            root = int(i)
        cases[i] = root
        if key and key == int(keys[root]):
            latest[key] = (root, now)
    return cases


def summarize(group_ids, y):
    """A case is positive iff at least one *active member* is marked malicious."""
    ids, y = _integers(group_ids, "group_ids"), _binary(y, "y")
    if ids.shape != y.shape or np.any(ids < -1) or np.any(ids >= len(y)):
        raise ValueError("Misaligned case membership or invalid anchor row")
    live = ids >= 0
    groups = ids[live].astype(np.int64, copy=False)
    if np.any(ids[groups] != groups):
        raise ValueError("Active members must reference an active anchor in the same case")
    sizes = np.bincount(groups)
    total = int(np.count_nonzero(sizes))
    tp = int(np.count_nonzero(np.bincount(groups[y[live]])))
    return dict(cases=total, tp_cases=tp, fp_cases=total-tp,
                max_size=int(sizes.max(initial=0)), singletons=int(np.count_nonzero(sizes == 1)))
