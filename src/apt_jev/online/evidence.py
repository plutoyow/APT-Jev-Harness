"""Per-domain evidence service. One call per committed microbatch, including empty gates.

Input order is the stable ingest order after event-time sorting. Ordinals used
for transaction distance are cumulative across calls. No score, label, past
row bundle, scene selector or test feature is an input to an evidence vote.
"""
import numpy as np

from apt_jev import audit_context, dns_context, host_residual
from apt_jev.shadow import review
from apt_jev.shadow.core import check
from .evidence_audit import Audit
from .evidence_host import windows
from .evidence_dns import Network

COLUMNS = review.TX + review.GUARD + review.REVIEW + ('dns','dns_wide','audit','audit_wide')


class Evidence:
    """Maintain full-stream history, emitting only new, admitted positions.

    An absent witness is False, never a benign vote. Malformed input layouts,
    broken reference seals or split watermarks stop processing entirely.
    Restore the caller's last consistent checkpoint on a processing exception.
    """
    def __init__(self, domain: str):
        check(isinstance(domain, str) and domain.strip(), 'trusted domain required')
        self.domain = domain
        self.audit = Audit()
        self.net = Network()
        self.host = {}, {}, {}, {}, set()
        self.offset = 0
        self.watermark_us = -1

    def observe(self, rows, gate, base, watermark_us=None):
        n = len(rows)
        keep = gate['gate']
        check(keep.dtype == bool and keep.shape == (n,), 'misaligned gate')
        num = int(keep.sum())
        if base is not None:
            check(all(np.shape(v) == (num,) for v in base.values()), 'misaligned base')
        out = {k:np.zeros(num, bool) for k in COLUMNS}
        if not n:
            return out
        if watermark_us is None:
            watermark_us = int(np.max(gate['millis'])) * 1000 + 999
        check(isinstance(watermark_us, (int, np.integer)) and watermark_us > self.watermark_us,
              'missing or split time bucket')
        watermark_us = int(watermark_us)
        if 'sid' in gate:
            check(np.array_equal(gate['sid'], np.asarray([r[0].encode() for r in rows], 'S40')),
                  'gate identities out of order')
        start = self.offset
        positions = dict(zip((np.flatnonzero(keep) + start).tolist(), range(num), strict=True))

        def emit(name, row):
            # Never retract a finalized prior batch because of later information.
            pos = positions.get(row)
            if pos is not None:
                out[name][pos] = True

        audit, host, network = [], [], []
        for i, (_, source, log, stream) in enumerate(rows, start):
            if source in audit_context.SOURCES:
                audit.append((i, source, log, int(stream or 0), i in positions))
            elif source in dns_context.SOURCES:
                network.append((i, source, log, i in positions))
                if source in host_residual.SOURCES:
                    host.append((i, source, log))
        self.audit.apply(audit, emit, watermark_us)
        windows(self.host, host, emit, watermark_us)
        self.net.apply(network, emit, watermark_us, self.watermark_us)
        check(not np.any(out['dns'] & ~out['dns_wide'] | out['audit'] & ~out['audit_wide']),
              'inconsistent witness')
        self.offset += n
        self.watermark_us = watermark_us
        return out
