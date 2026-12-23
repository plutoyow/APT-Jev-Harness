"""Optional durable event-time prefilter, one writer per trusted domain.

    g = DurableGate()
    output = g.apply(watermarked_batch)
    receipt = g.snapshot(new_file, "site-A", next_cursor)
    # Commit output + next_cursor + receipt together in the local outbox.
    g = DurableGate.resume(new_file, "site-A", next_cursor, receipt)

The cursor is a nonempty opaque string for the *next* source read. Snapshot
only after a complete time bucket, with no uncommitted reorder buffer. The
caller owns input offsets, deduplication and downstream commit semantics.
Snapshots store integer keys and numeric state. No logs or pickle payloads.
Use unique files on a trusted local filesystem with atomic hard links.
"""
from hashlib import sha256
from pathlib import Path
from tempfile import NamedTemporaryFile
from types import SimpleNamespace
import json
import os

import numpy as np
from event_gate import audit_route, gate_bank, gate as policy
from . import gate_stream


# Missing fields, e.g. an optional audit session, can otherwise introduce
# process-specific hashes. Bind a private clone for restartable streams.
_audit = SimpleNamespace(
    HEADER=audit_route.HEADER, early=audit_route.early, observe=audit_route.observe,
    make_feature=gate_bank.bind(audit_route.make_feature,
                                hash=lambda value: hash(gate_bank.canonical(value))),
)


def _digest(f):
    checksum = sha256()
    for chunk in iter(lambda: f.read(1 << 20), b''):
        checksum.update(chunk)
    return checksum.hexdigest()


def _contract(domain, cursor):
    policy.require(all(isinstance(s, str) and s for s in (domain, cursor)), 'domain and cursor')
    return dict(format=1, domain=domain, cursor=cursor,
                package=policy.sha(policy.HERE / 'manifest.json'),
                stream=policy.sha(Path(gate_stream.__file__)),
                adapter=policy.sha(Path(__file__)))


class DurableGate(gate_stream.GateStream):
    """An opt-in variant with stable audit transaction keys across restarts."""

    apply = gate_bank.bind(gate_stream.GateStream.apply, audit=_audit)

    def _tables(self):
        for name, mapping in self.h.items():
            yield name, mapping, 4
        yield 'audit', self.audit, 3
        yield 'syslog', self.syslog, 3

    def snapshot(self, path, domain, cursor):
        policy.require(self.watermark is not None, 'no complete bucket')
        dst = Path(path)
        header = _contract(domain, cursor)
        header.update(watermark=int(self.watermark), ecar=self.ecar)
        data = dict(header=np.frombuffer(json.dumps(header).encode(), dtype='u1'),
                    tail=self.tail, j_tail=self.j_tail, l_tail=self.l_tail)
        for name, mapping, width in self._tables():
            table = np.empty((len(mapping), width), dtype='i8')
            for i, (key, record) in enumerate(mapping.items()):
                table[i] = (key, *record)
            data[name] = table
        # Never clobber the last good checkpoint on crash, retry or collision.
        with NamedTemporaryFile(dir=dst.parent, prefix='.preparing-') as temp:
            np.savez(temp, **data)
            temp.flush()
            os.fsync(temp.fileno())
            temp.seek(0)
            receipt = _digest(temp)
            os.link(temp.name, dst)
        directory = os.open(dst.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        return receipt

    @classmethod
    def resume(cls, path, domain, cursor, receipt):
        contract = _contract(domain, cursor)
        with Path(path).open('rb') as f:
            policy.require(_digest(f) == receipt, 'checkpoint digest')
            f.seek(0)
            with np.load(f, allow_pickle=False) as data:
                meta = json.loads(data['header'].tobytes())
                policy.require(all(meta.get(k) == v for k, v in contract.items()), 'checkpoint scope')
                obj = cls()
                obj.watermark, obj.ecar = meta['watermark'], meta['ecar']
                for name in ('tail', 'j_tail', 'l_tail'):
                    v = data[name]
                    policy.require(v.ndim == 1 and v.dtype == getattr(obj, name).dtype, 'tail schema')
                    setattr(obj, name, v)
                policy.require(len(obj.tail) == len(obj.j_tail) == len(obj.l_tail), 'tail length')
                for name, mapping, width in obj._tables():
                    table = data[name]
                    policy.require(table.dtype == np.int64 and table.ndim == 2 and
                                   table.shape[1] == width, 'state schema')
                    for row in table:
                        key, *record = row.tolist()
                        mapping[key] = tuple(record)
                    policy.require(len(mapping) == len(table), 'duplicate state')
        return obj

