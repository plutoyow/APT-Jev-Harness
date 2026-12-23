"""Validated, scenewise JSONL replay for the online detector."""
import hashlib
import heapq
import io
import json
import os
from contextlib import ExitStack, closing
from functools import lru_cache
from pathlib import Path
import re
import tempfile

import orjson
import zstandard as zst

from apt_jev.shadow.core import ROOT, check, now
from apt_jev.shadow.gate_stream import prepare
from apt_jev.shadow.normalizer import clean_text, shorten
from event_gate.sources import SOURCE_ID


_SUFFIXES = (".jsonl.zst", ".jsonl")
_FIELDS = {"source", "log", "stream", "sid", "scene", "dataset"}
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_ID = re.compile(r"[\x21-\x7e]{1,40}")
_MAX_LINE = 16 * 1024 * 1024
_FAN_IN = 32


def _object(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs), "duplicate key")
    return obj


_DECODER = json.JSONDecoder(object_pairs_hook=_object)


def _chunks(path, digest):
    """Read and hash the same bytes. Require a complete final Zstandard frame."""
    compressed = path.suffix == ".zst"
    decoder = None
    try:
        with path.open("rb") as f:
            while chunk := f.read(8192 if compressed else 262144):
                digest.update(chunk)
                if not compressed:
                    yield chunk
                    continue
                while chunk:
                    if decoder is None:
                        decoder = zst.ZstdDecompressor().decompressobj()
                    yield decoder.decompress(chunk)
                    chunk = decoder.unused_data
                    if decoder.eof:
                        decoder = None
    except zst.ZstdError:
        raise ValueError(f"{path.name}: invalid Zstandard input") from None
    check(decoder is None, f"{path.name}: truncated Zstandard input")


def _lines(path, digest):
    pending = bytearray()
    for chunk in _chunks(path, digest):
        if not chunk:
            continue
        pieces = chunk.split(b"\n")
        pending.extend(pieces[0])
        check(len(pending) <= _MAX_LINE, f"{path.name}: input line too large")
        if len(pieces) > 1:
            yield bytes(pending)
            for line in pieces[1:-1]:
                check(len(line) <= _MAX_LINE, f"{path.name}: input line too large")
                yield line
            pending = bytearray(pieces[-1])
            check(len(pending) <= _MAX_LINE, f"{path.name}: input line too large")
    if pending:
        yield bytes(pending)


def _records(path, summary, unique):
    default_scene = next(path.name[:-len(ext)] for ext in _SUFFIXES if path.name.endswith(ext))
    digest, ids = hashlib.sha256(), hashlib.sha256()
    seen = set() if unique else None
    scope = None
    count = 0
    for i, line in enumerate(_lines(path, digest)):
        where = f"{path.name}:{i + 1}"
        try:
            row = _DECODER.decode(line.decode("utf-8"))
        except (ValueError, RecursionError):
            raise ValueError(f"{where}: invalid UTF-8 JSON or repeated key") from None
        check(type(row) is dict and row.keys() <= _FIELDS, f"{where}: unexpected fields")
        source, log = row.get("source"), row.get("log")
        stream = row.get("stream", 1)
        dataset, scene = row.get("dataset", "local"), row.get("scene", default_scene)
        check(type(source) is str and source in SOURCE_ID, f"{where}: unknown source")
        check(type(log) is str and log.strip(), f"{where}: invalid log")
        check(type(stream) is int and 0 < stream < 2**31, f"{where}: invalid stream")
        check(type(dataset) is str and _NAME.fullmatch(dataset) and
              type(scene) is str and _NAME.fullmatch(scene), f"{where}: invalid scope")
        if scope is None:
            scope = dataset, scene
        check(scope == (dataset, scene), f"{where}: mixed scopes")
        try:
            log.encode()
        except UnicodeError:
            raise ValueError(f"{where}: invalid Unicode in log") from None
        if "sid" in row:
            sid = row["sid"]
        else:
            identity = ["v1", dataset, scene, i, source, stream, log]
            sid = hashlib.sha256(orjson.dumps(identity)).hexdigest()[:40]
        check(type(sid) is str and _ID.fullmatch(sid), f"{where}: invalid sid")
        if seen is not None:
            check(sid not in seen, f"{where}: duplicate sid")
            seen.add(sid)
        ids.update(sid.encode().ljust(40, b"\0"))
        count += 1
        yield sid, source, log, stream
    check(count, f"{path.name}: empty input")
    summary.update(dataset=scope[0], scene=scope[1], file=str(path), rows=count,
                   digest=digest.hexdigest(), source_ids=ids.hexdigest())


def _stamp(path):
    st = path.stat()
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


@lru_cache(maxsize=256)
def _inspect(path, stamp):
    # Only a process-local immutable summary is cached. Never read a sidecar.
    summary = {}
    for _ in _records(path, summary, unique=True):
        pass
    check(_stamp(path) == stamp, f"{path.name}: changed during validation")
    return orjson.dumps(summary)


def catalog(path=None):
    """Resolve one file or a flat directory into independent producer jobs."""
    if path is None:
        path = os.environ.get("APT_JEV_INPUT")
    check(path, "set APT_JEV_INPUT or pass an input path")
    root = Path(path).expanduser().resolve(strict=True)
    files = (sorted(p for p in root.iterdir() if p.name.endswith(_SUFFIXES))
             if root.is_dir() else [root])
    check(files, "no JSONL input files")
    specs, scenes = [], set()
    for p in files:
        check(p.name.endswith(_SUFFIXES) and p.is_file() and not p.is_symlink(),
              f"{p.name}: expected a regular .jsonl or .jsonl.zst file")
        spec = orjson.loads(_inspect(p, _stamp(p)))
        check(spec["scene"] not in scenes, f"{p.name}: duplicate scene")
        scenes.add(spec["scene"])
        specs.append(spec)
    return sorted(specs, key=lambda r: (r["dataset"], r["scene"]))


def physical(meta, stats):
    """Prepare rows in physical order. batches() withholds output until verified."""
    summary = {}
    path = Path(meta["file"])
    raw_bytes = shortened = 0
    for i, (sid, src, log, stream) in enumerate(_records(path, summary, unique=False)):
        raw = clean_text(log)
        short = shorten(raw)
        try:
            event = prepare(i, sid, src, short, stream)
            # The final millisecond is converted to a microsecond watermark.
            check(abs(event[0]) < 2**63 // 1000 and abs(event[4]) < 2**63 // 1000000,
                  "timestamp out of range")
        except (ValueError, OverflowError, TypeError):
            raise ValueError(f"{path.name}:{i + 1}: invalid event") from None
        raw_bytes += len(log.encode())
        shortened += int(raw != short)
        yield event, (raw if raw != short else None)
    check(all(meta.get(k) == v for k, v in summary.items()),
          f"{path.name}: input differs from catalog")
    stats.update(rows=summary["rows"], raw_bytes=raw_bytes, shortened=shortened)


def _encode(rows, dest):
    with dest.open("xb") as fp, zst.ZstdCompressor(level=1).stream_writer(fp) as writer:
        for row in rows:
            writer.write(orjson.dumps(row, option=orjson.OPT_APPEND_NEWLINE))


def _unpack(path):
    with path.open("rb") as f, zst.ZstdDecompressor().stream_reader(f) as stream:
        with io.BufferedReader(stream, 1 << 18) as rd:
            for line in rd:
                yield orjson.loads(line)


def _order(row):
    return row[0][0], row[0][1]


def _merge(files):
    with ExitStack() as stack:
        readers = [stack.enter_context(closing(_unpack(p))) for p in files]
        yield from heapq.merge(*readers, key=_order)


def batches(meta, stats, target=16384, spill=75000):
    """External stable merge by (event millisecond, physical ordinal)."""
    check(type(target) is int and target > 0 and type(spill) is int and spill > 0,
          "target and spill must be positive integers")
    start = now()
    tmp = ROOT / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=tmp) as scratch:
        pending, pieces = [], []

        def flush():
            pending.sort(key=_order)
            path = Path(scratch) / str(len(pieces))
            _encode(pending, path)
            pieces.append(path)
            pending.clear()

        for row in physical(meta, stats):
            pending.append(row)
            if len(pending) >= spill:
                flush()
        if pending:
            flush()
        # Bound open files even when the caller uses many tiny runs.
        level = 0
        while len(pieces) > _FAN_IN:
            merged = []
            for i in range(0, len(pieces), _FAN_IN):
                group = pieces[i:i + _FAN_IN]
                dest = Path(scratch) / f"merged-{level}-{i}"
                _encode(_merge(group), dest)
                merged.append(dest)
                for old in group:
                    old.unlink()
            pieces = merged
            level += 1
        stats["source_sort_s"] = now() - start
        current, texts = [], []
        count = 0
        with closing(_merge(pieces)) as rows:
            for event, long_text in rows:
                if len(current) >= target and event[0] > current[-1][0]:
                    yield current, texts
                    current, texts = [], []
                current.append(event)
                texts.append(event[5] if long_text is None else long_text)
                count += 1
        check(count == meta["rows"], "incomplete external merge")
        if current:
            yield current, texts

