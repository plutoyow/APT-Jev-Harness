"""CPU-only checks for the JSONL adapter and its contract with the event gate."""
from collections import Counter
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import orjson
import zstandard as zst

from apt_jev.online import source
from apt_jev.shadow.gate_stream import prepare
from apt_jev.shadow.normalizer import clean_text, shorten


EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "events.jsonl"


def row(**overrides):
    return dict({"source": "linux.audit", "log": "type=CWD msg=audit(100.007:4): cwd=/tmp"},
                **overrides)


def encoded(*rows):
    return b"".join(orjson.dumps(r, option=orjson.OPT_APPEND_NEWLINE) for r in rows)


class TestInput(unittest.TestCase):
    def test_host_alias_and_command_names(self):
        self.assertEqual(clean_text("apt-get ssh-keygen"), "apt-get ssh-keygen")
        first = clean_text('host=lab-node')
        self.assertRegex(first, r"^host=host-[a-f0-9]{16}$")
        self.assertEqual(first, clean_text("host=LAB-NODE.example.org"))
        self.assertEqual(clean_text("A"*30 + "EXAMPLEKEY"), "<redacted_aws_secret>")

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        context = patch.object(source, "ROOT", self.root)
        context.start()
        self.addCleanup(context.stop)

    def write(self, data, name="one.jsonl"):
        p = self.root / name
        p.write_bytes(data)
        return p

    def test_example_matches_the_gate_and_preserves_ties(self):
        spec, = source.catalog(EXAMPLE)
        self.assertEqual((spec["dataset"], spec["scene"], spec["rows"]), ("local", "events", 6))
        original = [orjson.loads(line) for line in EXAMPLE.read_bytes().splitlines()]
        stats = Counter()
        packets = list(source.batches(spec, stats, target=1, spill=1))
        self.assertEqual([len(batch) for batch, _ in packets], [1, 2, 1, 1, 1])
        self.assertEqual([e[1] for b, _ in packets for e in b], [4, 1, 2, 3, 0, 5])
        for batch, texts in packets:
            for event, text in zip(batch, texts, strict=True):
                i, sid = event[1:3]
                original_row = original[i]
                raw = clean_text(original_row["log"])
                self.assertEqual(raw, text)
                self.assertNotIn("demo-value", text)
                expected = prepare(i, original_row.get("sid", sid), original_row["source"],
                                   shorten(raw), original_row["stream"])
                self.assertEqual(orjson.dumps(event), orjson.dumps(expected))
        self.assertEqual(stats["rows"], spec["rows"])
        self.assertEqual(stats["raw_bytes"], sum(len(x["log"].encode()) for x in original))
        self.assertFalse(any((self.root / "tmp").iterdir()))

    def test_automatic_id_is_repeatable_and_scope_sensitive(self):
        path = self.write(encoded(row(), row()))
        self.write(encoded(row()), "two.jsonl")
        with patch.dict(os.environ, {"APT_JEV_INPUT": str(self.root)}):
            a, b = source.catalog()
        ids = [ev[2] for ev in next(source.batches(a, {}))[0]]
        self.assertNotEqual(ids[0], ids[1])
        self.assertRegex(ids[0], "^[a-f0-9]{40}$")
        self.assertNotEqual(ids[0], next(source.batches(b, {}))[0][0][2])
        path.write_bytes(encoded(*[dict(reversed(list(row().items()))) for _ in range(2)]))
        self.assertEqual(source.catalog(path)[0]["source_ids"], a["source_ids"])
        self.assertEqual(a["source_ids"], hashlib.sha256("".join(ids).encode()).hexdigest())

    def test_input_isolation_and_duplicate_ids(self):
        a = row(dataset="team", scene="alpha", sid="trace", stream=1)
        for other in (dict(a, scene="beta"), dict(a, dataset="remote"), dict(a, stream=2)):
            with self.subTest(other=other), self.assertRaises(ValueError):
                source.catalog(self.write(encoded(a, other)))
        self.write(encoded(a))
        self.write(encoded(dict(a, dataset="remote")), "two.jsonl")
        with self.assertRaisesRegex(ValueError, "duplicate scene"):
            source.catalog(self.root)
        self.write(encoded(dict(a, scene="beta", stream=17)), "two.jsonl")
        a, b = source.catalog(self.root)
        self.assertEqual([next(source.batches(s, {}))[0][0][6] for s in (a, b)], [1, 17])
        self.assertEqual(a["source_ids"], hashlib.sha256(b"trace".ljust(40, b"\0")).hexdigest())

    def test_invalid_envelopes_fail_without_echoing_the_body(self):
        bad = [b"", b"\n", b"[]", b"null", b"\xff", b'{"source":"other","log":"x","log":"y"}',
               b'{"source":"other","log":"\\ud800"}', b'{"log":"private-content"']
        bad.extend(encoded(row(**kwargs)) for kwargs in [
            dict(source="unknown"), dict(log=""), dict(log="  ", sid="x"), dict(log=42),
            dict(log=None), dict(source=[]), dict(source=None), dict(sid="x y"),
            dict(sid="x" * 41), dict(sid=""), dict(sid="雪"), dict(sid="x\0"), dict(sid=42),
            dict(scene="../parent"), dict(scene="."), dict(dataset="a/b"), dict(dataset=None),
            dict(stream=True), dict(stream=0), dict(stream=2**31), dict(stream="1"),
            dict(score=1), dict(label=True), dict(timestamp=200),
        ])
        for i, blob in enumerate(bad):
            with self.subTest(i=i), self.assertRaises(ValueError) as caught:
                source.catalog(self.write(blob))
            self.assertNotIn("private-content", str(caught.exception))
        with patch.object(source, "_MAX_LINE", 10), self.assertRaisesRegex(ValueError, "too large"):
            source.catalog(self.write(encoded(row())))

    def test_directory_scan_ignores_sidecars_and_rejects_symlink_entries(self):
        self.write(b"{}", "mock-catalog.json")
        with self.assertRaises(ValueError):
            source.catalog(self.root)
        path = self.write(encoded(row()))
        (self.root / "alias.jsonl").symlink_to(path)
        with self.assertRaises(ValueError):
            source.catalog(self.root)

    def test_compression_multiframe_unterminated_last_line_and_truncation(self):
        a, b = row(sid="a"), row(sid="b")
        z = zst.ZstdCompressor(write_checksum=True)
        data = z.compress(encoded(a)) + z.compress(orjson.dumps(b))
        path = self.write(data, "one.jsonl.zst")
        spec, = source.catalog(path)
        self.assertEqual(spec["digest"], hashlib.sha256(data).hexdigest())
        plain, = source.catalog(self.write(encoded(a, b)))
        self.assertEqual(list(source.batches(spec, {})), list(source.batches(plain, {})))
        for malformed in (data[:-1], data + b"!", b"bad input", data[:-1] + bytes([data[-1] ^ 1])):
            path.write_bytes(malformed)
            with self.assertRaises(ValueError):
                source.catalog(path)

    def test_changed_input_never_publishes_first_batch(self):
        path = self.write(encoded(row(sid="event-a")))
        spec, = source.catalog(path)
        copied = source.catalog(path)[0]
        copied["scene"] = "tampered"
        self.assertEqual(source.catalog(path)[0], spec)
        for key, value in (("rows", 2), ("source_ids", "0"*64), ("scene", "different")):
            with self.assertRaises(ValueError):
                next(source.batches(dict(spec, **{key: value}), {}, spill=1))
        path.write_bytes(encoded(row(sid="event-a", log="changed")))
        with self.assertRaisesRegex(ValueError, "differs"):
            next(source.batches(spec, {}, target=1, spill=1))
        self.assertFalse(any((self.root / "tmp").iterdir()))

    def test_redaction_before_shortening_retains_only_clean_text(self):
        log = "password=demo-first " + "测试" * 3000 + " Bearer demo-second"
        spec, = source.catalog(self.write(encoded(row(source="other", log=log))))
        stats = {}
        (events, texts), = source.batches(spec, stats)
        self.assertEqual(stats["shortened"], 1)
        self.assertEqual(texts[0], clean_text(log))
        self.assertIn("<redacted>", texts[0])
        self.assertNotIn("demo-", texts[0])
        self.assertEqual(events[0][5], shorten(texts[0]))
        self.assertLessEqual(len(events[0][5].encode()), 2150)

    def test_external_merge_bounds_open_files_and_preserves_clock_groups(self):
        rows = [row(log=f"type=CWD msg=audit({101 - i%7}.020:{i}): cwd=/tmp", sid=str(i))
                for i in range(39)]
        spec, = source.catalog(self.write(encoded(*rows)))
        with patch.object(source, "_FAN_IN", 2):
            grouped = list(source.batches(spec, {}, target=3, spill=1))
        self.assertEqual(grouped, list(source.batches(spec, {}, target=3, spill=100)))
        self.assertEqual(len(grouped), 7)
        self.assertEqual([e[1] for b, _ in grouped for e in b],
                         sorted(range(39), key=lambda i: (101 - i%7, i)))
        stream = source.batches(spec, {}, target=3, spill=4)
        next(stream)
        stream.close()
        self.assertFalse(any((self.root / "tmp").iterdir()))
        for options in (dict(target=0), dict(spill=-1), dict(target=True)):
            with self.assertRaises(ValueError):
                next(source.batches(spec, {}, **options))


if __name__ == "__main__":
    unittest.main()

