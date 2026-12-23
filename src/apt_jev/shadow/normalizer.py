"""Mask sensitive values and bound event text length."""
import re, hashlib
MAX_LOG_BYTES=2150
# Restrict generic names to explicit host fields or DNS-style labels.
ROLE_HOST = re.compile(
    r"""(?ixa)(?P<field>\b(?:host(?:name)?|computer(?:name)?|node)["']?\s*[:=]\s*["']?)?"""
    r"""\b(?P<host>(?:[a-z]{2}-[a-z]{4}|[a-z]{3})-[a-z0-9-]+)(?P<domain>(?:\.[a-z0-9-]+)*)"""
)
PEM = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----.*?-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----",
    re.DOTALL,
)
BEARER = re.compile(r"(?i)\b(Bearer\s+)[a-z0-9._~+/=-]{4,}")
KEY_TOKEN = re.compile(r"\b(?:qg-[a-zA-Z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,})")
AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
# AWS's public documentation example also appears without a field name in logs.
AWS_SAMPLE_PATTERN = re.compile(r"(?:[A-Za-z0-9+/]|%2[fFbB]){30}EXAMPLEKEY")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
KV_SECRET = re.compile(
    r"""(?ix)(?P<prefix>\b(?:password|passwd|passphrase|pwd|"""
    r"""(?:access|refresh|id|bearer)[_.-]?token|token|(?:x[_.-]?)?api[_.-]?key|"""
    r"""client[_.-]?secret|(?:aws(?:[_.-]|%5f|%2d)?)?secret(?:(?:[_.-]|%5f|%2d)?access)?(?:[_.-]|%5f|%2d)?key|"""
    r"""secret|private[_.-]?key)\b(?:["']|%22|%27)?\s*(?:[:=]|%3[ad])\s*)"""
    r"""(?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:(?!%26|%3b)[^\s,;&<>)}\]])+)"""
)
CLI_SECRET = re.compile(
    r"""(?ix)(?P<prefix>(?<!\w)(?:--?|/)(?:password|passwd|passphrase|pwd|"""
    r"""(?:access|refresh|id|bearer)[_.-]?token|token|api[_.-]?key|client[_.-]?secret)\s+)"""
    r"""(?P<value>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&<>)}\]]+)"""
)
def clean_text(value):
    def alias(match):
        field = match["field"] or ""
        host = match["host"]
        if not field and not match["domain"] and not re.search(r"\d", host):
            return match[0]
        name = host.lower().encode("ascii")
        digest = hashlib.sha256(b"apt-jev-host-v1\0" + name).hexdigest()
        return field + "host-" + digest[:16]

    value = PEM.sub("<redacted-private-key>", value)
    value = BEARER.sub(r"\g<1><redacted>", value)
    value = KV_SECRET.sub(r"\g<prefix><redacted>", value)
    value = CLI_SECRET.sub(r"\g<prefix><redacted>", value)
    value = AWS_KEY.sub("<redacted_aws_key>", value)
    value = AWS_SAMPLE_PATTERN.sub("<redacted_aws_secret>", value)
    value = KEY_TOKEN.sub("<redacted-api-key>", value)
    value = JWT.sub("<redacted-token>", value)
    return ROLE_HOST.sub(alias, value)


def shorten(text):
    data = text.encode()
    if len(data) <= MAX_LOG_BYTES:
        return text
    left = 1560
    right = MAX_LOG_BYTES - left - 20
    return data[:left].decode("utf-8", "ignore") + " <truncated> " + data[-right:].decode("utf-8", "ignore")
