from pathlib import Path
from functools import lru_cache
from time import perf_counter
import hashlib, json, orjson, re
import numpy as np




SOURCES = ('other', 'windows.ecar', 'windows.security', 'windows.sysmon', 'linux.audit', 'linux.syslog', 'linux.bash_history', 'web.access', 'zeek.conn', 'zeek.dns', 'zeek.http', 'zeek.files', 'zeek.ssl', 'zeek.x509', 'zeek.dhcp', 'zeek.ocsp', 'zeek.smtp', 'zeek.pe', 'zeek.dce_rpc', 'zeek.redis', 'zeek.capture_loss', 'zeek.ntp', 'zeek.ldap_search', 'zeek.ldap', 'zeek.kerberos', 'zeek.ssh', 'zeek.smb_mapping', 'zeek.weird', 'zeek.smb_files', 'zeek.quic', 'zeek.mysql', 'zeek.ntlm')

SOURCE_ID = {s: i for (i, s) in enumerate(SOURCES)}
