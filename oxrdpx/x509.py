from __future__ import annotations

import base64
import binascii
import re
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

_OID_NAMES = {
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.2.1": "ecPublicKey",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.3.14.3.2.29": "sha1WithRSA",
    "1.2.840.10040.4.3": "dsaWithSha1",
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.10": "O", "2.5.4.11": "OU",
}

class DerCursor:
    def __init__(self, data: bytes, off: int = 0, end: Optional[int] = None) -> None:
        self.data = data
        self.off = off
        self.end = len(data) if end is None else end

    def remaining(self) -> int:
        return max(0, self.end - self.off)

    def read_tag_len(self) -> Tuple[int, int, int]:
        if self.off >= self.end:
            raise ValueError("DER truncated")
        start = self.off
        tag = self.data[self.off]; self.off += 1
        if tag & 0x1F == 0x1F:  # multi-byte tag — skip
            while self.off < self.end and self.data[self.off] & 0x80:
                self.off += 1
            if self.off < self.end:
                self.off += 1
        if self.off >= self.end:
            raise ValueError("DER length missing")
        lb = self.data[self.off]; self.off += 1
        if lb & 0x80:
            n = lb & 0x7F
            if n == 0 or self.off + n > self.end:
                raise ValueError("DER bad length")
            length = int.from_bytes(self.data[self.off:self.off + n], "big")
            self.off += n
        else:
            length = lb
        return tag, length, start

    def read_tlv(self) -> Tuple[int, bytes]:
        tag, length, _ = self.read_tag_len()
        if self.off + length > self.end:
            raise ValueError("DER overflow")
        val = self.data[self.off:self.off + length]
        self.off += length
        return tag, val

    def enter(self) -> "DerCursor":
        tag, length, _ = self.read_tag_len()
        if tag & 0x20 == 0:
            raise ValueError("expected constructed")
        sub = DerCursor(self.data, self.off, self.off + length)
        self.off += length
        return sub

def _der_oid(data: bytes) -> str:
    if not data:
        return ""
    first = data[0]
    parts = [str(first // 40), str(first % 40)]
    n = 0
    for b in data[1:]:
        n = (n << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(str(n)); n = 0
    return ".".join(parts)

def _der_time(data: bytes, tag: int) -> Optional[datetime]:
    try:
        s = data.decode("ascii")
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            yy = int(s[0:2]); year = 2000 + yy if yy < 50 else 1900 + yy
            return datetime(year, int(s[2:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]),
                            int(s[10:12]), tzinfo=timezone.utc)
        if tag == 0x18:  # GeneralizedTime
            return datetime(int(s[0:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]),
                            int(s[10:12]), int(s[12:14]), tzinfo=timezone.utc)
    except (ValueError, IndexError, UnicodeDecodeError):
        return None
    return None

def _dn_string(cur: DerCursor) -> str:
    parts = []
    while cur.remaining() > 0:
        try:
            rdn = cur.enter()
            while rdn.remaining() > 0:
                atv = rdn.enter()
                t, oid_b = atv.read_tlv()
                oid = _der_oid(oid_b) if t == 0x06 else ""
                t2, val = atv.read_tlv()
                name = _OID_NAMES.get(oid, oid)
                try:
                    s = val.decode("utf-8")
                except UnicodeDecodeError:
                    s = val.decode("latin-1", errors="replace")
                parts.append(name + "=" + s)
        except ValueError:
            break
    return ", ".join(parts)

def parse_x509_pem_or_der(raw: bytes) -> Dict[str, Any]:
    """Return cert metadata dict; empty on failure."""
    data = raw
    if b"-----BEGIN" in raw:
        m = re.search(br"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----",
                      raw, re.S)
        if not m:
            return {}
        try:
            data = base64.b64decode(re.sub(br"\s+", b"", m.group(1)))
        except binascii.Error:
            return {}
    info: Dict[str, Any] = {}
    try:
        top = DerCursor(data)
        cert = top.enter()          # Certificate SEQUENCE
        tbs = cert.enter()          # TBSCertificate
        if tbs.remaining() and tbs.data[tbs.off] == 0xA0:
            tbs.enter()
        # serial
        tbs.read_tlv()
        # signature algorithm
        sig = tbs.enter()
        t, oid_b = sig.read_tlv()
        info["sig_oid"] = _der_oid(oid_b) if t == 0x06 else ""
        info["sig_alg"] = _OID_NAMES.get(info["sig_oid"], info["sig_oid"])
        # issuer
        issuer_c = tbs.enter()
        info["issuer"] = _dn_string(issuer_c)
        # validity
        val = tbs.enter()
        t1, d1 = val.read_tlv(); t2, d2 = val.read_tlv()
        info["not_before"] = _der_time(d1, t1)
        info["not_after"] = _der_time(d2, t2)
        # subject
        sub_c = tbs.enter()
        info["subject"] = _dn_string(sub_c)
        # subjectPublicKeyInfo
        spki = tbs.enter()
        alg = spki.enter()
        t, aoid = alg.read_tlv()
        info["key_oid"] = _der_oid(aoid) if t == 0x06 else ""
        t, pkbits = spki.read_tlv()
        if t == 0x03 and len(pkbits) > 1:
            pk = pkbits[1:]  # skip unused-bits count
            if info["key_oid"] == "1.2.840.113549.1.1.1":  # RSA
                try:
                    pkc = DerCursor(pk).enter()
                    tt, mod = pkc.read_tlv()
                    if tt == 0x02:
                        mb = mod[1:] if mod and mod[0] == 0 else mod
                        info["key_bits"] = len(mb) * 8
                        info["key_type"] = "RSA"
                except ValueError:
                    pass
            elif info["key_oid"] == "1.2.840.10045.2.1":
                info["key_type"] = "EC"
                info["key_bits"] = max(0, (len(pk) - 1) * 4)  # rough
        info["self_signed"] = (info.get("issuer") or "") == (info.get("subject") or "") and bool(info.get("subject"))
    except (ValueError, IndexError, struct.error):
        return {}
    return info

def load_cert_info(path: Path) -> Dict[str, Any]:
    try:
        return parse_x509_pem_or_der(path.read_bytes())
    except OSError:
        return {}
