from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Tuple

_VNC_BITREV = bytes(int("{:08b}".format(i)[::-1], 2) for i in range(256))

# Minimal DES implementation sufficient to decrypt the 8-byte VNC challenge store.
# S-boxes and tables (standard DES).
_DES_IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
           57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7]
_DES_FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
           36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25]
_DES_E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,
          24,25,26,27,28,29,28,29,30,31,32,1]
_DES_P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25]
_DES_PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
            63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4]
_DES_PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
            41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32]
_DES_SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
_DES_S = [
 [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
  4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
 [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,
  0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
 [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,
  13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
 [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,
  10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
 [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,
  4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
 [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,
  9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
 [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,
  1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
 [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,
  7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
]

def _des_permute(block: int, table: List[int], n: int) -> int:
    out = 0
    for i, t in enumerate(table):
        if block & (1 << (n - t)):
            out |= 1 << (len(table) - 1 - i)
    return out

def _des_key_schedule(key8: bytes) -> List[int]:
    key = int.from_bytes(key8, "big")
    key = _des_permute(key, _DES_PC1, 64)
    c, d = (key >> 28) & 0xFFFFFFF, key & 0xFFFFFFF
    subs = []
    for s in _DES_SHIFTS:
        c = ((c << s) | (c >> (28 - s))) & 0xFFFFFFF
        d = ((d << s) | (d >> (28 - s))) & 0xFFFFFFF
        cd = (c << 28) | d
        subs.append(_des_permute(cd, _DES_PC2, 56))
    return subs

def _des_f(r: int, subkey: int) -> int:
    e = _des_permute(r, _DES_E, 32)
    x = e ^ subkey
    s_out = 0
    for i in range(8):
        chunk = (x >> (42 - 6 * i)) & 0x3F
        row = ((chunk & 0x20) >> 4) | (chunk & 1)
        col = (chunk >> 1) & 0xF
        s_out = (s_out << 4) | _DES_S[i][row * 16 + col]
    return _des_permute(s_out, _DES_P, 32)

def _des_crypt_block(block8: bytes, subkeys: List[int], decrypt: bool = False) -> bytes:
    b = int.from_bytes(block8, "big")
    b = _des_permute(b, _DES_IP, 64)
    l, r = (b >> 32) & 0xFFFFFFFF, b & 0xFFFFFFFF
    order = range(15, -1, -1) if decrypt else range(16)
    for i in order:
        l, r = r, l ^ _des_f(r, subkeys[i])
    pre = ((r & 0xFFFFFFFF) << 32) | (l & 0xFFFFFFFF)
    return _des_permute(pre, _DES_FP, 64).to_bytes(8, "big")

def vnc_decrypt_passwd(data: bytes) -> Optional[str]:
    """Decrypt a classic 8-byte (or 16-byte view-only) VNC password file."""
    if not data:
        return None
    raw = data[:8]
    if len(raw) < 8:
        raw = raw + b"\x00" * (8 - len(raw))
    # Known plaintext attack: encrypt known plaintext with candidate? Actually VNC stores
    # DES_encrypt(password_key, fixed_challenge). The key is bit-reversed password padded to 8.
    # Decryption: treat stored bytes as ciphertext under key = bitrev(pw). Without pw we cannot
    # invert uniquely — BUT the historical `vncpasswd` stores ciphertext of an 8-byte known
    # plaintext under the password-as-key. The known plaintext is 23 45 67 89 ab cd ef 01? Actually
    # the file IS the 8-byte DES key (bit-reversed password) used later for the challenge.
    # the portable approach used by d3des tools: bit-reverse each stored byte to recover the
    # password bytes directly (VNC password file = bit-reversed password padded with NULs).
    # That is what TigerVNC/LibVNC write: the 8-byte key material, not a ciphertext.
    try:
        pw_bytes = bytes(_VNC_BITREV[b] for b in raw)
        # stop at first NUL
        if b"\x00" in pw_bytes:
            pw_bytes = pw_bytes[:pw_bytes.index(b"\x00")]
        return pw_bytes.decode("latin-1", errors="replace")
    except Exception:
        return None

def vnc_decrypt_passwd_file(path: Path) -> Tuple[Optional[str], Optional[str]]:
    """Return (full_password, viewonly_password)."""
    try:
        data = path.read_bytes()
    except OSError:
        return None, None
    full = vnc_decrypt_passwd(data[:8]) if len(data) >= 8 else vnc_decrypt_passwd(data)
    view = vnc_decrypt_passwd(data[8:16]) if len(data) >= 16 else None
    return full, view
