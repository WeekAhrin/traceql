#!/usr/bin/env python3
"""Compiles datasets/crypto/{findcrypt3.rules,signsrch.sig} into a compact,
deduplicated binary signature pack (signatures.tqsig) for TraceQL."""

import os
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
FINDCRYPT_PATH = HERE / "findcrypt3.rules"
SIGNSRCH_PATH = HERE / "signsrch.sig"
OUT_PATH = HERE / "signatures.tqsig"

MAGIC = b"TQSG"
VERSION = 1

# Keep signatures between 6 and 32 bytes (long tables use unique 32-byte prefix
# so matching is fast, low-FP, and tiny on disk).
MIN_LEN = 6
MAX_LEN = 32


def categorize(name: str) -> str:
    n = name.lower()
    if any(k in n for k in ("aes", "rijndael", "des", "blowfish", "twofish", "serpent",
                            "camellia", "chacha", "salsa", "tea", "xtea", "rc4", "rc5",
                            "rc6", "sm4", "idea", "cast", "aria", "seed", "gost",
                            "magma", "present", "speck", "simon", "cipher", "feistel")):
        return "cipher"
    if any(k in n for k in ("sha", "md4", "md5", "md2", "blake", "keccak", "ripemd",
                            "whirlpool", "sm3", "siphash", "tiger", "streebog", "skein",
                            "groestl", "jh", "hmac", "hkdf", "pbkdf", "argon", "scrypt",
                            "bcrypt", "poly1305", "ghash")):
        return "crypto-hash"
    if any(k in n for k in ("crc", "adler", "fletcher", "checksum", "bzip", "zlib",
                            "deflate", "lzma", "lz4", "zstd", "gzip")):
        return "checksum"
    if any(k in n for k in ("base64", "base32", "base58", "base16", "hex", "utf", "ascii")):
        return "encoding"
    if any(k in n for k in ("secp", "curve25519", "ed25519", "p256", "p-256", "p384",
                            "p521", "rsa", "ecdsa", "ecdh", "nist", "ecc", "bn_")):
        return "ecc"
    if any(k in n for k in ("mt19937", "mersenne", "splitmix", "pcg", "lcg", "prng",
                            "xorshift", "xoroshiro", "rng", "rand", "isaac", "chacha_rng")):
        return "prng"
    if any(k in n for k in ("fnv", "murmur", "xxhash", "xxh", "cityhash", "wyhash",
                            "spooky", "jenkins", "lookup3", "sip", "hash")):
        return "hash"
    return "sig"


def is_informative(data: bytes) -> bool:
    if len(data) < MIN_LEN:
        return False
    # Reject trivial constant / near-constant / all-zero or all-0xFF blobs
    uniq = len(set(data))
    if uniq < 3:
        return False
    if data.count(0) * 3 > len(data) * 2:
        return False
    if data.count(0xff) * 3 > len(data) * 2:
        return False
    return True


def parse_findcrypt(path: Path):
    """Extracts hex byte arrays and literal strings from findcrypt3.rules."""
    text = path.read_text(encoding="utf-8", errors="ignore")
    rule_re = re.compile(r'rule\s+([A-Za-z0-9_]+)\s*\{(.*?)\n\}', re.S)
    hex_re = re.compile(r'\$[A-Za-z0-9_]+\s*=\s*\{\s*([0-9A-Fa-f\s]+?)\s*\}')
    str_re = re.compile(r'\$[A-Za-z0-9_]+\s*=\s*"([^"\\]*(?:\\.[^"\\]*)*)"')
    entries = []
    for m in rule_re.finditer(text):
        rname = m.group(1)
        body = m.group(2)
        if rname.startswith("Big_Numbers"):
            continue
        for hm in hex_re.finditer(body):
            toks = hm.group(1).split()
            try:
                raw = bytes(int(t, 16) for t in toks)
            except ValueError:
                continue
            entries.append((rname, categorize(rname), raw[:MAX_LEN], 0))
        for sm in str_re.finditer(body):
            try:
                raw = bytes(sm.group(1), "utf-8").decode("unicode_escape").encode("latin1")
            except Exception:
                continue
            entries.append((rname, categorize(rname), raw[:MAX_LEN], 0))
    return entries


def build_crc_table_prefix(poly: int, bits: int = 32, count: int = 8) -> bytes:
    """Builds the first `count` entries of a reflected CRC lookup table from `poly`."""
    out = bytearray()
    bw = bits // 8
    mask = (1 << bits) - 1
    for i in range(count):
        c = i
        for _ in range(8):
            if c & 1:
                c = ((c >> 1) ^ poly) & mask
            else:
                c >>= 1
        out.extend(c.to_bytes(bw, "little"))
    return bytes(out)


def parse_signsrch(path: Path):
    """Extracts TITLE/TYPE/DATA blocks (including CRC poly tables) from signsrch.sig."""
    text = path.read_text(encoding="utf-8", errors="ignore")
    entries = []
    cur_title = None
    cur_bits = 8
    cur_is_be = False
    cur_is_crc = False
    cur_skip = False
    cur_vals = []
    section = None  # "TITLE", "TYPE", "DATA"

    def flush():
        nonlocal cur_title, cur_vals, cur_bits, cur_is_be, cur_is_crc, cur_skip, section
        if not cur_title or cur_skip or not cur_vals:
            cur_vals = []
            return
        if cur_is_crc and isinstance(cur_vals[0], int) and cur_bits in (16, 32, 64):
            tbl = build_crc_table_prefix(cur_vals[0], cur_bits, 8 if cur_bits <= 32 else 4)
            if len(tbl) >= MIN_LEN:
                entries.append((cur_title[:80], "checksum", tbl[:MAX_LEN], 1))
            cur_vals = []
            return
        byte_width = cur_bits // 8
        out = bytearray()
        for v in cur_vals:
            if isinstance(v, bytes):
                out.extend(v)
            else:
                if byte_width == 1:
                    out.append(v & 0xff)
                else:
                    order = "big" if cur_is_be else "little"
                    mask = (1 << cur_bits) - 1
                    out.extend((v & mask).to_bytes(byte_width, order))
            if len(out) >= MAX_LEN:
                break
        if len(out) >= MIN_LEN:
            flags = 1 if byte_width >= 4 else 0
            entries.append((cur_title[:80], categorize(cur_title), bytes(out[:MAX_LEN]), flags))
        cur_vals = []

    num_re = re.compile(r'0[xX][0-9a-fA-F]+|\b\d+\b')
    str_re = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//") or line.startswith("#") or line.startswith(";"):
            continue
        upper = line.upper()
        if upper == "TITLE" or upper.startswith("TITLE:") or upper.startswith("TITLE "):
            flush()
            rest = line[5:].lstrip(": ").strip()
            cur_title = rest if rest else None
            cur_bits = 8
            cur_is_be = False
            cur_is_crc = False
            cur_skip = False
            section = "TITLE"
            continue
        if upper == "TYPE" or upper.startswith("TYPE:") or upper.startswith("TYPE "):
            rest = line[4:].lstrip(": ").strip()
            section = "TYPE"
            if rest:
                t = rest.upper()
                if "FLOAT" in t or "HEX" in t or "AND" in t:
                    cur_skip = True
                else:
                    cur_is_crc = ("CRC" in t)
                    if "64" in t:
                        cur_bits = 64
                    elif "32" in t:
                        cur_bits = 32
                    elif "16" in t:
                        cur_bits = 16
                    else:
                        cur_bits = 8
                    cur_is_be = ("BE" in t and "NOBIG" not in t)
            continue
        if upper == "DATA" or upper.startswith("DATA:") or upper.startswith("DATA "):
            rest = line[4:].lstrip(": ").strip()
            section = "DATA"
            if not rest:
                continue
            line = rest

        if section == "TITLE":
            if cur_title is None:
                cur_title = line
            continue
        if section == "TYPE":
            t = upper
            if "FLOAT" in t or "HEX" in t or "AND" in t:
                cur_skip = True
            else:
                cur_is_crc = ("CRC" in t)
                if "64" in t:
                    cur_bits = 64
                elif "32" in t:
                    cur_bits = 32
                elif "16" in t:
                    cur_bits = 16
                else:
                    cur_bits = 8
                cur_is_be = ("BE" in t and "NOBIG" not in t)
            continue
        if section != "DATA" or cur_title is None or cur_skip or len(cur_vals) >= MAX_LEN:
            continue
        # Strip inline C comments
        line = re.sub(r'/\*.*?\*/', ' ', line)
        line = re.sub(r'//.*', '', line)
        if not line.strip():
            continue
        for sm in str_re.finditer(line):
            try:
                cur_vals.append(sm.group(1).encode("latin1"))
            except Exception:
                pass
        no_str = str_re.sub(' ', line)
        for nm in num_re.finditer(no_str):
            tok = nm.group(0)
            try:
                cur_vals.append(int(tok, 16) if tok.lower().startswith("0x") else int(tok, 10))
            except ValueError:
                pass
            if len(cur_vals) >= MAX_LEN:
                break
    flush()
    return entries


# Small curated core (only items not reliably extracted from upstream dumps)
CORE_EXTRAS = [
    ("ChaCha20/Salsa20-32", "cipher", b"expand 32-byte k", 0),
    ("ChaCha20/Salsa20-16", "cipher", b"expand 16-byte k", 0),
    ("Base64-Alphabet", "encoding", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef", 0),
    ("Base64-Half-Hi", "encoding", b"ghijklmnopqrstuvwxyz0123456789+/", 0),
    ("Base64URL-Alphabet", "encoding", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef", 0),
    ("Base32-Alphabet", "encoding", b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 0),
    ("Base58-Alphabet", "encoding", b"123456789ABCDEFGHJKLMNPQRSTUVWXY", 0),
    ("SipHash-Key", "crypto-hash", b"somepseudorandom", 0),
    ("FNV1a-64-Prime", "hash", bytes.fromhex("b301000000010000"), 1),
    ("FNV1a-64-Offset", "hash", bytes.fromhex("25232284e49cf2cb"), 1),
    ("SplitMix64-Golden", "prng", bytes.fromhex("157c4a7fb979379e"), 1),
    ("SplitMix64-M1", "prng", bytes.fromhex("b9e5e41c6d4758bf"), 1),
    ("SplitMix64-M2", "prng", bytes.fromhex("eb113113bb49d094"), 1),
    ("PCG/LCG-Mult", "prng", bytes.fromhex("2d7f954c2df45158"), 1),
    ("PCG-Inc", "prng", bytes.fromhex("4f8167f77e7b0514"), 1),
    ("XXH64-Prime1", "hash", bytes.fromhex("87caeb85b179379e"), 1),
    ("XXH64-Prime2", "hash", bytes.fromhex("4febd4273daeb2c2"), 1),
    ("CityHash64-K0", "hash", bytes.fromhex("2731cb975cc8a5c3"), 1),
    ("CityHash64-Mul", "hash", bytes.fromhex("692d38eb08eadf9d"), 1),
    ("Wyhash-S0", "hash", bytes.fromhex("2f64bd78641d76a0"), 1),
    ("CRC64-ECMA", "checksum", bytes.fromhex("9336eaa9ebe1f042"), 1),
    ("SHA256-IV-LE", "crypto-hash", bytes.fromhex("67e6096a85ae67bb"), 1),
    ("SHA512-IV-LE", "crypto-hash", bytes.fromhex("08c9bcf367e6096a"), 1),
    ("SM4-FK", "cipher", bytes.fromhex("c6bab1a35033aa56"), 1),
    ("Twofish-q0", "cipher", bytes.fromhex("a967b3e804fda3769a928078e4ddd138"), 0),
]


def main():
    raw_entries = list(CORE_EXTRAS)
    fc_count = sr_count = 0
    if FINDCRYPT_PATH.exists():
        fc = parse_findcrypt(FINDCRYPT_PATH)
        fc_count = len(fc)
        raw_entries.extend(fc)
    if SIGNSRCH_PATH.exists():
        sr = parse_signsrch(SIGNSRCH_PATH)
        sr_count = len(sr)
        raw_entries.extend(sr)

    seen = set()
    deduped = []
    skipped_uninformative = 0
    skipped_dup = 0
    for name, cat, data, flags in raw_entries:
        if not is_informative(data):
            skipped_uninformative += 1
            continue
        if data in seen:
            skipped_dup += 1
            continue
        seen.add(data)
        deduped.append((name, cat, data, flags))

    buf = bytearray()
    buf.extend(MAGIC)
    buf.extend(struct.pack("<II", VERSION, len(deduped)))
    for name, cat, data, flags in deduped:
        nb = name.encode("utf-8", errors="ignore")[:255]
        cb = cat.encode("ascii", errors="ignore")[:63]
        buf.extend(struct.pack("<HBHB", len(nb), len(cb), len(data), flags))
        buf.extend(nb)
        buf.extend(cb)
        buf.extend(data)

    OUT_PATH.write_bytes(buf)
    print(f"findcrypt3 parsed: {fc_count}")
    print(f"signsrch parsed:   {sr_count}")
    print(f"core extras:       {len(CORE_EXTRAS)}")
    print(f"skipped trivial:   {skipped_uninformative}")
    print(f"skipped dupes:     {skipped_dup}")
    print(f"FINAL unique sigs: {len(deduped)} -> {OUT_PATH} ({len(buf):,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
