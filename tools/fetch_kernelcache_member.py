#!/usr/bin/env python3
"""Fetch one member from an Apple IPSW zip using HTTP range requests.

Only the ZIP central directory and the requested member are downloaded, so a
~10 GB IPSW is not pulled in full.  Works with ZIP64 archives.
"""

from __future__ import annotations

import argparse
import struct
import urllib.request
import zlib


def make_range_getter(url: str):
    def rng(a: int, b: int) -> bytes:
        req = urllib.request.Request(url, headers={
            "Range": f"bytes={a}-{b}", "User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.read()
    return rng


def read_central_directory(rng, size: int):
    tail = rng(size - 131072, size - 1) if size > 131072 else rng(0, size - 1)
    base = size - len(tail)
    idx = tail.rfind(b"PK\x05\x06")
    if idx < 0:
        raise SystemExit("EOCD not found")
    _sig, _d, _cd, _nt, n_total, cd_size, cd_off, _c = struct.unpack_from(
        "<4sHHHHIIH", tail, idx)
    if cd_off == 0xFFFFFFFF or cd_size == 0xFFFFFFFF or n_total == 0xFFFF:
        loc = tail.rfind(b"PK\x06\x07", 0, idx)
        if loc < 0:
            raise SystemExit("ZIP64 locator not found")
        z64off = struct.unpack_from("<Q", tail, loc + 8)[0]
        z64 = rng(z64off, z64off + 55)
        _s, _sz, _vm, _vn, _dn, _cdn, _nt, n_total, cd_size, cd_off = struct.unpack(
            "<4sQHHIIQQQQ", z64)
    data = b""
    pos = cd_off
    while pos < cd_off + cd_size:
        end = min(pos + (1 << 20), cd_off + cd_size) - 1
        data += rng(pos, end)
        pos = end + 1
    if len(data) != cd_size:
        raise SystemExit("short central directory")
    return data, rng


def find_member(cd: bytes, member: str):
    p = 0
    while p < len(cd):
        if cd[p:p + 4] != b"PK\x01\x02":
            break
        (ver, vneed, flags, method, mtime, mdate, crc, csize, usize, nlen,
         xlen, clen, diskno, iattr, eattr, lho) = struct.unpack_from(
            "<HHHHHHIIIHHHHHII", cd, p + 4)
        name = cd[p + 46:p + 46 + nlen].decode("utf-8", "replace")
        extra = cd[p + 46 + nlen:p + 46 + nlen + xlen]
        if name == member or name.endswith("/" + member):
            q = 0
            while q + 4 <= len(extra):
                hid, hlen = struct.unpack_from("<HH", extra, q)
                if hid == 1:
                    r = q + 4
                    if usize == 0xFFFFFFFF:
                        usize = struct.unpack_from("<Q", extra, r)[0]; r += 8
                    if csize == 0xFFFFFFFF:
                        csize = struct.unpack_from("<Q", extra, r)[0]; r += 8
                    if lho == 0xFFFFFFFF:
                        lho = struct.unpack_from("<Q", extra, r)[0]; r += 8
                q += 4 + hlen
            return name, method, csize, usize, lho, crc
        p += 46 + nlen + xlen + clen
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url", required=True)
    ap.add_argument("--member", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    head = urllib.request.urlopen(urllib.request.Request(
        args.url, method="HEAD", headers={"User-Agent": "Mozilla/5.0"}), timeout=60)
    size = int(head.headers["Content-Length"])
    rng = make_range_getter(args.url)
    cd, rng = read_central_directory(rng, size)
    found = find_member(cd, args.member)
    if not found:
        raise SystemExit(f"member not found: {args.member}")
    name, method, csize, usize, lho, crc = found
    lh = rng(lho, lho + 29)
    sig, ver, flags, m2, t, d, c2, cs2, us2, nlen2, xlen2 = struct.unpack(
        "<4sHHHHHIIIHH", lh)
    if sig != b"PK\x03\x04":
        raise SystemExit("bad local header")
    data_off = lho + 30 + nlen2 + xlen2
    data = rng(data_off, data_off + csize - 1)
    if method == 0:
        raw = data
    elif method == 8:
        raw = zlib.decompress(data, -15)
    else:
        raise SystemExit(f"unsupported compression method {method}")
    if (zlib.crc32(raw) & 0xffffffff) != crc:
        raise SystemExit("crc mismatch")
    with open(args.out, "wb") as f:
        f.write(raw)
    print(f"{name}: {len(raw)} bytes -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
