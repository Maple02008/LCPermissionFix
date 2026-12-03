#!/usr/bin/env python3
"""adhoc_sign.py 鈥?append a valid ad-hoc code signature to a thin 64-bit Mach-O.

Why: iOS refuses to dlopen an unsigned arm64 dylib (dyld -> "code signature
invalid" -> SIGKILL, no log, the app just flashes and dies). The Linux
cross-compile toolchain (clang + ld64.lld) emits a structurally fine Mach-O
but no signature, so we synthesize a minimal CodeDirectory ourselves.

    python3 scripts/adhoc_sign.py out/LCPermissionFix.dylib [more.dylib ...]
    python3 scripts/adhoc_sign.py --verify out/LCPermissionFix.dylib

The file is signed in place. Everything is done in one pass: the header is
finalized (LC_CODE_SIGNATURE + __LINKEDIT sizes) BEFORE page hashes are taken,
otherwise patching the header would invalidate the hashes.
"""
import hashlib
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_REQUIREMENTSET = 0xFADE0C01
CSSLOT_CODEDIRECTORY = 0
CSSLOT_REQUIREMENTS = 2
CS_ADHOC = 0x2

PAGE = 4096
HASH_SIZE = 32
HASH_TYPE_SHA256 = 2
PAGESIZE_LOG = 12
CD_VERSION = 0x20400
CD_HEADER = 88
BE = ">"


def align(v, a=16):
    return (v + a - 1) // a * a


def parse(data):
    magic, cputype, cpusub, ftype, ncmds, sizeofcmds, flags = struct.unpack_from("<IiiIIII", data, 0)
    if magic != MH_MAGIC_64:
        raise SystemExit("not a thin 64-bit Mach-O")
    cmds = []
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        cmds.append((cmd, off, cmdsize))
        off += cmdsize
    return dict(ncmds=ncmds, sizeofcmds=sizeofcmds, cmds=cmds, header_end=32 + sizeofcmds)


def min_data_offset(data, info):
    lowest = len(data)
    for cmd, off, cmdsize in info["cmds"]:
        if cmd != LC_SEGMENT_64:
            continue
        nsects = struct.unpack_from("<I", data, off + 64)[0]
        for i in range(nsects):
            so = off + 72 + i * 80
            s_off, s_size = struct.unpack_from("<II", data, so + 40)
            if s_size and s_off:
                lowest = min(lowest, s_off)
    return lowest


def find_segment(data, name):
    for cmd, off, cmdsize in parse(data)["cmds"]:
        if cmd == LC_SEGMENT_64 and data[off + 8:off + 24].rstrip(b"\0") == name:
            return off
    return None


def codedirectory(ident, code_hashes, special_hashes, code_limit):
    ident_b = ident.encode() + b"\0"
    ident_off = CD_HEADER
    hash_off = ident_off + len(ident_b) + len(special_hashes) * HASH_SIZE
    length = hash_off + len(code_hashes) * HASH_SIZE
    hdr = struct.pack(
        BE + "IIIIIIIIIBBBBI",
        CSMAGIC_CODEDIRECTORY, length, CD_VERSION, CS_ADHOC,
        hash_off, ident_off, len(special_hashes), len(code_hashes), code_limit,
        HASH_SIZE, HASH_TYPE_SHA256, 0, PAGESIZE_LOG, 0,
    )
    hdr += struct.pack(BE + "II", 0, 0)      # scatterOffset, teamOffset
    hdr += struct.pack(BE + "I", 0)          # spare3
    hdr += struct.pack(BE + "Q", 0)          # codeLimit64
    hdr += struct.pack(BE + "QQQ", 0, 0, 0)  # execSegBase / Limit / Flags
    assert len(hdr) == CD_HEADER, len(hdr)
    body = hdr + ident_b + b"".join(special_hashes) + b"".join(code_hashes)
    assert len(body) == length
    return body


def superblob(blobs):
    count = len(blobs)
    offset = 12 + 8 * count
    index = b""
    payload = b""
    for slot, blob in blobs:
        pad = align(offset + len(payload), 16) - (offset + len(payload))
        payload += b"\0" * pad
        index += struct.pack(BE + "II", slot, offset + len(payload))
        payload += blob
    total = offset + len(payload)
    return struct.pack(BE + "III", CSMAGIC_EMBEDDED_SIGNATURE, total, count) + index + payload


def predict_length(ident, n_code):
    req = struct.pack(BE + "III", CSMAGIC_REQUIREMENTSET, 12, 0)
    cd_len = CD_HEADER + len(ident) + 1 + 2 * HASH_SIZE + n_code * HASH_SIZE
    return len(superblob([(CSSLOT_CODEDIRECTORY, b"\0" * cd_len), (CSSLOT_REQUIREMENTS, req)]))


def sign(path):
    data = bytearray(open(path, "rb").read())
    ident = path.replace("\\", "/").rsplit("/", 1)[-1]

    info = parse(data)
    sig_cmd = next((c for c in info["cmds"] if c[0] == LC_CODE_SIGNATURE), None)

    # 1. drop an existing signature
    if sig_cmd:
        dataoff = struct.unpack_from("<I", data, sig_cmd[1] + 8)[0]
        del data[dataoff:]
        info = parse(data)
        sig_cmd = next((c for c in info["cmds"] if c[0] == LC_CODE_SIGNATURE), None)

    # 2. make sure LC_CODE_SIGNATURE exists (needs header slack)
    if not sig_cmd:
        lowest = min_data_offset(data, info)
        if info["header_end"] + 16 > lowest:
            raise SystemExit(f"{path}: no header slack (header_end={info['header_end']}, first data={lowest})")
        lc_off = info["header_end"]
        struct.pack_into("<IIII", data, lc_off, LC_CODE_SIGNATURE, 16, 0, 0)
        struct.pack_into("<I", data, 16, info["ncmds"] + 1)
        struct.pack_into("<I", data, 20, info["sizeofcmds"] + 16)
        info = parse(data)
        sig_cmd = next(c for c in info["cmds"] if c[0] == LC_CODE_SIGNATURE)

    # 3. finalize the header BEFORE hashing
    code_limit = align(len(data), PAGE)   # 实签名里 codeLimit 一定按页对齐，避免最后一页被按整页校验
    n_code = code_limit // PAGE
    sig_len = predict_length(ident, n_code)

    struct.pack_into("<II", data, sig_cmd[1] + 8, code_limit, sig_len)

    linkedit = find_segment(data, b"__LINKEDIT")
    if linkedit is not None:
        fileoff = struct.unpack_from("<Q", data, linkedit + 40)[0]
        new_filesize = code_limit + sig_len - fileoff
        struct.pack_into("<Q", data, linkedit + 32, align(new_filesize, 0x4000))  # vmsize
        struct.pack_into("<Q", data, linkedit + 48, new_filesize)                 # filesize

    # 4. pad to code_limit, then hash
    data += b"\0" * (code_limit - len(data))
    code_hashes = [hashlib.sha256(bytes(data[i * PAGE:min((i + 1) * PAGE, code_limit)])).digest() for i in range(n_code)]

    req = struct.pack(BE + "III", CSMAGIC_REQUIREMENTSET, 12, 0)
    # physical order: slot -2 (requirements), slot -1 (Info.plist, absent)
    special = [hashlib.sha256(req).digest(), b"\0" * HASH_SIZE]
    cd = codedirectory(ident, code_hashes, special, code_limit)
    blob = superblob([(CSSLOT_CODEDIRECTORY, cd), (CSSLOT_REQUIREMENTS, req)])
    if len(blob) != sig_len:
        raise SystemExit(f"{path}: signature length drift {len(blob)} != {sig_len}")

    open(path, "wb").write(bytes(data) + blob)
    print(f"signed {path}: {len(data) + len(blob)} bytes, {n_code} pages, sig@{code_limit} len={sig_len}")


def verify(path):
    data = open(path, "rb").read()
    info = parse(data)
    cmd = next((c for c in info["cmds"] if c[0] == LC_CODE_SIGNATURE), None)
    if not cmd:
        return "NO SIGNATURE"
    dataoff, datasize = struct.unpack_from("<II", data, cmd[1] + 8)
    sb = data[dataoff:dataoff + datasize]
    magic, length, count = struct.unpack_from(BE + "III", sb, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        return "bad superblob magic"
    slots = {}
    for i in range(count):
        t, o = struct.unpack_from(BE + "II", sb, 12 + 8 * i)
        slots[t] = o
    cd = sb[slots[CSSLOT_CODEDIRECTORY]:]
    (_, cd_len, version, flags, hash_off, ident_off,
     n_special, n_code, code_limit) = struct.unpack_from(BE + "IIIIIIIII", cd, 0)
    ok = True
    for i in range(n_code):
        want = cd[hash_off + i * HASH_SIZE: hash_off + (i + 1) * HASH_SIZE]
        got = hashlib.sha256(data[i * PAGE:min((i + 1) * PAGE, code_limit)]).digest()
        if want != got:
            ok = False
            break
    return (f"CD v{version:#x} flags={flags:#x} pages={n_code} special={n_special} "
            f"limit={code_limit} adhoc={'yes' if flags & CS_ADHOC else 'no'} "
            f"hashes={'ok' if ok else 'MISMATCH'}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    if sys.argv[1] == "--verify":
        for p in sys.argv[2:]:
            print(p, "->", verify(p))
    else:
        for p in sys.argv[1:]:
            sign(p)
            print(p, "->", verify(p))
