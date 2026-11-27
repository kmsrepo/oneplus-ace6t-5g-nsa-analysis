#!/usr/bin/env python3
"""Inspect Qualcomm SM8845 (MPSS.DE.9.0) rf_config_*_0_0.mbn files.

Extracts embedded /rfc/<hwid>_0_cmn.dat and /rfc/<hwid>_0_res.dat from MCFG
payloads and reports:
  - ELF/MBN v7 attestation certificate strings (signature presence)
  - Physical/logical PAPM and PA counts
  - Per-PA TX wiring to PAPM instances (cmn.f1.43 / cmn.f1.44)
  - EN-DC combo table and LUT presence (res.f7.5/9/14/16, res.f5.100/102, cmn.f2.5/6)

Usage:
  python3 scripts/analyze_rfc_mbn.py rf_config_0355_0_0.mbn [more.mbn ...]
  python3 scripts/analyze_rfc_mbn.py --wiring rf_config_0355_0_0.mbn rf_config_0351_0_0.mbn
"""

import argparse
import os
import re
import struct
import sys
import zlib


def extract_mcfg_files(path: str) -> dict[str, bytes]:
    data = open(path, "rb").read()
    pos = data.find(b"MCFG", 0x2000)
    if pos < 0:
        pos = data.find(b"MCFG")
    if pos < 0:
        raise ValueError(f"No MCFG payload found in {path}")

    _, _, _, num_items, _, _ = struct.unpack_from("<4sHHIHH", data, pos)
    cur = pos + 16
    if data[cur : cur + 2] == b"\x83\x13":
        _, hdr_len = struct.unpack_from("<HH", data, cur)
        cur += 4 + hdr_len

    files: dict[str, bytes] = {}
    for _ in range(num_items):
        if cur + 8 > len(data):
            break
        item_len, item_type, _, _ = struct.unpack_from("<IBBH", data, cur)
        if item_len < 8 or cur + item_len > len(data):
            break
        body = data[cur + 8 : cur + item_len]
        cur += item_len
        if item_type in (0x02, 0x04, 0x05, 0x1B, 0x1C):
            t1, l1 = struct.unpack_from("<HH", body, 0)
            if t1 == 1:
                fname = body[4 : 4 + l1].rstrip(b"\x00").decode("latin1")
                payload = body[4 + l1 + 4 :]
                zoff = payload.find(b"\x78\x9c")
                if 0 <= zoff <= 16:
                    files[fname] = zlib.decompress(payload[zoff:])
                else:
                    files[fname] = payload
    return files


def pb_parse(buf: bytes) -> list[tuple[int, int, object]]:
    i = 0
    n = len(buf)
    fields: list[tuple[int, int, object]] = []
    while i < n:
        key = 0
        shift = 0
        while i < n:
            b = buf[i]
            i += 1
            key |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        fnum = key >> 3
        wtype = key & 7
        if wtype == 0:
            val = 0
            shift = 0
            while i < n:
                b = buf[i]
                i += 1
                val |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            fields.append((fnum, wtype, val))
        elif wtype == 1:
            fields.append((fnum, wtype, struct.unpack_from("<Q", buf, i)[0]))
            i += 8
        elif wtype == 2:
            length = 0
            shift = 0
            while i < n:
                b = buf[i]
                i += 1
                length |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
            fields.append((fnum, wtype, buf[i : i + length]))
            i += length
        elif wtype == 5:
            fields.append((fnum, wtype, struct.unpack_from("<I", buf, i)[0]))
            i += 4
        else:
            raise ValueError(f"Unsupported wire type {wtype} at offset {i}")
    return fields


def pb_summary(buf: bytes) -> dict[tuple[int, int], list]:
    by_num: dict[tuple[int, int], list] = {}
    for fn, wt, v in pb_parse(buf):
        by_num.setdefault((fn, wt), []).append(v)
    return by_num


def detect_signer(path: str) -> str:
    data = open(path, "rb").read()
    ph1 = data[0x1000:0x2000]
    certs = re.findall(rb"[A-Za-z0-9 _.-]{4,}(?:Attestation|ROOT CA|PKI)[A-Za-z0-9 _.-]*", ph1)
    if certs:
        return certs[0].decode("latin1").strip()
    return "unsigned/unknown"


def analyze_mbn(path: str, show_wiring: bool = False, show_bands: bool = False) -> None:
    bn = os.path.basename(path)
    files = extract_mcfg_files(path)
    cmn_key = next((k for k in files if k.endswith("_cmn.dat")), None)
    res_key = next((k for k in files if k.endswith("_res.dat")), None)
    if not cmn_key or not res_key:
        print(f"{bn}: missing cmn.dat or res.dat (keys={list(files.keys())})")
        return

    cmn = files[cmn_key]
    res = files[res_key]
    cmn_top = pb_summary(cmn)
    f1 = pb_summary(cmn_top[(1, 2)][0])

    phy_raw = f1[(1, 2)][0]
    log_raw = f1[(2, 2)][0]
    phy_devs = [struct.unpack("<15I", phy_raw[i * 60 : (i + 1) * 60]) for i in range(len(phy_raw) // 60)]
    log_devs = [struct.unpack("<8H", log_raw[i * 16 : (i + 1) * 16]) for i in range(len(log_raw) // 16)]

    papm_hubs = [d for d in log_devs if d[0] == 2]
    papms = [d for d in log_devs if d[0] == 3]
    pas = [d for d in log_devs if d[0] == 4]

    res_top = pb_summary(res)
    f5 = pb_summary(res_top[(5, 2)][0])
    f7 = pb_summary(res_top[(7, 2)][0])

    endc_f7_9 = f7.get((9, 0), [0])[0]
    has_f5_100 = (100, 2) in f5
    has_f5_102 = (102, 2) in f5
    signer = detect_signer(path)

    print(
        f"{bn:26s} | PAPM_HUB={len(papm_hubs)} PAPM={len(papms)} PA={len(pas)} "
        f"| EN-DC f7.9={endc_f7_9:4d} f5.100={str(has_f5_100):5s} f5.102={str(has_f5_102):5s} "
        f"| signer={signer}"
    )

    if show_bands:
        f7_1 = f7[(1, 2)][0]
        nr_bands = sorted({(struct.unpack_from("<H", f7_1, i * 12)[0] >> 2) & 0x1FF for i in range(len(f7_1) // 12)})
        f7_3 = f7[(3, 2)][0]
        lte_bands = sorted(
            {
                struct.unpack_from("<H", f7_3, i * 50 + 2 + k * 8)[0]
                for i in range(len(f7_3) // 50)
                for k in range(6)
                if struct.unpack_from("<H", f7_3, i * 50 + 2 + k * 8)[0]
            }
        )
        print(f"  LTE ({len(lte_bands)}): {lte_bands}")
        print(f"  NR  ({len(nr_bands)}): {nr_bands}")

    if not show_wiring:
        return

    print("  Logical -> Physical PA/PAPM devices:")
    for ld in log_devs:
        if ld[0] in (2, 3, 4):
            pidx = ld[4]
            pd = phy_devs[pidx]
            bus = pd[4] - 0x20 if pd[4] >= 0x20 else pd[4]
            tname = {2: "PAPM_HUB", 3: "PAPM", 4: "PA"}[ld[0]]
            print(
                f"    {tname:8s} inst={ld[2]} -> phy[{pidx:2d}] BUS{bus} "
                f"MID=0x{pd[6]:03x} PID=0x{pd[7]:04x} rev=0x{pd[8]:x} USID=0x{pd[9]:x}"
            )

    f43 = f1[(43, 2)]
    f44 = f1[(44, 2)]
    pa_to_papm: dict[tuple[tuple[int, ...], tuple[int, ...]], list[tuple[int, list[int]]]] = {}
    for i in range(len(f44)):
        devs = []
        for fn, wt, v in pb_parse(f44[i]):
            if fn == 2 and wt == 2:
                sub = {k: val for k, _, val in pb_parse(v)}
                devs.append((sub.get(1, 0), sub.get(2, 0), sub.get(3, 0)))
        pa_insts = tuple(x[2] for x in devs if x[0] == 4)
        papm_insts = tuple(x[2] for x in devs if x[0] == 3)
        if pa_insts:
            tb = []
            for fn, wt, v in pb_parse(f43[i]):
                if fn == 2 and wt == 2:
                    sub = pb_summary(v)
                    tech = sub.get((1, 0), [0])[0]
                    bands = [b for bv in sub.get((2, 2), []) for _, _, b in pb_parse(bv)] or [0]
                    tb.append((tech, bands))
            pa_to_papm.setdefault((pa_insts, papm_insts), []).extend(tb)

    print("  TX ASP wiring (PA_inst -> PAPM_inst):")
    for (pa_insts, papm_insts), tbs in sorted(pa_to_papm.items()):
        lte_b = sorted({b for t, bs in tbs if t == 8 for b in bs})
        nr_b = sorted({b for t, bs in tbs if t == 19 for b in bs})
        print(f"    PA={pa_insts} -> PAPM={papm_insts}: LTE_enums={lte_b} | NR_enums={nr_b}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze SM8845/SM8850 rf_config_*.mbn PAPM/PA wiring and EN-DC tables.")
    parser.add_argument("--wiring", action="store_true", help="Print detailed PA/PAPM physical devices and TX wiring")
    parser.add_argument("--bands", action="store_true", help="Print supported LTE and NR band lists decoded from res.dat")
    parser.add_argument("mbns", nargs="+", help="Path(s) to rf_config_*_0_0.mbn")
    args = parser.parse_args()

    for p in args.mbns:
        analyze_mbn(p, show_wiring=args.wiring, show_bands=args.bands)
    return 0


if __name__ == "__main__":
    sys.exit(main())
