# Why 5G NSA (EN-DC) Does Not Work on the Chinese OnePlus Ace 6T (`PLR110`) & OnePlus 15T (`PLZ110`)

A low-level modem, QMI, DIAG, Hexagon disassembly, and RF Card Configuration (`rf_config_*.mbn`) root-cause analysis of why the Chinese **OnePlus Ace 6T (`PLR110`, `SM8845`, `HWID 0355`)** — even when cross-flashed to global **OnePlus 15R OxygenOS (`CPH2767`)** — and the Chinese **OnePlus 15T (`PLZ110`, `SM8850`, `HWID 0320/0321`)** cannot connect to **5G NSA (EN-DC)** networks such as **LG U+ Korea (`450-06`)**, while another Chinese **Snapdragon 8 Gen 5 (`SM8845`)** phone cross-flashed to Global ROM (**Motorola Edge 70 Max PRC, `XT2611-1`, `HWID 713`**) works on LG U+ 5G NSA out of the box.

## Executive Summary

The block is **not** in Android, carrier MBNs (`mcfg_sw`), `qcrilNr.db`, `policyman` XMLs, `mcc2bands.mdb`, or NAS preferences. Every higher-layer modem setting already allows 5G NSA.

Instead, the root cause is OnePlus's **single-PAPM RF hardware cost-cut & signed RF Card Configuration (`rf_config_*_0_0.mbn`)** on these Chinese domestic models:

1. **Zero EN-DC definitions in the signed RFC MBN:** Both **Ace 6T CN (`rf_config_0355_0_0.mbn`)** and **OnePlus 15T CN (`rf_config_0320_0_0.mbn` / `0321`)** completely omit the EN-DC combo tables (`res.f7.5`, `f7.9`, `f7.14`, `f7.16`) and EN-DC radio resource LUTs (`res.f5.100`, `f5.102`) in `res.dat`.
2. **Hardware RF front-end cost-cut (1 PAPM vs. 2 PAPMs):** Unlike the global **OnePlus 15R (`HWID 0351/0352/0353`)**, **OnePlus 15s IN (`HWID 0325/0326`)**, and **Motorola Edge 70 Max PRC (`HWID 0713`)** — all of which have **two** `QFE1035`+`QFE1036` PAPM (Power Amplifier Power Management) chains splitting LTE LB/MB and NR `n77`/`n78` onto independent TX power rails — both **OnePlus Ace 6T CN (`0350/0355`)** and **OnePlus 15T CN (`0320/0321`)** have **only ONE PAPM (`SDR0_BUS1`)** shared across all 3 PAs (LTE LB/MB, HB, and NR `n77`/`n78`), matching Qualcomm's 1-PAPM SA-only reference card (`HWID 0700`).
3. **Cryptographically signed RFC MBN:** Both `rf_config_0355_0_0.mbn` and `rf_config_0320_0_0.mbn` are ELF/MBN v7 signed (`OPLUS SM8845/SM8850 Attestation` → `OPLUS ROOT CA 1`) and validated by `RFC_API_MBN_VALIDATION`.

Because LG U+ consumer USIMs use 5G NSA (rejecting 5G SA attach with 5GMM Cause #27 `N1 mode not allowed`), these phones stay LTE-only.

---

## End-to-End Failure Chain (Verified via QMI, DIAG QSR4, and Hexagon Disassembly)

```mermaid
flowchart TD
    A["rf_config_0355_0_0.mbn (HWID 355): 1 PAPM, 0 EN-DC combos in res.dat"] --> B["Root PD rfc_cmw_update_nsa_band_bitmask() computes 0 NSA bands"]
    B --> C["Root PD QDI #0x21b (RF_QDI_RF_RFM_GET_SUPPORTED_RF_BANDSET_V2): SA=14 bands, NSA=0, NRDC=0"]
    C --> D["User PD policyman writes /policyman/rf_bands_efs_dump: nr5g_nsa_bands = ALL ZEROS"]
    D --> E["QMI_NAS 0x0110 reports is_nsa_disabled=1, reason=0; QMI_NAS 0x00EE omits NSA TLV 0x10"]
    E --> F["LRRC: CAP NR5G SA/NSA Mask = 0x5/0x0; ENDC not supported; NR5GRRC MRDC cap mask = 0"]
    F --> G["EMM sends LTE ATTACH_REQ with DCNR = 0 (UE Network Cap octet 9 = 0x80 instead of 0x90)"]
    G --> H["LG U+ MME never queries eutra-nr capabilities or adds n78 SCG -> LTE only"]
```

### Higher-Layer Software Ruled Out (100% Proven)

All tests were performed on a rooted `PLR110` running OxygenOS 16 (`CPH2767IN`, `SM8845`, `MPSS.DE.9.0` / `Molokai.LA.1.0.r1-00130-STD.PROD-1`) with an active LG U+ (`450-06`) 5G USIM:

| Layer / Check | Observed Result |
|---|---|
| `QMI_NAS_GET_ENDC_CONFIG` (`0x00E8`) | `enable_endc = 1`, `immediate_scg_rel = 0` |
| `QMI_NAS_GET_SYS_SEL_PREF` (`0x0034`) | `mode_pref = 0x005C` (G\|W\|L\|NR5G), `TLV 0x20 = 0x03` (SA+NSA), `TLV 0x2C` (SA) & `TLV 0x2D` (NSA) both include `n78` |
| `QMI_NAS` `0x0110` (`GET_NR5G_DISABLE_STATUS`) | `is_sa_disabled = 0`, **`is_nsa_disabled = 1`**, `nsa_disable_reason = 0` |
| `QMI_NAS` `0x00EE` (NR5G Band Info) | Returns `TLV 0x11` (SA: 14 bands including `n78`), **omits `TLV 0x10` (NSA)** |
| `/mdb/policyman/mcc2bands.mdb` | MCC `450` has `sa = ALL_FF`, `nsa = ALL_FF` (unrestricted) |
| `/policyman/*.xml` + live DIAG `0x9D` QSR4 trace | `oem_restriction = 0`; no XML policy strips NSA for MCC 450 |
| `/policyman/rf_bands_efs_dump` | `nr5g_sa_bands` = 14 bands (incl. `n78`); **`nr5g_nsa_bands` = ALL ZEROS**; `nr5g_nrdc_bands` = ALL ZEROS |
| Hexagon disassembly (`qdsp6_oemsw.mbn`, user PD) | `0x384cd1a4` (policyman RF band builder) and `0x386997c0` (`cmapi_rf_user.c:rfm_get_supported_rf_bandset_v2`) faithfully copy SA/NSA/NRDC identically from root-PD **QDI `#0x21b`** — proving root PD itself returns 0 NSA bands |
| Live DIAG OTA/RRC trace | `SD`: `ENDC qualified device 0, SIB2 R15 1, Upper_layer_ind 1, restrict_dcnr = 0`; `LRRC`: `CAP NR5G: SA/NSA Band Type Mask = 0x5/0x0`, `ENDC is not supported, skip featureSetsEUTRA_r15`; `EMM`: LTE `ATTACH_REQ` sent with `DCNR = 0` |

---

## Hardware & RF MBN Comparison: OnePlus Ace 6T CN vs. OnePlus 15R Global vs. Motorola Edge 70 Max PRC

To test whether Chinese SM8845 hardware inherently lacks 5G NSA or whether this is specific to OnePlus's Ace 6T CN RF board design, we pulled and parsed every `rf_config_*_0_0.mbn` from both:
- **OnePlus Ace 6T CN (`PLR110`, cross-flashed to 15R OxygenOS):** `SM8845` / `MPSS.DE.9.0`, active HWID `355` (`rf_config_0355_0_0.mbn`, confirmed via `/rfc/rfdevice_report.dat` and `/nv/item_files/rfnv/00028967`).
- **Motorola Edge 70 Max PRC (`XT2611-1`, cross-flashed to `avr_g` Global ROM, `AVR_PVT_PRCDSDS_CUST`):** `SM8845` / `MPSS.DE.9.0`, active HWID `713` (`rf_config_0713_0_0.mbn`, confirmed via `/vendor/fsg/avrpvt_dsds_prc.img.gz` → `rfnv/00028967`). On the same LG U+ (`450-06`) network, the Motorola phone reports **`isDcNrRestricted = false`, `isNrAvailable = true`, `isEnDcAvailable = true`**.

### Side-by-Side Comparison

| Property | **OnePlus Ace 6T CN** (`HWID 0355`, active) | **OnePlus 15R IN** (`HWID 0351`) | **Motorola Edge 70 Max PRC** (`HWID 0713`, active) | **Motorola Edge 70 Max APEMEA** (`HWID 0712`) |
|---|---|---|---|---|
| **SoC / Modem** | `SM8845` / `MPSS.DE.9.0` | `SM8845` / `MPSS.DE.9.0` | `SM8845` / `MPSS.DE.9.0` | `SM8845` / `MPSS.DE.9.0` |
| **PAPMs (`QFE1035` + `QFE1036`)** | **1** (`BUS1` only) | **2** (`BUS1` + `BUS0`) | **2** (`BUS1` + `BUS0`) | **2** (`BUS1` + `BUS0`) |
| **Power Amplifiers (PAs)** | **3** (Qualcomm `0x217`: `0xd13`, `0xd14`, `0x72e`) | **4** (`0xd13`, `0xd14`, `0x72e` + `0x338:0x2e` on `BUS0`) | **5** (Vanchip `0x34e`: `0x6b`, `0x6a`, `0x05`, 2× `0x226`) | **4** (`0x6b`, `0x6a`, `0x05`, `0x226`) |
| **LTE LB/MB PA → PAPM** | PA 0 → **`PAPM 0`** | PA 0 → `PAPM 0` (PA 3 → `PAPM 1`) | PA 0 → **`PAPM 1`** (PA 2 → `PAPM 0`) | PA 0 → **`PAPM 1`** (PA 2 → `PAPM 0`) |
| **NR `n77`/`n78` UHB PA → PAPM** | PA 2 → **`PAPM 0` (same rail)** | PA 2 → **`PAPM 1` (separate rail)** | PA 3 → **`PAPM 0` (separate rail)** & PA 4 → `PAPM 1` | PA 3 → **`PAPM 0` (separate rail)** |
| **EN-DC combos (`res.f7.5`/`f7.9`)** | **0 (absent)** | **67** | **88** (2-CC EN-DC) | **1,153** |
| **EN-DC radio LUT (`res.f5.100`/`102`)** | **Absent** | **Present** (`f5.100`/`102`) | **Present** (`f5.100`: 528 B = 88 entries) | **Present** (`f5.100`/`102`/`104`) |
| **MBN Signature** | Signed (`OPLUS Attestation CA`) | Signed (`OPLUS Attestation CA`) | Signed (`Motorola Attestation 740-1-10`) | Signed (`Motorola Attestation 740-1-10`) |
| **Live LG U+ 5G NSA** | `isEnDcAvailable = false` | N/A | **`isEnDcAvailable = true`** | N/A |

### Exact TX PA → PAPM Wiring (`cmn.f1.43` / `cmn.f1.44`)

Decoding the TX Antenna Switch Path (ASP) device lists inside `cmn.dat` shows the exact hardware split:

- **OnePlus Ace 6T CN (`HWID 0355`):**
  - `PA 0` (`0x217:0xd13`, LB/MB: LTE B1/B3/B4/B5/B8/B18/B19/B26/B28/B34/B39/B66 + NR) → **`PAPM 0` (`BUS1`)**
  - `PA 1` (`0x217:0xd14`, HB: LTE B38/B40/B41 + NR n38/n40/n41) → **`PAPM 0` (`BUS1`)**
  - `PA 2` (`0x217:0x72e`, UHB: LTE B42/B43/B48 + **NR n77/n78**) → **`PAPM 0` (`BUS1`)**
  - All 43 TX paths share a **single PAPM**, making simultaneous 2-TX (LTE + NR uplink) physically impossible on that rail.
- **OnePlus 15R Global (`HWID 0351/0352/0353`):**
  - `PA 0` & `PA 1` → `PAPM 0` (`BUS1`)
  - `PA 2` (`0x217:0x72e`, **NR n77/n78**) → **`PAPM 1` (`BUS0`)**
  - `PA 3` (`0x338:0x2e`, secondary LB/MB PA for LTE B1/B3/B5/B8 + NR n1/n3) → **`PAPM 1` (`BUS0`)**
- **Motorola Edge 70 Max PRC (`HWID 0713`):**
  - `PA 0` (`0x34e:0x006b`, LTE LB/MB) & `PA 1` (`0x34e:0x006a`, HB) → `PAPM 1` (`BUS0`)
  - `PA 2` (`0x34e:0x0005`, LB/MB/HB) & `PA 3` (`0x34e:0x0226`, **NR n77/n78**) → **`PAPM 0` (`BUS1`)**
  - `PA 4` (`0x34e:0x0226`, secondary UHB PA) → `PAPM 1` (`BUS0`)

### Pattern Across All 25 Inspected `SM8845` RF Cards (OnePlus + Motorola)

| Group | Cards | PAPMs | PAs | EN-DC (`res.f7.9` / `res.f5.100`) |
|---|---|---|---|---|
| **1-PAPM cards (3/3)** | OnePlus `0350`, OnePlus `0355` (Ace 6T CN), Qualcomm ref `0700` | **1** | 2–3 | **0 / Absent** |
| **2-PAPM cards (22/22)** | OnePlus `0351`/`0352`/`0353` (15R IN/EU/NA), `0600` (OnePlus 15), Qualcomm ref `0710`, **all 17 Motorola cards (`0610`–`0714`)** | **2** | 3–6 | **66–1,620 / Present** |

Every single 1-PAPM SM8845 RF card has zero EN-DC support; every single 2-PAPM SM8845 RF card (including Motorola's Chinese PRC board) has EN-DC enabled.

---

## OnePlus 15T CN (`PLZ110`, `SM8850`) Verification via Partial OTA Download

To check whether the **OnePlus 15T CN (`PLZ110`, `SM8850` / `Kaanapali`)** suffers from the same issue, we performed an HTTP Range partial download of **`modem.img`** (`169.9 MB` compressed out of the `9.59 GB` full OTA package `PLZ110_17.0.1.200(CN01)`, `oplus_project_numbers = 25821`, modem `MPSS.DE.9.0-02004.5-KAANAPALI_GEN_PACK-1`) and inspected all **63** `rf_config_*_0_0.mbn` cards inside it.

### Exact RF Card Match for OnePlus 15T CN (`PLZ110`)

Out of all 63 `rf_config_*_0_0.mbn` files in `PLZ110`'s `modem.img`, **only `rf_config_0320_0_0.mbn` and `rf_config_0321_0_0.mbn`** match OnePlus 15T (`PLZ110`)'s official published band specification across all 4 cellular technologies (exact match, zero extra or missing bands):
- **2G GSM (3):** `850, 900, 1800`
- **3G WCDMA (5):** `B1, B2, B4, B5, B8`
- **4G LTE (20):** `B1, B2, B3, B4, B5, B7, B8, B18, B19, B26, B28, B34, B38, B39, B40, B41, B42, B43, B48, B66`
- **5G NR (16):** `n1, n2, n3, n5, n7, n8, n18, n26, n28, n38, n40, n41, n48, n66, n77, n78`

Directly adjacent **`rf_config_0325_0_0.mbn` / `0326`** correspond to its India sibling (`prjname = 25871`, OnePlus 15s IN — identical `PA 0/1/2` silicon including `0x217:0x72e` rev `0x4b` and identical `rfnv/00029620 = c100`, omitting B2/B7/n2/n7 and adding the 2nd PAPM + 4th PA).

### Side-by-Side Comparison (`OnePlus 15T CN` vs. `15s IN` vs. `Ace 6T CN`)

| Property | **OnePlus 15T CN (`PLZ110`)** (`HWID 0320 / 0321`) | **OnePlus 15s IN (`25871`)** (`HWID 0325 / 0326`) | **OnePlus Ace 6T CN (`PLR110`)** (`HWID 0350 / 0355`) |
|---|---|---|---|
| **SoC / Modem** | `SM8850` / `MPSS.DE.9.0` | `SM8850` / `MPSS.DE.9.0` | `SM8845` / `MPSS.DE.9.0` |
| **PAPMs (`QFE1035` + `QFE1036`)** | **1** (`BUS1` only) | **2** (`BUS1` + `BUS0`) | **1** (`BUS1` only) |
| **Power Amplifiers (PAs)** | **3** (`0x217`: `0xd13`, `0xd14`, `0x72e` rev `0x4b`) | **4** (`0xd13`, `0xd14`, `0x72e` rev `0x4b` + `0x338:0x2e` on `BUS0`) | **3** (`0x217`: `0xd13`, `0xd14`, `0x72e` rev `0x49`) |
| **TX PA → PAPM wiring** | **All 3 PAs (`LB/MB`, `HB`, `n77/n78`) → `PAPM 0` (`BUS1`)** | `PA 0/1` → `PAPM 0`; **`PA 2` (`n77/n78`) & `PA 3` (`B1/B3/B5/B8`, `n1/n3`) → `PAPM 1` (`BUS0`)** | **All 3 PAs → `PAPM 0` (`BUS1`)** |
| **EN-DC combos (`res.f7.5`/`f7.9`)** | **0 (absent)** | **56** (`f7.15 = 0x2e00`) | **0 (absent)** |
| **EN-DC radio LUT (`res.f5.100`/`102`)** | **Absent** | **Present** (`f5.100` & `f5.102`) | **Absent** |
| **MBN Signature** | Signed (`OPLUS Attestation CA`) | Signed (`OPLUS Attestation CA`) | Signed (`OPLUS Attestation CA`) |

### Pattern Across All 63 `SM8850` RF Cards in OnePlus 15T's Modem
- **Every 1-PAPM card (8/8):** `0320`, `0321` (OnePlus 15T CN) and `0360`–`0364`, `0370` (another 1-PAPM CN board using domestic PAs `0x3f3:0x96` + `0x381:0xde` + `0x217:0x72e`) → **all have `EN-DC = 0`**.
- **All production 2-PAPM cards:** `0302`–`0308`, `0310`–`0313`, `0325`–`0326`, `0400`–`0404`, `0420`–`0428`, `0451`–`0454`, `0461`–`0465`, `0850`–`0865` → **all have EN-DC enabled (`9`–`1,350` combos)** (only 4 early bringup/prototype 2-PAPM configs `0300`, `0301`, `0450`, `0460` have `ENDC = 0`).
- As with Ace 6T CN (`24855`), `25821`'s `mcfg_hw.mbn` sets higher-layer NV items such as `cap_simul_rx_tx_inter_endc_t_plus_t = 0x01`, confirming that the NSA block is strictly at the 1-PAPM RF card / signed RFC MBN layer.

---

## Why Software Workarounds Cannot Enable 5G NSA on `PLR110` / `PLZ110`

| Approach | Why It Does Not Work |
|---|---|
| **Carrier MBNs (`mcfg_sw`), `qcrilNr.db`, `policyman` XMLs, `mcc2bands.mdb`** | Already permit 5G NSA; they sit above the RF layer and cannot create RF bands/combos that `rfc_cmw` does not expose. |
| **Patching `rf_config_0355_0_0.mbn` (`0355_0_res.dat` / `cmn.dat`)** | The MBN is ELF/MBN v7 signed by OPLUS (`OPLUS SM8845 Attestation` → `OPLUS ROOT CA 1`) and verified by `RFC_API_MBN_VALIDATION`. Even if unsigned, the board still lacks the 2nd PAPM for 2-TX EN-DC. |
| **Changing HWID `355` → `351`/`352`/`353` in `/nv/item_files/rfnv/00028967`** | **Unsafe / not recommended.** `0351`–`0353` expect 3 additional physical RFFE devices on `SDR0_BUS0` (2nd `QFE1035`, 2nd `QFE1036`, and PA 3 `0x338:0x2e`). `rfc_cmw.cpp:create_cmn_rf_devices()` treats missing required physical/logical RF devices as `FATAL` (breaking cellular initialization completely), and the factory RF calibration (QCN) is tied to `HWID 355` signal paths. |
| **Forcing NSA via `/policyman/rf_bands_efs_debug`** | Even if `policyman` were forced to report NSA bands so `DCNR = 1` is sent in LTE `ATTACH_REQ`, `NR5GRRC` still queries `RF` for EN-DC band combinations (`supportedBandCombinationList`), which is empty for `0355`, so SCG addition still cannot succeed. |

### Practical Takeaway
- On both the Chinese **OnePlus Ace 6T (`PLR110`, `HWID 0355`)** and Chinese **OnePlus 15T (`PLZ110`, `HWID 0320/0321`)**, the only usable 5G mode is **5G SA** (14–16 SA bands including `n78` are enabled in hardware and firmware). Using 5G on LG U+ requires a 5G SA-provisioned subscription/carrier, or hardware with a 2-PAPM EN-DC RF front-end (such as the global OnePlus 15R `CPH2767`, OnePlus 15s IN `25871`, OnePlus 15, or Motorola Edge 70 Max).

---

## Reproducing the RF MBN Analysis

No proprietary OEM binaries are included in this repository. To inspect your own `rf_config_*_0_0.mbn` files (typically located at `/vendor/firmware_mnt/image/modem_pr/mcfg/configs/mcfg_ddr/rf/`):

```bash
python3 scripts/analyze_rfc_mbn.py /path/to/rf_config_*.mbn
python3 scripts/analyze_rfc_mbn.py --wiring /path/to/rf_config_0355_0_0.mbn /path/to/rf_config_0351_0_0.mbn
```
