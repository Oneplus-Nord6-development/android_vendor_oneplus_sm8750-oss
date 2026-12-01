# vendor.oplus.hardware.biometrics.fingerprint@2.1-service_uff (open-source reimplementation)

Clean-room, dependency-free reimplementation of the OPLUS under-display
fingerprint HAL shipped as
`odm/bin/hw/vendor.oplus.hardware.biometrics.fingerprint@2.1-service_uff`
for the OPLUS sm8750 platform (OnePlus `volkswagen`, model CPH2793).

`volkswagen` is an **optical local-HBM (LHBM)** device. The sensor is JIIOV
(`uff_jv`), the capture is gated on the panel's UI_READY event and the panel
temperature comes from `FP_IOC_LHBM_TEMPERATURE`. The same vendor binary also
contains the ultrasonic implementation used by the other sm8750 variants; this
module implements both and selects the optical core for `volkswagen`.

It implements the AOSP AIDL v3 interface
`android.hardware.biometrics.fingerprint.IFingerprint/default` and drives the
sensor through `/dev/fingerprint_dev`. The TEE is reached through the platform
QSEECom API (`libQSEEComAPI`, TZCom/Mink) — the one proprietary dependency, and
one the ROM already ships; everything above it is this HAL. The kernel driver
ABI is re-declared as plain constants, and the JIIOV algorithm still runs
inside the TEE TA.

---

## 1. Target identification

| Property | Value |
| --- | --- |
| File | `proprietary/odm/bin/hw/vendor.oplus.hardware.biometrics.fingerprint@2.1-service_uff` |
| SHA-256 | `a83234c4415c6d0363cec7f1900b70779106d64c187fb1c7cebf8118521d45c1` |
| Build ID | `7719910b14d404b2b73eb6171551e293` |
| Format | ELF64 PIE, AArch64, Android 35, stripped |
| Stock dump | `~/l/oos/n6` |

The binary is stripped but its `.gnu_debugdata` section (an XZ-compressed mini
symbol table) decompresses to **932 functions** (934 symbols). All class and
method names below come from that table.

```
objcopy --dump-section .gnu_debugdata=dd.bin <blob>
xz -dc dd.bin > mini.elf
```

The VINTF manifest declares AOSP `android.hardware.biometrics.fingerprint` **v3**
unmodified. `volkswagen` (CPH2793/CPH2795) ships `uff_jv.b0*` / `uff_jv.mdt`
firmware and is optical. The dump confirms it: `my_stock/etc/sys_alipay_model_list.json`
lists CPH2793/CPH2795 under `"bioType": ["optical_fingerprint"]`, and
`my_product/etc/permissions/com.oppo.features_allnet_android.xml` carries
`oppo.hardware.fingerprint.optical.support`. `FingerprintConfig` resolves the
TA's sensor type to `optical`, so `createFingerprintCore` builds `OpticalCore`.

---

## 2. Architecture

```
main()                                   registration + retry loop
 └─ BiometricsFingerprintAidl             IFingerprint v3 (getSensorProps, createSession)
     └─ BiometricsFpSession               ISession v3
         └─ IFingerprintCore              TA command engine
             ├─ OpticalCore               optical local-HBM path (volkswagen)
             └─ UltraSonicCore            ultrasonic path, other sm8750 variants
                 ├─ FingerprintNotify     result -> FingerprintMsg
                 ├─ FingerprintCommon     UI-ready handshake
                 ├─ FingerprintConfig     properties + TA config fields
                 ├─ FpCa / QseeCa         TA transport (framing + TEE)
                 │   └─ QseeComApi        platform QSEECom (TZCom/Mink)
                 └─ Device                /dev/fingerprint_dev + netlink events
```

| Vendor class | This module |
| --- | --- |
| `BiometricsFingerprintAidl` | `BiometricsFingerprintAidl.{h,cpp}` |
| `BiometricsFpSession` | `BiometricsFpSession.{h,cpp}` |
| `ICancellationSignal` impl | `CancellationSignal.{h,cpp}` |
| `IFingerprintCore` | `IFingerprintCore.{h,cpp}` |
| `OpticalCore` | `OpticalCore.{h,cpp}` |
| `UltraSonicCore` | `UltraSonicCore.{h,cpp}` |
| `FingerprintNotify` | `FingerprintNotify.{h,cpp}` |
| `FingerprintCommon` | `FingerprintCommon.{h,cpp}` |
| `FingerprintConfig` + `FingerprintTaConfig` | `FingerprintConfig.{h,cpp}` |
| `HalContext` | `HalContext.{h,cpp}` |
| `Device` | `Device.{h,cpp}` |
| `FpCa` / `CaFactory` | `FpCa.{h,cpp}` |
| `QseeCa` | `QseeCa.{h,cpp}` |
| `libQSEEComAPI` | `QseeComApi.h` (declarations) |
| `Utils` | `Utils.{h,cpp}` |

---

## 3. TA wire protocol

Every request is one buffer. The fixed header (`FpCa::sendCommand` fills the
transport fields):

| Offset | Field |
| --- | --- |
| `+0x00` | `u32 module` (`2` = fingerprint) |
| `+0x04` | `u32 cmd` |
| `+0x10` | `u64 timestamp` (ms since local midnight, filled by `FpCa`) |
| `+0x18` | `u32 cmd_len` (filled by `FpCa`) |
| `+0x1c` | `u32 extra_len` (TA log buffer size, from TA config; zero unless `talog` is enabled, filled by `FpCa`) |
| `+0x30` | command parameters |

Command ids (module 2 unless noted), with buffer size and the response fields
the HAL reads. The optical flow uses the same id block as the sm8650 OPLUS HAL;
the sm8750 build adds `PostEnroll` and the ultrasonic `0x89x`/`0x8f*`/`0x900`
commands:

| cmd | value | size | request params | response fields |
| --- | --- | --- | --- | --- |
| `Init` | 2000 | 0x1c0 | – | `+0xdc` cali state, `+0xe0` algo version, `+0x120` qrcode |
| `SetActiveGroup` | 2002 | 0x100 | `+0x30` gid, `+0x34` path | – |
| `GetFeature` | 2003 | 0xa0 | `+0x30` arg, `+0x34` mode | `+0x58` result |
| `Capture` | 2004 | 0xb8 | `+0x30` retry, `+0x34` mode, `+0x4c` date | `+0x6c` result, `+0x70` value, `+0x94` ignore_too_fast, `+0x95` need_touch_up |
| `PreEnroll` | 2005 | 0x80 | – | – |
| `Enroll` | 2006 | 0xc8 | `+0x30` gid, `+0x35` auth token | – |
| `EnrollTemperature` | 2007 | 0x90 | `+0x44` temperature | – |
| `EnrollImage` | 2008 | 0xb0 | – | `+0x54` acquired, `+0x84` fid, `+0x8c` remaining |
| `EnrollSaveTemplate` | 2009 | 0x80 | – | – |
| `PostEnroll` | 2010 | 0x80 | – | – |
| `GetAuthenticatorId` | 2011 | 0x80 | – | `+0x78` id (u64) |
| `Authenticate` | 2012 | 0x88 | `+0x30` gid, `+0x38` operation id, `+0x40` scenario | – |
| `AuthenticateStart` | 2013 | 0xa0 | `+0x44` flag (`1`), `+0x48` temperature, `+0x58` brightness | – |
| `AuthCompare` | 2014 | 0xf0 | `+0x30` auth type | `+0x54` result, `+0x80` finger id, `+0x88` packed `hw_auth_token_t` |
| `AuthStudy` | 2015 | 0x80 | `+0x50` finger id | – |
| `AuthenticateFinish` | 2016 | 0x78 | – | – |
| `RemoveFinger` | 2017 | 0x80 | `+0x30` gid, `+0x34` fid | – |
| `Enumerate` | 2018 | 0x98 | – | `+0x80` count, `+0x84` fids |
| `Cancel` | 2019 | 0x30 | – | – |
| `HmacKey` | 2020 | 0x130 | keymaster response at `+0x30` | – |
| `TouchUpStatus` | 2209 | 0x188 | `+0x6c` queued-touch flag | `+0x10d` re-capture requested |
| `AuthenticateStudySplit` | 2048 | 0xa0 | `+0x30` finger id | – |
| `UpdateSlideEnrollTemplate` | 2049 | 0x80 | – | – |
| `SetBaseConfig` | 2100 | 0xb0 | `+0x30` project, `+0x50` lcd, `+0x90` lock state | – |
| `GetConfigField` | 2101 | 0x240 | `+0x30` selector, `+0x238` len | `+0x38` value |
| `EnrollFinish` | 2102 | 0x30 | – | – |
| `SetTaLogLevel` | 2110 | 0xa0 | `+0x50` level | – |
| `TouchStatus` (US) | 0x89e | 0x188 | – | `+0x10d` re-capture |
| `CalibrateWrite` | 0x15 | len+0x38 | `+0x20` total, `+0x24` offset, `+0x30` chunk, `+0x34` data | – (module 5) |

The ultrasonic-only command block (`0x898`–`0x8a0`, `0x8fc`–`0x900`) belongs
to the vendor's CBGE self-calibration, underwater/normal mode switching and
IRQ-triggered factory path. They are declared in `TaProtocol.h` but are not
needed for enroll or authentication; the normal flow uses the same
`Capture`/`GetFeature`/`AuthCompare` block as the optical HAL.

`GetConfigField` selectors used: `0x0a` fp id, `0x0b` icon size, `0x0c` icon
location, `0x0d` icon number, `0x0e` sensor location, `0x0f` sensor rotation,
`0x10` sensor type, `0x11` circle number, `0x31` TA log buffer length, `0x66`
HMAC-key gate, `0x3f9` brightness strategy.

The fingerprint mode carried by the capture and get-feature commands is 2 for
enroll and 3 for authenticate. The requested length is the field's own size and
the TA answers with a non-zero status if it is larger.

The base configuration carries the identifiers the TA keys its per-panel data
on, each as a fixed 32-byte field: `+0x30` the project (`ro.separate.soft`,
falling back to `ro.boot.prjname`), `+0x50` the panel (`/proc/devinfo/lcd` from
the first recognised vendor keyword) and `+0x90` `ro.boot.vbmeta.device_state`.

---

## 4. TEE transport (QSEECom)

On this platform the TEE is reached through Qualcomm's **TZCom/Mink** stack over
`/dev/smcinvoke`; `libQSEEComAPI` is the supported userspace entry point and is
provided by the device's vendor partition. `QseeCa` links it directly
(`//vendor/oneplus/sm8750-common:libQSEEComAPI`); the declarations it uses live
in `include/QseeComApi.h`.

`QseeCa::doSendCommand` allocates a dma-buf on the `qcom,qseecom` heap
(`libdmabufheap`), copies the command into it, and calls
`QSEECom_send_modified_cmd` with the 0x40-byte shared header as both the command
and the response. The header carries the total payload length at offset 0 and
the TA status at `0x10`; the payload dma-buf is referenced through
`qseecom_ion_fd_info{fd, cmd_buf_offset = 4}`. The buffer is rounded up to a
page because the TA writes its response and log past the command.

TA startup uses an 0x80-byte shared buffer, as `QseeCa::startTaByPath` does.

TA identities: 16-entry `{name, altName}` table → `uff_spi, uff_gx, uff_jv,
uff_silead, uff_egis, uff_fpc, uff_qcom`. `volkswagen` ships `uff_jv.*`, so
index 2 is selected; `uff_jv0301` is tried as the secondary image the way the
vendor's `startTaByPath` falls back. Search paths: `/odm/firmware`,
`/odm/vendor/firmware`, `/vendor/firmware`.

### HMAC key (`QseeCa::sendHmacKeyToFpta`)

Loads `keymaster64` from `odm/vendor/firmware`, sends `{0x205, 0x2}` (8 bytes)
with a 0x100-byte response, then forwards the key to the fingerprint TA with cmd
`0x7e4`. The keymaster response is copied verbatim to command offset `0x30`, so
the key (which the keymaster TA returns at `resp + key_offset`) lands at
`0x30 + key_offset`. This command bypasses the normal framing and sets
`cmd_len` (`0x130`) itself. Gated by TA config selector `0x66`.

### Calibration

`IFingerprintCore::init` sends cmd `0x7d0`; if the cali state is 0 it reads
`/mnt/vendor/persist/fingerprint/fingerprint_cali.bin` and streams it to the TA
with cmd `0x15` (module 5) in 1 MB chunks. Each session binds its own user's
directory (`/data/vendor_de/<userId>/fpdata`) when it is created.

---

## 5. Kernel driver ABI (`/dev/fingerprint_dev`)

Recovered from the binary and cross-checked against the GPL driver in
`kernel/oneplus/sm8750-modules/oplus/secure/biometrics/fingerprints/bsp/uff/driver/`.
Re-declared in `include/FingerprintDriverAbi.h`.

| ioctl | value |
| --- | --- |
| `FP_IOC_RESET` | `0x4f02` |
| `FP_IOC_ENABLE_IRQ` / `DISABLE_IRQ` | `0x4f03` / `0x4f04` |
| `FP_IOC_ENABLE_POWER` / `DISABLE_POWER` | `0x4f07` / `0x4f08` |
| `FP_IOC_WAKELOCK_TIMEOUT_ENABLE` / `DISABLE` | `0x4f12` / `0x4f13` |
| `FP_IOC_CLEAN_TOUCH_FLAG` | `0x4f14` |
| `FP_IOC_STOP_WAIT_INTERRUPT_EVENT` | `0x4f17` |
| `FP_IOC_RESET_GPIO_CTL_HIGH/LOW` | `0x4f1a` / `0x4f19` |
| `FP_IOC_IRQ_GPIO_CTL_HIGH/LOW` | `0x4f1b` / `0x4f1c` |
| `FP_IOC_NETLINK_INIT` | `0x4f1d` |
| `FP_IOC_RD_NETLINK_VALUE` | `0x4f1e` |
| `FP_IOC_LHBM_TEMPERATURE` | `0x4f1f` |
| `FP_IOC_BATT_TEMPERATURE` | `0x4f20` |
| `FP_IOC_FRAME_TEMPERATURE` | `0x4f21` |
| `FP_IOC_INTR3_ENABLE` / `DISABLE` | `0x4f22` / `0x4f23` |

The sm8750 UFF touch stack exposes **only** `/proc/touchpanel/fp_enable`; the
HAL writes `1` when an enroll/authenticate operation starts and `0` when it
finishes or is cancelled. This is what lets the touch driver report the finger
down/up events the optical sensor needs. `Device::controlTp` implements it; the
HBP `fingerprint_hal` bitmask used on sm8650 does not exist here.

Event transport: `FP_IOC_NETLINK_INIT` (`0x4f1d`) switches the driver to
netlink, and `FP_IOC_RD_NETLINK_VALUE` (`0x4f1e`) reports the transport it ended
up on — `1` netlink, `2` the internal queue drained with `read()`. The netlink
path is a protocol 25 (`NETLINKROUTE`) socket: bind it, then send one
registration message, because the driver unicasts nothing until its receive
callback has recorded a sender port id. Each event arrives as a 16-byte
`nlmsghdr` followed by `fingerprint_message_t` (`module`, `event`, `in_size`,
`in_buf[128]`, `out_size`, `out_buf[128]`).

Events the path uses: `SCREEN_OFF=2`, `SCREEN_ON=3`, `TP_TOUCHDOWN=4`,
`TP_TOUCHUP=5`, `UI_READY=6`, `UI_DISAPPEAR=7`, plus the newer
`AIFILM_INFO=10`, `MISTOUCH_UNCLASP=11`, `MISTOUCH_CLASP=12`,
`UNDERWATER_INFO=13`. The optical flow consumes touch down/up and the panel
UI_READY/UI_DISAPPEAR pair.

---

## 6. Optical (LHBM) enroll/authenticate flow

`OpticalCore` reproduces the vendor state machine.

**Enroll (session start)**
1. `PreEnroll` (0x7d5) from the AIDL session.
2. `Enroll` (0x7d6) with the serialized auth token; work mode = enroll.
3. `Device::controlTp(true)` arms the touch driver.

**Enroll (touch)**
1. `FP_IOC_RESET_GPIO_CTL_HIGH`, read the panel temperature with
   `FP_IOC_LHBM_TEMPERATURE`.
2. `EnrollTemperature` (0x7d7) with that temperature.
3. Wait for the panel's `UI_READY` (500 ms). Capture outside the overlay/HBM
   window only produces a bad frame.
4. `Capture` (0x7d4, mode 2).
5. `GetFeature` (0x7d3, mode 2).
6. `EnrollImage` (0x7d8): `+0x54` acquired, `+0x84` fid, `+0x8c` remaining.
7. Non-final frame: report progress and wait for the next touch.
8. Final frame: `EnrollSaveTemplate` (0x7d9), report progress, `PostEnroll`
   (0x7da), work mode idle, release the touch path, `EnrollFinish` (0x836) on
   failure paths, refresh the enrollment list.

**Authenticate (session start)**
1. `Authenticate` (0x7dc) with gid at `+0x30`, operation id at `+0x38`, and the
   auth scenario byte at `+0x40`.
2. `AuthenticateStart` (0x7dd) is sent before the touch: flag `1` at `+0x44`,
   panel temperature at `+0x48`, panel maximum brightness at `+0x58`
   (`/sys/kernel/oplus_display/max_brightness`).
3. Work mode = authenticate; touch path armed.

**Authenticate (touch)**
1. Wait for the panel `UI_READY` (1000 ms) unless the operation may reuse a
   latch that was configured before the touch. On local-HBM panels
   (`/sys/kernel/oplus_display/fp_type` bit 4 set) the prompt overlay configures
   the panel before the finger, so lockscreen, screensaver and in-app prompts
   reuse it. On global-HBM panels only lockscreen/screensaver reuse it.
   `UI_DISAPPEAR` drops a stale latch; screen-off/wake operations never reuse.
2. Up to three `Capture` (mode 3) rounds; retry on the TA's retry codes.
3. `GetFeature` (mode 3).
4. `AuthCompare` (0x7de): `+0x54` result, `+0x80` finger id, `+0x88` packed
   `hw_auth_token_t`.
5. Publish the result, work mode idle, release the touch path,
   `AuthenticateFinish` (0x7e0), release the GPIO reset.

Touch down/up stays inside the HAL: the vendor's service reports them with
`FingerprintNotify::notifyTouch`, but the AIDL v3 session callback carries no
pointer methods. Illumination is the framework's: SystemUI adds a UDFPS dim
layer, the composer maps it (and the pressed-icon layer) to the display's
`fingerprint_mask` / `hbm_enable` connector property, and the panel driver
turns local HBM on and off from those bits. The HAL never writes
`/sys/kernel/oplus_display/hbm`.

The result token is converted to the AIDL `HardwareAuthToken` by the session
(fingerprint type host ordered, other types byte swapped), and the HAL reports
`STRONG` strength. `halHandlesDisplayTouches` is true because the touch arrives
through the kernel driver; `halControlsIllumination` is false.

### Capture result -> acquired info

`FingerprintNotify::checkAcquiredInfo` maps the raw capture code:
`0x14b6`→good, `0x14b7/0x14b8/0x15e4`→image-dirty, `0x14b9/0x15e0/0x277c`→too-fast,
`0x14bc`→sensor-dirty, `0x15e1/0x15e2/0x15e3/0x15e6`→vendor codes, `0x1452`→error.

### Ultrasonic variants

`UltraSonicCore` is kept for the sm8750 devices whose TA reports
`persist.vendor.fingerprint.sensor_type=ultrasonic`. It skips UI_READY/HBM,
sends the authenticate start from the touch path, uses
`FP_IOC_LHBM_TEMPERATURE`-free temperature handling, and closes enrollment with
`PostEnroll`. `volkswagen` never selects it.

---

## 7. Configuration

`FingerprintConfig` reads `persist.vendor.fingerprint.sensor_type`,
`optical.sensorlocation`, `optical.iconsize` and `version`, plus the algorithm
component version derived from `/mnt/vendor/persist/fingerprint/`. At init it
sends the TA base config (`0x834`) and queries the TA config fields (`0x835`):
the log-buffer length, the HMAC-key gate, the brightness strategy, and the
sensor identity and geometry. The log buffer is disabled unless
`persist.vendor.fingerprint.talog` is enabled.

The geometry is authoritative from the TA (selectors `0x0a`–`0x11`) and is
published back to `persist.vendor.fingerprint.*` exactly as the vendor's
`FingerprintConfig::setIconType()` does. `sensor_type` from the TA selects the
core; empty or `optical` uses `OpticalCore`. `getSensorProps()` maps the values
to the AIDL enum and sets `supportsDetectInteraction` and
`halHandlesDisplayTouches`.

---

## 8. Building

`cc_binary`, `device_specific: true` (installs to `/odm/bin/hw`), with
`init_rc`. The VINTF manifest is the existing device manifest module
(`manifest_oplus_fingerprint_aidl_v3.xml`), since its content is identical. AOSP-only dependencies:
`android.hardware.biometrics.fingerprint-V3-ndk`,
`android.hardware.biometrics.common-V3-ndk`,
`android.hardware.keymaster-V4-ndk`, `libbase`, `libbinder_ndk`, `libcutils`,
`libdmabufheap`, `liblog`.

> **Integration:** the module name matches the `cc_prebuilt_binary` in
> `vendor/oneplus/sm8750-common/Android.bp`. The prebuilt and its VINTF/init
> copies are removed there, and the module is kept in `PRODUCT_PACKAGES`.

The build has **not** been compiled by the author.

---

## 9. Status

Implemented from the recovered protocol: the AIDL v3 surface, service
lifecycle, TA framing and all command ids/offsets above, TA config init,
calibration load, HMAC-key transfer, the optical LHBM enroll/authenticate
sequence (UI_READY gating and local/global HBM reuse rules), touch
coordination, the sm8750 driver ioctl/netlink ABI and the QSEECom transport.

Deliberately not ported, because none are needed for enroll or auth: the
proprietary service's DCS telemetry and statsd reporting, `HealthMonitor`,
`AutoSmoking`/factory test centre, `FpRus`/OLC, the CBGE self-calibration and
broken-check paths, and the touch AIDL `set_fp_active_flag` handshake. Their
command ids remain in `TaProtocol.h` for reference.

What remains unverifiable without hardware is the end-to-end behaviour of the
JIIOV algorithm inside the TEE. Every userspace command, offset and sequence is
evidence-based.

SPDX-License-Identifier: Apache-2.0
