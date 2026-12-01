/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstdint>

namespace android {
namespace fingerprint {
namespace driver {
constexpr unsigned long kIocMagic = 'O';

constexpr unsigned long kIocDisable = (kIocMagic << 8) | 1;
constexpr unsigned long kIocReset = (kIocMagic << 8) | 2;
constexpr unsigned long kIocEnableIrq = (kIocMagic << 8) | 3;
constexpr unsigned long kIocDisableIrq = (kIocMagic << 8) | 4;
constexpr unsigned long kIocEnablePower = (kIocMagic << 8) | 7;
constexpr unsigned long kIocDisablePower = (kIocMagic << 8) | 8;
constexpr unsigned long kIocWakeLockHold = (kIocMagic << 8) | 0x12;
constexpr unsigned long kIocWakeLockRelease = (kIocMagic << 8) | 0x13;
constexpr unsigned long kIocCleanTouchStatus = (kIocMagic << 8) | 0x14;
constexpr unsigned long kIocStopWaitFingerprint = (kIocMagic << 8) | 0x17;
constexpr unsigned long kIocResetGpioCtlLow = (kIocMagic << 8) | 25;
constexpr unsigned long kIocResetGpioCtlHigh = (kIocMagic << 8) | 26;
constexpr unsigned long kIocNetlinkInit = (kIocMagic << 8) | 29;
constexpr unsigned long kIocReadNetlinkValue = (kIocMagic << 8) | 30;
constexpr unsigned long kIocLhbmTemperature = (kIocMagic << 8) | 31;
constexpr unsigned long kIocBattTemperature = (kIocMagic << 8) | 32;
constexpr unsigned long kIocFrameTemperature = (kIocMagic << 8) | 33;
constexpr int32_t kBattInvalidTemperature = -100;
constexpr int32_t kFrameInvalidTemperature = -100;
constexpr unsigned long kIocEnableIntr3 = (kIocMagic << 8) | 0x22;
constexpr unsigned long kIocDisableIntr3 = (kIocMagic << 8) | 0x23;

enum class PowerState : int32_t {
    Off = 0,
    On = 1,
};

constexpr int kEventScreenOff = 2;
constexpr int kEventScreenOn = 3;
constexpr int kEventTpTouchdown = 4;
constexpr int kEventTpTouchup = 5;
constexpr int kEventUiReady = 6;
constexpr int kEventUiDisappear = 7;

constexpr int32_t kTransportNetlink = 1;
constexpr int32_t kTransportInterrupt = 2;
constexpr int kNetlinkProtocol = 25;

constexpr int kMaxMessageSize = 128;

struct FingerprintMessage {
    int32_t module;
    int32_t event;
    int32_t inSize;
    char inBuf[kMaxMessageSize];
    int32_t outSize;
    char outBuf[kMaxMessageSize];
};

}  // namespace driver
}  // namespace fingerprint
}  // namespace android
