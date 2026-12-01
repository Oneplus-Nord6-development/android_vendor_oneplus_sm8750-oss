/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstddef>
#include <cstdint>

namespace android {
namespace fingerprint {
constexpr uint32_t kModuleFingerprint = 2;
constexpr uint32_t kModuleCalibrate = 5;

constexpr size_t kMaxTaCommandSize = 0x240;

enum class TaCmd : uint32_t {
    Init = 0x7d0,                    // 2000  calibration state / algo version
    SetActiveGroup = 0x7d2,          // 2002
    GetFeature = 0x7d3,              // 2003
    Capture = 0x7d4,                 // 2004
    PreEnroll = 0x7d5,               // 2005
    Enroll = 0x7d6,                  // 2006  opens the enroll session, carries the auth token
    EnrollTemperature = 0x7d7,       // 2007  panel temperature hint for the capture
    EnrollImage = 0x7d8,             // 2008
    EnrollSaveTemplate = 0x7d9,      // 2009
    PostEnroll = 0x7da,              // 2010  closes / finalizes the enroll session
    GetAuthenticatorId = 0x7db,      // 2011
    Authenticate = 0x7dc,            // 2012  opens the authenticate session
    AuthenticateStart = 0x7dd,       // 2013
    AuthCompare = 0x7de,             // 2014
    AuthStudy = 0x7df,               // 2015
    AuthFinish = 0x7e0,              // 2016
    RemoveFinger = 0x7e1,            // 2017
    Enumerate = 0x7e2,               // 2018
    Cancel = 0x7e3,                  // 2019  aborts the operation in the TA
    HmacKey = 0x7e4,                 // 2020
    TouchUpStatus = 0x8a1,           // 2209  finger-lift status for a running capture
    AuthenticateStudySplit = 0x800,  // 2048
    UpdateSlideEnrollTemplate = 0x801,
    SetBaseConfig = 0x834,           // 2100
    GetConfigField = 0x835,          // 2101
    EnrollFinish = 0x836,            // 2102
    SetTaLogLevel = 0x83e,           // 2110
    TouchStatus = 0x89e,
    UltrasonicCbge = 0x89d,
    UltrasonicIrq = 0x89f,
    UltrasonicUnderWater = 0x8fc,
    UltrasonicNormal = 0x8fd,
    SlideStart = 0x8fe,
    SlideStop = 0x8ff,
    Dispatch = 0x900,
    CalibrateWrite = 0x15,           // write calibration blob (module 5)
};

enum class TaResult : int32_t {
    NeedRetry = 0x13ed,
    NeedRetry2 = 0x13ec,
};

constexpr int32_t kTaSendFailed = 0x277e;

enum class TaConfigField : uint32_t {
    FpId = 0x0a,
    IconSize = 0x0b,
    IconLocation = 0x0c,
    IconNumber = 0x0d,
    SensorLocation = 0x0e,
    SensorRotation = 0x0f,
    SensorType = 0x10,
    CircleNumber = 0x11,
    TaLogBufLen = 0x31,
    HmacKeyGate = 0x66,
    BrightnessStrategy = 0x3f9,
};

}  // namespace fingerprint
}  // namespace android
