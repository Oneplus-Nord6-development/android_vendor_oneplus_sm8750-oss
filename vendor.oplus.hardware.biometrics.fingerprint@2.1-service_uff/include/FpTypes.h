/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace android {
namespace fingerprint {
constexpr size_t kHwAuthTokenSize = 69;

enum class TaName : int32_t {
    UffSpi = 0,     // "uff_spi"
    UffGx = 1,      // "uff_gx"
    UffJv = 2,      // "uff_jv"
    UffJvAlt = 3,   // "uff_jv"
    UffSilead = 4,  // "uff_silead"
    UffEgis = 5,    // "uff_egis"
    UffSilead2 = 6, // "uff_silead"
    UffGxAlt = 7,   // "uff_gx"
    UffFpc = 8,     // "uff_fpc"
    UffEgis2 = 9,   // "uff_egis"
    UffJv2 = 10,    // "uff_jv"
    UffJv3 = 11,    // "uff_jv"
    UffJv4 = 12,    // "uff_jv"
    UffQcom = 13,   // "uff_qcom"
    UffGx2 = 14,    // "uff_gx"
    UffJv5 = 15,    // "uff_jv"
    Max = 16,
};

std::string_view taNameToString(TaName name);

std::string_view taAltNameToString(TaName name);

enum class WorkMode : int32_t {
    Idle = 0,
    Enroll = 2,
    Authenticate = 3,
    Detect = 17,
};

}  // namespace fingerprint
}  // namespace android
