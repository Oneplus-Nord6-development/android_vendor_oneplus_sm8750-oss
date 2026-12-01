/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstdint>
#include <string>

namespace android {
namespace fingerprint {
class FingerprintConfig {
  public:
    FingerprintConfig() = default;

    int init();

    int taConfigInit(class FpCa* ca);

    int32_t sensorTypeEnum() const;

    int32_t sensorX() const;
    int32_t sensorY() const;
    int32_t sensorRadius() const;

    std::string version() const { return mVersion; }
    std::string sensorType() const { return mSensorType; }

    bool hmacKeyGate() const { return mHmacKeyGate; }

    std::string factoryAlgoVersion() const { return mFactoryAlgoVersion; }
    std::string baseInfo() const { return mBaseInfo; }

  private:
    int32_t mSensorX = 0;
    int32_t mSensorY = 0;
    int32_t mSensorRadius = 0;

    std::string mVersion;
    std::string mSensorType;

    bool mHmacKeyGate = false;

    std::string mFactoryAlgoVersion;
    std::string mBaseInfo;
};

}  // namespace fingerprint
}  // namespace android
