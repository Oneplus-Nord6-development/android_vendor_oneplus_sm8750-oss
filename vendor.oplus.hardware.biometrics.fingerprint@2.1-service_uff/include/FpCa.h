/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include "FpTypes.h"
#include "TaProtocol.h"

#include <cstdint>
#include <span>
#include <string>

namespace android {
namespace fingerprint {
constexpr const char* kTaFirmwarePaths[] = {
        "/odm/firmware",
        "/odm/vendor/firmware",
        "/vendor/firmware",
};

class FpCa {
  public:
    explicit FpCa(std::string_view name);
    virtual ~FpCa() = default;

    int startTa(TaName name);
    int closeTa();

    int sendCommand(std::span<uint8_t> buffer);

    virtual int sendHmacKeyToFpta() = 0;

    void setExtraLength(uint32_t length) { mExtraLength = length; }

    const std::string& name() const { return mName; }

  protected:
    virtual int doStartTa(TaName name) = 0;
    virtual int doCloseTa() = 0;
    virtual int doSendCommand(std::span<uint8_t> buffer) = 0;

    std::string mName;
    bool mStarted = false;
    uint32_t mExtraLength = 0;
};

[[nodiscard]] FpCa* createCa(std::string_view name);

}  // namespace fingerprint
}  // namespace android
