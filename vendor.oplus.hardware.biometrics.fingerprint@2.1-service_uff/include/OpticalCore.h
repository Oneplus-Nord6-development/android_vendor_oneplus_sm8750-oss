/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include "IFingerprintCore.h"

#include <atomic>
#include <cstdint>

namespace android {
namespace fingerprint {
class OpticalCore : public IFingerprintCore {
  public:
    explicit OpticalCore(HalContext* context);

    int init() override;
    int enroll(const std::array<uint8_t, kHwAuthTokenSize>& token, uint32_t groupId,
               uint32_t timeoutMs) override;
    int enrollDown() override;
    int prepareAuthenticate() override;
    int authenticateDown() override;

  private:
    int authenticateStart();
    void refreshTemperature();
    int abortEnroll(int ret);
    int abortAuth(int ret);

    std::atomic<bool> mAuthPrepared{false};
    std::atomic<int64_t> mAuthPreparedAtNs{0};
};

}  // namespace fingerprint
}  // namespace android
