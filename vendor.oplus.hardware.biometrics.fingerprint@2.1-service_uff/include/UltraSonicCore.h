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
class UltraSonicCore : public IFingerprintCore {
  public:
    explicit UltraSonicCore(HalContext* context);

    int init() override;
    int enroll(const std::array<uint8_t, kHwAuthTokenSize>& token, uint32_t groupId,
               uint32_t timeoutMs) override;
    int authenticate(uint64_t operationId, uint32_t groupId) override;
    int enrollDown() override;
    int authenticateDown() override;
    int cancel() override;
    int setWorkMode(WorkMode mode) override;

  private:
    int authenticateStart();
    int abortEnroll(int ret);
    int abortAuth(int ret);
    void releaseTouch();

    std::atomic<bool> mEnrollSaved{false};
};

}  // namespace fingerprint
}  // namespace android
