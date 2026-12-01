/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include "FpTypes.h"

#include <array>
#include <cstdint>
#include <functional>
#include <utility>

namespace android {
namespace fingerprint {
struct FingerprintMsg {
    static constexpr int32_t kTypeAcquired = 1;
    static constexpr int32_t kTypeEnroll = 3;
    static constexpr int32_t kTypeRemoved = 4;
    static constexpr int32_t kTypeAuthenticated = 5;
    static constexpr int32_t kTypeInteractionDetected = 15;
    static constexpr int32_t kTypeError = -1;

    static constexpr int32_t kErrorUnableToProcess = 2;
    static constexpr int32_t kErrorCanceled = 5;

    int32_t type = 0;
    uint32_t gid = 0;
    uint32_t fid = 0;
    int32_t acquired = 0;  // acquired-info / error code
    int32_t remaining = 0;
    std::array<uint8_t, kHwAuthTokenSize> token = {};
};

class FingerprintNotify {
  public:
    using Callback = std::function<void(const FingerprintMsg&)>;

    FingerprintNotify() = default;

    void setNotify(Callback callback) { mCallback = std::move(callback); }

    void notifyEnrollResult(uint32_t fid, uint32_t gid, int32_t remaining);
    void notifyAuthResult(uint32_t fid, uint32_t gid,
                          const std::array<uint8_t, kHwAuthTokenSize>& token);
    void notifyInteractionDetected();
    void notifyRemove(uint32_t gid, uint32_t fid, uint32_t remaining);

    void notifyError(int32_t error);

    void checkAcquiredInfo(int32_t code);

  private:
    void notifyAcquiredInfo(int32_t info);
    void emit(const FingerprintMsg& message);

    Callback mCallback;
};

}  // namespace fingerprint
}  // namespace android
