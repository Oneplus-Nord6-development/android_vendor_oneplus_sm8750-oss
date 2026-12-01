/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>

namespace android {
namespace fingerprint {
class FingerprintCommon {
  public:
    FingerprintCommon() = default;

    int waitUiready(int timeoutMs = 500, int64_t* postedAgeUs = nullptr);

    void postUiready();

    void resetUiready();

    void clearUiready();

    void clearUireadyCancellation();

    void cancelUiready();

  private:
    std::mutex mMutex;
    std::condition_variable mCond;
    std::chrono::steady_clock::time_point mUireadyAt;
    bool mUireadyPosted = false;
    bool mUireadyCancelled = false;
};

}  // namespace fingerprint
}  // namespace android
