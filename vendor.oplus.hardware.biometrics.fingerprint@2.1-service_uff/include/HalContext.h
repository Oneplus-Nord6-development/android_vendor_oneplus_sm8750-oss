/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include "FingerprintDriverAbi.h"
#include "FpTypes.h"
#include "PerfTrace.h"

#include <atomic>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <thread>

namespace android {
namespace fingerprint {
class Device;
class FpCa;
class FingerprintCommon;
class FingerprintConfig;
class FingerprintNotify;
class IFingerprintCore;

class HalContext {
  public:
    HalContext();
    ~HalContext();

    HalContext(const HalContext&) = delete;
    HalContext& operator=(const HalContext&) = delete;

    int init();
    int deinit();

    void waitForWorkIdle();

    void postTouchDown(PerfTrace::Source source);

    void beginUireadyOperation(bool allowReuse, bool displayOn);
    void updateUireadyDisplayState(bool displayOn);
    void disableUireadyReuse();

    FpCa* ca() const { return mCa.get(); }
    Device* device() const { return mDevice.get(); }
    FingerprintCommon* common() const { return mCommon.get(); }
    FingerprintConfig* config() const { return mConfig.get(); }
    FingerprintNotify* notify() const { return mNotify.get(); }
    IFingerprintCore* core() const { return mCore.get(); }
    PerfTrace& perf() { return mPerf; }

    TaName selectedTa() const { return mTaName; }
    bool isInitialized() const { return mInitialized; }

  private:
    int selectAndStartTa();
    void onDeviceEvent(const driver::FingerprintMessage& message);

    void startWorkThread();
    void stopWorkThread();
    void setUclampMin(uint32_t value);
    void workThreadLoop();

    std::unique_ptr<FpCa> mCa;
    std::unique_ptr<Device> mDevice;
    std::unique_ptr<FingerprintCommon> mCommon;
    std::unique_ptr<FingerprintConfig> mConfig;
    std::unique_ptr<FingerprintNotify> mNotify;
    std::unique_ptr<IFingerprintCore> mCore;
    PerfTrace mPerf;

    std::atomic<bool> mUireadyReuseAllowed{false};
    std::atomic<bool> mReuseUiready{false};

    TaName mTaName = TaName::UffGx;
    bool mInitialized = false;

    std::thread mWorkThread;
    std::mutex mWorkMutex;
    std::condition_variable mWorkCond;
    std::condition_variable mWorkDoneCond;
    bool mWorkRunning = false;
    bool mTouchPending = false;
    bool mWorkActive = false;
};

}  // namespace fingerprint
}  // namespace android
