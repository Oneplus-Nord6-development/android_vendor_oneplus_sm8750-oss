/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include "FingerprintDriverAbi.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <thread>

namespace android {
namespace fingerprint {
class Device {
  public:
    using EventCallback = std::function<void(const driver::FingerprintMessage&)>;

    Device() = default;
    ~Device();

    Device(const Device&) = delete;
    Device& operator=(const Device&) = delete;

    [[nodiscard]] int open();
    int close();

    int reset();
    int controlPower(driver::PowerState state);
    int stopWaitFingerprintEvent();
    int disable();
    int setGpioResetValue(uint32_t value);
    int lhbmTemperature(int* value);
    int battTemperature(int* value);
    int frameTemperature(int* value);

    int controlTp(bool enable);
    int setFpActiveFlag(bool active);

    int setIrqEnabled(bool enable);
    int setIntr3Enabled(bool enable);

    int setTpEnabled(bool enable);
    int setTpReportEnabled(bool enable);
    int cleanTouchStatus();
    int holdWakeLock(bool hold);

    int startEventLoop(EventCallback callback);
    void stopEventLoop();

  private:
    int ioctlSimple(unsigned long request, void* arg = nullptr);
    int writeTouchNode(int32_t node, bool enable);
    int openTpNodeLocked();
    bool isHalTpNode() const;
    int writeTpModeLocked();
    void eventThreadLoop(int32_t transport);
    void runNetlinkLoop();
    void runInterruptLoop();
    void dispatchEvent(const driver::FingerprintMessage& message);

    int mFd = -1;
    int mWakeFd = -1;
    int mTpFd = -1;
    const char* mTpPath = nullptr;
    std::mutex mTpMutex;
    bool mTpEnabled = false;
    bool mTpReportEnabled = false;
    bool mTpStateKnown = false;
    std::atomic<bool> mRunning = false;
    std::thread mEventThread;
    EventCallback mCallback;
};

}  // namespace fingerprint
}  // namespace android
