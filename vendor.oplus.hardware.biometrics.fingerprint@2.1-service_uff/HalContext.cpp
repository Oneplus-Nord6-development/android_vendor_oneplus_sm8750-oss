/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "HalContext.h"

#include "Device.h"
#include "FpCa.h"
#include "FingerprintCommon.h"
#include "FingerprintConfig.h"
#include "FingerprintNotify.h"
#include "IFingerprintCore.h"
#include "Utils.h"

#include <android-base/logging.h>

namespace android {
namespace fingerprint {

HalContext::HalContext() = default;

HalContext::~HalContext() {
    deinit();
}

int HalContext::selectAndStartTa() {
    static const TaName kCandidates[] = {
            TaName::UffJv,
            TaName::UffGx,
            TaName::UffSpi,
            TaName::UffSilead,
            TaName::UffEgis,
            TaName::UffFpc,
            TaName::UffQcom,
    };

    mCa = std::unique_ptr<FpCa>(createCa("qsee"));
    if (mCa == nullptr) {
        LOG(ERROR) << "HalContext: failed to create CA backend";
        return -1;
    }

    for (TaName candidate : kCandidates) {
        const std::string_view ta = taNameToString(candidate);
        if (ta.empty()) {
            continue;
        }

        // Check if firmware exists on disk for this variant
        bool available = false;
        std::string foundPath;
        for (const char* path : kTaFirmwarePaths) {
            const std::string mdtPath = std::string(path) + "/" + std::string(ta) + ".mdt";
            if (Utils::isFileExist(mdtPath)) {
                available = true;
                foundPath = path;
                break;
            }
        }

        if (!available) {
            LOG(INFO) << "HalContext: TA variant " << ta
                      << " not available on disk, checking next variant";
            continue;
        }

        LOG(INFO) << "HalContext: attempting to load TA " << ta << " (found in " << foundPath << ")";
        if (mCa->startTa(candidate) == 0) {
            mTaName = candidate;
            LOG(INFO) << "HalContext: successfully loaded TA " << ta;
            return 0;
        }

        LOG(WARNING) << "HalContext: failed to load TA " << ta << ", trying next variant...";
        mCa->closeTa();
    }

    LOG(ERROR) << "HalContext: all available TA variants failed to load";
    return -1;
}

void HalContext::onDeviceEvent(const driver::FingerprintMessage& message) {
    switch (message.event) {
        case driver::kEventScreenOff:
            if (mCore != nullptr) {
                mCore->setScreenState(1);
            }
            break;
        case driver::kEventScreenOn:
            if (mCore != nullptr) {
                mCore->setScreenState(0);
            }
            break;
        case driver::kEventTpTouchdown:
            // The capture can block on TA commands and on UI_READY; keep it off
            // the reader so UI_READY, touch-up and screen events still flow.
            postTouchDown(PerfTrace::Source::Kernel);
            break;
        case driver::kEventTpTouchup:
            if (mCore != nullptr) {
                mCore->doTouchUpEvent();
            }
            break;
        case driver::kEventUiReady:
            if (mCommon != nullptr) {
                mCommon->postUiready();
            }
            break;
        case driver::kEventUiDisappear:
            // The overlay/HBM for the previous state is gone. Do not let a
            // screen-on operation consume that stale latch. Do not disable the
            // operation's reuse mode: an overlay transition can post
            // UI_DISAPPEAR before the new UI_READY.
            if (mCommon != nullptr) {
                mCommon->clearUiready();
            }
            break;
        default:
            break;
    }
}

void HalContext::startWorkThread() {
    if (mWorkThread.joinable()) {
        return;
    }
    {
        std::lock_guard<std::mutex> lock(mWorkMutex);
        mWorkRunning = true;
        mTouchPending = false;
        mWorkActive = false;
    }
    mWorkThread = std::thread(&HalContext::workThreadLoop, this);
}

void HalContext::stopWorkThread() {
    {
        std::lock_guard<std::mutex> lock(mWorkMutex);
        mWorkRunning = false;
    }
    mWorkCond.notify_all();
    if (mWorkThread.joinable()) {
        mWorkThread.join();
    }
    std::lock_guard<std::mutex> lock(mWorkMutex);
    mTouchPending = false;
    mWorkActive = false;
}

void HalContext::beginUireadyOperation(bool allowReuse, bool displayOn) {
    mUireadyReuseAllowed.store(allowReuse, std::memory_order_relaxed);
    mReuseUiready.store(allowReuse && displayOn, std::memory_order_relaxed);
}

void HalContext::updateUireadyDisplayState(bool displayOn) {
    if (!mUireadyReuseAllowed.load(std::memory_order_relaxed)) {
        mReuseUiready.store(false, std::memory_order_relaxed);
        return;
    }
    mReuseUiready.store(displayOn, std::memory_order_relaxed);
}

void HalContext::disableUireadyReuse() {
    mUireadyReuseAllowed.store(false, std::memory_order_relaxed);
    mReuseUiready.store(false, std::memory_order_relaxed);
}

void HalContext::postTouchDown(PerfTrace::Source source) {
    {
        std::lock_guard<std::mutex> lock(mWorkMutex);
        // Drop a second down while one is queued or running; the framework is
        // not ready for it and the vendor drops these too.
        if (!mWorkRunning || mTouchPending || mWorkActive) {
            mPerf.notePost(source, false);
            return;
        }
        // A screen-on authentication keeps the UI_READY posted when its
        // overlay and HBM were configured. Every other path drops the event:
        // a screen-off touch wakes the display itself and must wait for the
        // panel after that wake. UI_DISAPPEAR clears an older overlay's latch.
        if (mCommon != nullptr && !mReuseUiready.load(std::memory_order_relaxed)) {
            mCommon->resetUiready();
        }
        mPerf.begin(source);
        mPerf.notePost(source, true);
        mTouchPending = true;
    }
    mWorkCond.notify_one();
}

void HalContext::workThreadLoop() {
    for (;;) {
        {
            std::unique_lock<std::mutex> lock(mWorkMutex);
            mWorkCond.wait(lock, [this] { return !mWorkRunning || mTouchPending; });
            if (!mWorkRunning) {
                break;
            }
            mWorkActive = true;
        }
        mPerf.mark("worker");
        int result = 0;
        if (mCore != nullptr) {
            result = mCore->doTouchDownEvent();
        }
        mPerf.mark("core");
        mPerf.finish(result);
        {
            std::lock_guard<std::mutex> lock(mWorkMutex);
            mTouchPending = false;
            mWorkActive = false;
        }
        mWorkDoneCond.notify_all();
    }
}

void HalContext::waitForWorkIdle() {
    std::unique_lock<std::mutex> lock(mWorkMutex);
    // New session operations call this after setting the work mode: a touch
    // that was queued but has not started must not run for the next operation.
    // A touch already in flight is waited for.
    if (!mWorkActive) {
        mTouchPending = false;
    }
    mWorkDoneCond.wait(lock, [this] { return !mWorkActive; });
}

int HalContext::init() {
    if (mInitialized) {
        return 0;
    }

    mConfig = std::make_unique<FingerprintConfig>();
    mConfig->init();

    mCommon = std::make_unique<FingerprintCommon>();

    mDevice = std::make_unique<Device>();
    if (mDevice->open() != 0) {
        LOG(ERROR) << "HalContext: failed to open fingerprint device";
        deinit();
        return -1;
    }
    mDevice->controlPower(driver::PowerState::On);
    mDevice->reset();

    if (selectAndStartTa() != 0) {
        LOG(ERROR) << "HalContext: failed to start TA";
        deinit();
        return -1;
    }

    mConfig->taConfigInit(mCa.get());

    // The driver is switched to the netlink transport here; this is what
    // delivers touch and UI-ready events. Started unconditionally so a TA
    // config query failure cannot leave the HAL without input events.
    if (mDevice->startEventLoop(
                [this](const driver::FingerprintMessage& message) {
                    onDeviceEvent(message);
                }) != 0) {
        LOG(ERROR) << "HalContext: failed to start the fingerprint event reader";
        return -1;
    }

    mNotify = std::make_unique<FingerprintNotify>();
    mCore = std::unique_ptr<IFingerprintCore>(createFingerprintCore(this));
    if (mCore == nullptr) {
        LOG(ERROR) << "HalContext: cannot create core";
        return -1;
    }
    mCore->setNotify(mNotify.get());
    if (mCore->init() != 0) {
        LOG(ERROR) << "HalContext: core init failed";
        return -1;
    }

    // Started after the core is initialized; a
    // touch that arrives in this last instant is dropped by postTouchDown()
    // rather than dispatched without a core.
    startWorkThread();

    mInitialized = true;
    LOG(INFO) << "HalContext: initialised (TA=" << taNameToString(mTaName) << ")";
    return 0;
}

int HalContext::deinit() {
    if (mDevice != nullptr) {
        mDevice->controlTp(false);
        mDevice->stopEventLoop();
    }

    // Abort whatever the worker is running and wake it if it is waiting for the
    // UI, then wait for it to leave the core before tearing the rest down.
    if (mCore != nullptr) {
        mCore->setWorkMode(WorkMode::Idle);
        mCore->cancel();
    }
    if (mCommon != nullptr) {
        mCommon->cancelUiready();
    }
    disableUireadyReuse();
    stopWorkThread();

    if (mDevice != nullptr) {
        mDevice->close();
    }
    if (mCa != nullptr) {
        mCa->closeTa();
    }
    mCore.reset();
    mNotify.reset();
    mDevice.reset();
    mCommon.reset();
    mCa.reset();
    mConfig.reset();
    mInitialized = false;
    return 0;
}

}  // namespace fingerprint
}  // namespace android
