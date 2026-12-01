/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include "FpTypes.h"
#include "TaProtocol.h"

#include <atomic>
#include <array>
#include <cstdint>
#include <mutex>
#include <span>
#include <vector>

namespace android {
namespace fingerprint {
class HalContext;
class FingerprintNotify;

class IFingerprintCore {
  public:
    struct CaptureResult {
        int32_t resultType = 0;
        int32_t resultValue = 0;
        bool ignoreTooFast = false;
        bool needTransmitTouchUp = false;
    };

    explicit IFingerprintCore(HalContext* context);
    virtual ~IFingerprintCore();

    IFingerprintCore(const IFingerprintCore&) = delete;
    IFingerprintCore& operator=(const IFingerprintCore&) = delete;

    void setNotify(FingerprintNotify* notify) { mNotify = notify; }

    virtual int init();

    int setActiveGroup(uint32_t groupId, const char* path);
    int preEnroll();
    virtual int enroll(const std::array<uint8_t, kHwAuthTokenSize>& token, uint32_t groupId,
                       uint32_t timeoutMs = 10000);
    int setEnrollTemperature(int32_t temperature);
    int enrollImage(int32_t* acquiredInfo, uint32_t* fid, int32_t* remaining,
                    bool notifyAcquired = true);
    int enrollSaveTemplate();
    int enrollFinish();
    int postEnroll();
    int updateSlideEnrollTemplate();
    int authenticateStudySplit(uint32_t fingerId);
    int getAuthenticatorId(uint64_t* authenticatorId);
    int getFeature(WorkMode mode, uint32_t arg, int32_t* result);
    int captureImg(WorkMode mode, uint32_t retryIndex, CaptureResult* result);
    int transTouchUpStatusAndFinish(int32_t* retry);
    virtual int authenticate(uint64_t operationId, uint32_t groupId);
    virtual int prepareAuthenticate();
    int authenticateStart(int32_t* result);
    int authenticateCompare(uint32_t authType, int32_t* fingerId, int32_t* result,
                            std::array<uint8_t, kHwAuthTokenSize>* token = nullptr);
    int authenticateStudy(uint32_t fingerId);
    int authenticateFinish();
    int enumerate(std::vector<uint32_t>* fingerIds);
    int remove(uint32_t groupId, uint32_t fingerId);
    int removeSingleFinger(uint32_t groupId, uint32_t fingerId, uint32_t remaining);
    virtual int setWorkMode(WorkMode mode);
    WorkMode getWorkMode() const { return mWorkMode; }

    int getScreenState() const { return mScreenState; }
    void setScreenState(int state) {
        mScreenState = state;
        mAuthScreenStatus = state;
    }
    void setAuthScreenStatus(int status) { mAuthScreenStatus = status; }
    int getAuthScreenStatus() const { return mAuthScreenStatus; }

    virtual int enrollDown() = 0;
    virtual int authenticateDown() = 0;
    virtual int doTouchDownEvent();
    virtual int doTouchUpEvent();

    virtual int cancel();

  protected:
    int sendTa(std::span<uint8_t> buffer);
    std::span<uint8_t> makeRequest(TaCmd cmd, size_t size,
                                   uint32_t module = kModuleFingerprint);
    int writeCalibrationData(const std::vector<uint8_t>& data);
    void reportError(int32_t error);
    bool isCancelled() const { return mCancelled; }

    HalContext* mContext = nullptr;
    FingerprintNotify* mNotify = nullptr;
    std::atomic<WorkMode> mWorkMode{WorkMode::Idle};
    uint64_t mOperationId = 0;
    uint32_t mGroupId = 0;
    int32_t mTemperature = 1000;
    int mScreenState = 0;
    int mAuthScreenStatus = 0;
    std::atomic<bool> mCancelled = false;
    std::mutex mMutex;
};

[[nodiscard]] IFingerprintCore* createFingerprintCore(HalContext* context);

}  // namespace fingerprint
}  // namespace android
