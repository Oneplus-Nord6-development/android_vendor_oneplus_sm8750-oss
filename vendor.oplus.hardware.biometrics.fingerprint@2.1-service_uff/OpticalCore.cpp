/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "OpticalCore.h"

#include "Device.h"
#include "FingerprintCommon.h"
#include "FpCa.h"
#include "FingerprintConfig.h"
#include "FingerprintNotify.h"
#include "HalContext.h"
#include "UltraSonicCore.h"
#include "Utils.h"

#include <android-base/logging.h>

#include <array>
#include <chrono>
#include <vector>

namespace android {
namespace fingerprint {
namespace {
constexpr int kAuthUireadyTimeoutMs = 1000;
constexpr int kEnrollUireadyTimeoutMs = 500;
constexpr int kMaxCaptureRetries = 3;
constexpr int64_t kAuthPrearmMaxAgeNs = 10'000'000'000;

uint64_t elapsedUs(std::chrono::steady_clock::time_point start) {
    return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::steady_clock::now() - start)
                    .count());
}
}  // namespace

OpticalCore::OpticalCore(HalContext* context) : IFingerprintCore(context) {}

int OpticalCore::init() {
    return IFingerprintCore::init();
}

int OpticalCore::enroll(const std::array<uint8_t, kHwAuthTokenSize>& token, uint32_t groupId,
                        uint32_t timeoutMs) {
    if (mContext == nullptr || mContext->device() == nullptr) {
        return -1;
    }
    if (mContext->ca()->sendHmacKeyToFpta() != 0) {
        LOG(WARNING) << "OpticalCore: HMAC key transfer failed";
    }
    mContext->device()->cleanTouchStatus();
    return IFingerprintCore::enroll(token, groupId, timeoutMs);
}

void OpticalCore::refreshTemperature() {
    if (mContext->device()->lhbmTemperature(&mTemperature) != 0) {
        mTemperature = 1000;
        return;
    }
    if (mTemperature < -29 || mTemperature > 99) {
        mTemperature = 1000;
    }
}

int OpticalCore::abortEnroll(int ret) {
    reportError(isCancelled() ? FingerprintMsg::kErrorCanceled
                              : FingerprintMsg::kErrorUnableToProcess);
    enrollFinish();
    cancel();
    return ret;
}

int OpticalCore::abortAuth(int ret) {
    reportError(isCancelled() ? FingerprintMsg::kErrorCanceled
                              : FingerprintMsg::kErrorUnableToProcess);
    authenticateFinish();
    return ret;
}

int OpticalCore::enrollDown() {
    if (mContext == nullptr || mContext->device() == nullptr) {
        return -1;
    }
    mContext->device()->setGpioResetValue(1);
    mContext->perf().mark("enroll_enter");

    refreshTemperature();
    const int temperatureRet = setEnrollTemperature(mTemperature);
    if (temperatureRet != 0) {
        mContext->perf().mark("abort");
        return abortEnroll(temperatureRet);
    }
    mContext->perf().mark("enroll_down");

    if (mContext->common() != nullptr) {
        const int uireadyRet = mContext->common()->waitUiready(kEnrollUireadyTimeoutMs);
        if (uireadyRet != 0 || isCancelled()) {
            mContext->perf().mark("abort");
            return abortEnroll(-1);
        }
    }
    mContext->perf().mark("ui_wait");

    CaptureResult capture = {};
    int ret = captureImg(WorkMode::Enroll, 0, &capture);
    if (ret != 0) {
        mContext->perf().mark("abort");
        return abortEnroll(ret);
    }
    mContext->perf().mark("capture");

    int32_t feature = 0;
    const int featureRet = getFeature(WorkMode::Enroll, 0, &feature);
    if (featureRet != 0) {
        mContext->perf().mark("abort");
        return abortEnroll(featureRet);
    }
    mContext->perf().mark("feature");

    int32_t acquired = 0;
    uint32_t fid = 0;
    int32_t remaining = 0;
    ret = enrollImage(&acquired, &fid, &remaining);
    if (ret != 0) {
        mContext->perf().mark("abort");
        return abortEnroll(ret);
    }
    mContext->perf().mark("enroll_image");

    if (remaining <= 0) {
        const int saveRet = enrollSaveTemplate();
        if (saveRet != 0) {
            LOG(ERROR) << "OpticalCore: cannot save the enroll template: " << saveRet;
            mContext->perf().mark("abort");
            return abortEnroll(saveRet);
        }
        mContext->perf().mark("save");
    }

    if (mNotify != nullptr) {
        mNotify->checkAcquiredInfo(acquired);
        mNotify->notifyEnrollResult(fid, mGroupId, remaining);
    }
    mContext->perf().mark("notify");

    if (remaining <= 0) {
        std::vector<uint32_t> fingerIds;
        const int enumerateRet = enumerate(&fingerIds);
        if (enumerateRet != 0) {
            LOG(ERROR) << "OpticalCore: enumeration after enroll failed: " << enumerateRet;
        } else {
            LOG(INFO) << "OpticalCore: enrollments after save: " << fingerIds.size();
        }
    }
    mContext->perf().mark("enumerate");

    return 0;
}

int OpticalCore::prepareAuthenticate() {
    if (mContext == nullptr || mContext->device() == nullptr) {
        return -1;
    }
    mAuthPrepared = false;
    const auto prearmStart = std::chrono::steady_clock::now();
    refreshTemperature();
    int32_t result = 0;
    const int ret = IFingerprintCore::authenticateStart(&result);
    if (ret == 0) {
        mAuthPreparedAtNs = static_cast<int64_t>(
                std::chrono::steady_clock::now().time_since_epoch().count());
        mAuthPrepared = true;
    }
    mContext->perf().recordSetup("prearm", elapsedUs(prearmStart));
    return ret;
}

int OpticalCore::authenticateStart() {
    refreshTemperature();
    int32_t result = 0;
    return IFingerprintCore::authenticateStart(&result);
}

int OpticalCore::authenticateDown() {
    if (mContext == nullptr || mContext->device() == nullptr) {
        return -1;
    }
    mContext->device()->setGpioResetValue(1);
    mContext->perf().mark("auth_enter");

    bool prepared = mAuthPrepared.exchange(false);
    if (prepared) {
        const int64_t now = static_cast<int64_t>(
                std::chrono::steady_clock::now().time_since_epoch().count());
        prepared = now - mAuthPreparedAtNs.load() <= kAuthPrearmMaxAgeNs;
    }
    const int startRet = prepared ? 0 : authenticateStart();
    if (startRet != 0) {
        mContext->perf().mark("abort");
        return abortAuth(startRet);
    }
    mContext->perf().mark("auth_start");

    if (mContext->common() != nullptr) {
        const int uireadyRet = mContext->common()->waitUiready(kAuthUireadyTimeoutMs);
        if (isCancelled()) {
            mContext->perf().mark("abort");
            return abortAuth(-1);
        }
        if (uireadyRet != 0) {
            mContext->perf().mark("abort");
            return 0;
        }
    }
    mContext->perf().mark("ui_wait");

    int ret = 0;
    for (int attempt = 0; attempt < kMaxCaptureRetries; ++attempt) {
        CaptureResult capture = {};
        ret = captureImg(WorkMode::Authenticate, static_cast<uint32_t>(attempt), &capture);
        if (ret != 0) {
            break;
        }
        if (capture.resultType == static_cast<int32_t>(TaResult::NeedRetry) ||
            capture.resultType == static_cast<int32_t>(TaResult::NeedRetry2)) {
            continue;
        }
        break;
    }
    if (ret != 0) {
        mContext->perf().mark("abort");
        return abortAuth(ret);
    }
    mContext->perf().mark("capture");

    int32_t feature = 0;
    const int featureRet = getFeature(WorkMode::Authenticate, 0, &feature);
    if (featureRet != 0) {
        mContext->perf().mark("abort");
        return abortAuth(featureRet);
    }
    mContext->perf().mark("feature");

    int32_t fingerId = 0;
    int32_t result = 0;
    std::array<uint8_t, kHwAuthTokenSize> token = {};
    ret = authenticateCompare(0, &fingerId, &result, &token);
    if (ret != 0) {
        reportError(isCancelled() ? FingerprintMsg::kErrorCanceled
                                  : FingerprintMsg::kErrorUnableToProcess);
    }
    mContext->perf().mark("compare");

    if (mNotify != nullptr) {
        if (fingerId > 0) {
            mNotify->notifyAuthResult(static_cast<uint32_t>(fingerId), mGroupId, token);
        } else {
            mNotify->checkAcquiredInfo(result);
            mNotify->notifyAuthResult(0, mGroupId, token);
        }
    }
    if (fingerId > 0) {
        setWorkMode(WorkMode::Idle);
    }
    mContext->perf().mark("result");

    authenticateFinish();
    mContext->perf().mark("finish");

    return ret;
}

IFingerprintCore* createFingerprintCore(HalContext* context) {
    const FingerprintConfig* config = context != nullptr ? context->config() : nullptr;
    if (config != nullptr && config->sensorType() == "ultrasonic") {
        return new UltraSonicCore(context);
    }
    return new OpticalCore(context);
}

}  // namespace fingerprint
}  // namespace android
