/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "UltraSonicCore.h"

#include "ByteBuffer.h"
#include "Device.h"
#include "FpCa.h"
#include "FingerprintConfig.h"
#include "FingerprintNotify.h"
#include "HalContext.h"
#include "Utils.h"

#include <android-base/logging.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <vector>

namespace android {
namespace fingerprint {
namespace {
constexpr int kTaEnrollTimeout = 0x10c;
constexpr int kTaBadTokenFirst = 0x69;
constexpr int kTaBadTokenLast = 0x6c;
constexpr int kAuthAttempts = 3;
}  // namespace

UltraSonicCore::UltraSonicCore(HalContext* context) : IFingerprintCore(context) {}

int UltraSonicCore::init() {
    return IFingerprintCore::init();
}

int UltraSonicCore::setWorkMode(WorkMode mode) {
    if (mode != WorkMode::Idle) {
        mCancelled = false;
    }
    mWorkMode = mode;
    return 0;
}

void UltraSonicCore::releaseTouch() {
    if (mContext != nullptr && mContext->device() != nullptr) {
        mContext->device()->controlTp(false);
    }
}

int UltraSonicCore::abortEnroll(int ret) {
    reportError(isCancelled() ? FingerprintMsg::kErrorCanceled
                              : FingerprintMsg::kErrorUnableToProcess);
    enrollFinish();
    cancel();
    releaseTouch();
    return ret;
}

int UltraSonicCore::abortAuth(int ret) {
    reportError(isCancelled() ? FingerprintMsg::kErrorCanceled
                              : FingerprintMsg::kErrorUnableToProcess);
    authenticateFinish();
    releaseTouch();
    return ret;
}

int UltraSonicCore::enroll(const std::array<uint8_t, kHwAuthTokenSize>& token, uint32_t groupId,
                           uint32_t timeoutMs) {
    if (mContext == nullptr || mContext->device() == nullptr) {
        return -1;
    }
    if (IFingerprintCore::enroll(token, groupId) != 0) {
        return -1;
    }
    if (mContext->ca()->sendHmacKeyToFpta() != 0) {
        LOG(WARNING) << "UltraSonicCore: HMAC key transfer failed";
    }
    mContext->device()->controlTp(true);
    mContext->device()->cleanTouchStatus();

    auto request = makeRequest(TaCmd::Enroll, 0xc8);
    writeU32(request, 0x30, groupId);
    memcpy(request.data() + 0x35, token.data(), token.size());
    writeU32(request, 0x7c, timeoutMs);
    const int ret = sendTa(request);
    if (readI32(request, 0xa0) == kTaEnrollTimeout) {
        reportError(FingerprintMsg::kErrorUnableToProcess);
        setWorkMode(WorkMode::Idle);
        cancel();
        releaseTouch();
        return -1;
    }
    if (ret >= kTaBadTokenFirst && ret <= kTaBadTokenLast) {
        LOG(ERROR) << "UltraSonicCore: invalid auth token: " << ret;
        reportError(FingerprintMsg::kErrorUnableToProcess);
        return 0;
    }
    return 0;
}

int UltraSonicCore::authenticate(uint64_t operationId, uint32_t groupId) {
    if (mContext == nullptr || mContext->device() == nullptr) {
        return -1;
    }
    setWorkMode(WorkMode::Authenticate);
    auto request = makeRequest(TaCmd::Authenticate, 0x88);
    writeU32(request, 0x30, groupId);
    memcpy(request.data() + 0x38, &operationId, sizeof(operationId));
    writeU32(request, 0x40, static_cast<uint32_t>(mScreenState));
    if (sendTa(request) != 0) {
        return -1;
    }
    mContext->device()->cleanTouchStatus();
    mContext->device()->controlTp(true);
    return 0;
}

int UltraSonicCore::authenticateStart() {
    auto request = makeRequest(TaCmd::AuthenticateStart, 0xa0);
    writeU32(request, 0x44, 1);
    return sendTa(request);
}

int UltraSonicCore::enrollDown() {
    if (mContext == nullptr || mContext->device() == nullptr) {
        return -1;
    }
    mContext->device()->setGpioResetValue(1);

    int temperature = 1000;
    if (mContext->device()->lhbmTemperature(&temperature) != 0 || temperature < -29 ||
        temperature > 99) {
        temperature = 1000;
    }
    {
        auto request = makeRequest(TaCmd::EnrollTemperature, 0x90);
        writeU32(request, 0x44, static_cast<uint32_t>(temperature));
        if (sendTa(request) != 0) {
            return abortEnroll(-1);
        }
    }

    if (isCancelled()) {
        return abortEnroll(-1);
    }

    CaptureResult capture = {};
    int ret = captureImg(WorkMode::Enroll, 0, &capture);
    if (ret != 0) {
        return abortEnroll(ret);
    }

    int32_t feature = 0;
    if (getFeature(WorkMode::Enroll, 0, &feature) != 0) {
        return abortEnroll(-1);
    }

    if (isCancelled()) {
        return abortEnroll(-1);
    }

    int32_t acquired = 0;
    uint32_t fid = 0;
    int32_t remaining = 0;
    ret = enrollImage(&acquired, &fid, &remaining, false);
    if (ret != 0) {
        return abortEnroll(ret);
    }

    if (mNotify != nullptr) {
        mNotify->checkAcquiredInfo(acquired);
    }

    if (remaining > 0) {
        if (mNotify != nullptr) {
            mNotify->notifyEnrollResult(fid, mGroupId, remaining);
        }
        return 0;
    }

    ret = enrollSaveTemplate();
    if (ret != 0) {
        return abortEnroll(ret);
    }
    if (mNotify != nullptr) {
        mNotify->notifyEnrollResult(fid, mGroupId, remaining);
    }
    postEnroll();
    setWorkMode(WorkMode::Idle);
    releaseTouch();
    enrollFinish();

    std::vector<uint32_t> fingerIds;
    if (enumerate(&fingerIds) != 0) {
        LOG(WARNING) << "UltraSonicCore: enumeration after enroll failed";
    }
    mContext->device()->setGpioResetValue(0);
    return 0;
}

int UltraSonicCore::authenticateDown() {
    if (mContext == nullptr || mContext->device() == nullptr) {
        return -1;
    }
    mContext->device()->setGpioResetValue(1);

    if (authenticateStart() != 0) {
        return abortAuth(-1);
    }

    int ret = 0;
    for (int attempt = 0; attempt < kAuthAttempts; ++attempt) {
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
        return abortAuth(ret);
    }

    int32_t feature = 0;
    if (getFeature(WorkMode::Authenticate, 0, &feature) != 0) {
        return abortAuth(-1);
    }
    if (isCancelled()) {
        return abortAuth(-1);
    }

    int32_t fingerId = 0;
    int32_t result = 0;
    std::array<uint8_t, kHwAuthTokenSize> token = {};
    ret = authenticateCompare(static_cast<uint32_t>(mScreenState), &fingerId, &result, &token);

    if (mNotify != nullptr) {
        if (fingerId > 0) {
            mNotify->notifyAuthResult(static_cast<uint32_t>(fingerId), mGroupId, token);
        } else {
            mNotify->checkAcquiredInfo(result);
            mNotify->notifyAuthResult(0, mGroupId, token);
        }
    }

    setWorkMode(WorkMode::Idle);
    releaseTouch();
    authenticateFinish();
    mContext->device()->setGpioResetValue(0);
    return ret;
}

int UltraSonicCore::cancel() {
    mCancelled = true;
    auto request = makeRequest(TaCmd::Cancel, 0x30);
    const int ret = sendTa(request);
    releaseTouch();
    return ret;
}

}  // namespace fingerprint
}  // namespace android
