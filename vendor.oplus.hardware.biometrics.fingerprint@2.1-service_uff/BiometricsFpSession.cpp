/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "BiometricsFpSession.h"

#include "CancellationSignal.h"
#include "Device.h"
#include "FingerprintCommon.h"
#include "HalContext.h"
#include "IFingerprintCore.h"
#include "PerfTrace.h"
#include "Utils.h"

#include <aidl/android/hardware/biometrics/common/DisplayState.h>

#include <android-base/logging.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>

using aidl::android::hardware::biometrics::common::DisplayState;
using aidl::android::hardware::biometrics::fingerprint::AcquiredInfo;
using aidl::android::hardware::biometrics::fingerprint::Error;
using aidl::android::hardware::keymaster::HardwareAuthToken;
using aidl::android::hardware::keymaster::HardwareAuthenticatorType;

namespace android {
namespace fingerprint {
namespace {
constexpr char kUserDataPathFormat[] = "/data/vendor_de/%d/fpdata";

constexpr char kFpTypePath[] = "/sys/kernel/oplus_display/fp_type";
constexpr unsigned int kLocalHbmBit = 1u << 4;

bool panelUsesLocalHbm() {
    static const bool localHbm = [] {
        std::ifstream file(kFpTypePath);
        unsigned int fpType = 0;
        if (!(file >> fpType)) {
            LOG(WARNING) << "cannot read " << kFpTypePath
                         << "; assuming global HBM timing";
            return false;
        }
        const bool local = (fpType & kLocalHbmBit) != 0;
        LOG(INFO) << "fingerprint: panel fp_type=" << fpType
                  << " (" << (local ? "local" : "global") << " HBM)";
        return local;
    }();
    return localHbm;
}

bool shouldReuseUiready(DisplayState state) {
    switch (state) {
        case DisplayState::LOCKSCREEN:
        case DisplayState::SCREENSAVER:
            return true;
        case DisplayState::UNKNOWN:
            return panelUsesLocalHbm();
        case DisplayState::NO_UI:
        case DisplayState::AOD:
            return false;
    }
    return false;
}

std::array<uint8_t, kHwAuthTokenSize> toTaAuthToken(const HardwareAuthToken& hat) {
    std::array<uint8_t, kHwAuthTokenSize> token = {};
    memcpy(token.data() + 0x01, &hat.challenge, sizeof(hat.challenge));
    memcpy(token.data() + 0x09, &hat.userId, sizeof(hat.userId));
    memcpy(token.data() + 0x11, &hat.authenticatorId, sizeof(hat.authenticatorId));
    const uint32_t authenticatorType =
            __builtin_bswap32(static_cast<uint32_t>(hat.authenticatorType));
    memcpy(token.data() + 0x19, &authenticatorType, sizeof(authenticatorType));
    const uint64_t timestamp =
            __builtin_bswap64(static_cast<uint64_t>(hat.timestamp.milliSeconds));
    memcpy(token.data() + 0x1d, &timestamp, sizeof(timestamp));
    const size_t macLength = std::min<size_t>(hat.mac.size(), token.size() - 0x25);
    memcpy(token.data() + 0x25, hat.mac.data(), macLength);
    return token;
}

HardwareAuthToken fromTaAuthToken(const std::array<uint8_t, kHwAuthTokenSize>& raw) {
    HardwareAuthToken hat = {};
    memcpy(&hat.challenge, raw.data() + 0x01, sizeof(hat.challenge));
    memcpy(&hat.userId, raw.data() + 0x09, sizeof(hat.userId));
    memcpy(&hat.authenticatorId, raw.data() + 0x11, sizeof(hat.authenticatorId));
    uint32_t authenticatorType = 0;
    memcpy(&authenticatorType, raw.data() + 0x19, sizeof(authenticatorType));
    uint64_t timestamp = 0;
    memcpy(&timestamp, raw.data() + 0x1d, sizeof(timestamp));
    if (authenticatorType !=
        static_cast<uint32_t>(HardwareAuthenticatorType::FINGERPRINT)) {
        authenticatorType = __builtin_bswap32(authenticatorType);
        timestamp = __builtin_bswap64(timestamp);
    }
    hat.authenticatorType = static_cast<HardwareAuthenticatorType>(authenticatorType);
    hat.timestamp.milliSeconds = static_cast<int64_t>(timestamp);
    hat.mac.assign(raw.data() + 0x25, raw.data() + 0x25 + 32);
    return hat;
}

void mapAcquired(int32_t code, AcquiredInfo* info, int32_t* vendorCode) {
    switch (code) {
        case 1:
            *info = AcquiredInfo::GOOD;
            break;
        case 3:
            *info = AcquiredInfo::SENSOR_DIRTY;
            break;
        case 5:
            *info = AcquiredInfo::TOO_FAST;
            break;
        case 0x67:
        case 0x3e9:
        case 0x3ea:
        case 0x457:
        case 0x458:
        case 0x459:
        case 0x45c:
        default:
            *info = AcquiredInfo::VENDOR;
            *vendorCode = code;
            break;
    }
}

uint64_t elapsedUs(std::chrono::steady_clock::time_point start) {
    return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::steady_clock::now() - start)
                    .count());
}
}  // namespace

BiometricsFpSession::BiometricsFpSession(HalContext* context, int32_t sensorId, int32_t userId,
                                         std::shared_ptr<ISessionCallback> callback)
    : mContext(context), mSensorId(sensorId), mUserId(userId), mCallback(std::move(callback)) {}

BiometricsFpSession::~BiometricsFpSession() {
    close();
}

int BiometricsFpSession::init() {
    if (mContext == nullptr || mContext->core() == nullptr) {
        return -1;
    }
    if (mContext->notify() != nullptr) {
        mContext->notify()->setNotify([this](const FingerprintMsg& message) { notify(message); });
    }
    if (bindGroup() != 0) {
        LOG(WARNING) << "BiometricsFpSession: cannot bind the database for user " << mUserId;
    }
    return 0;
}

std::shared_ptr<BiometricsFpSession::ICancellationSignal>
BiometricsFpSession::makeCancellationSignal() {
    return ndk::SharedRefBase::make<CancellationSignal>([this]() {
        if (mContext == nullptr || mContext->core() == nullptr) {
            return;
        }
        mAcceptNotifications = false;
        mContext->core()->setWorkMode(WorkMode::Idle);
        mContext->core()->cancel();
        if (mContext->common() != nullptr) {
            mContext->common()->cancelUiready();
        }
        mContext->disableUireadyReuse();
        setTouchReport(false);
        if (mCallback != nullptr) {
            mCallback->onError(Error::CANCELED, 0);
        }
    });
}

void BiometricsFpSession::notify(const FingerprintMsg& message) {
    if (mCallback == nullptr || !mAcceptNotifications.load()) {
        return;
    }
    switch (message.type) {
        case FingerprintMsg::kTypeAcquired: {
            AcquiredInfo info = AcquiredInfo::VENDOR;
            int32_t vendorCode = 0;
            mapAcquired(message.acquired, &info, &vendorCode);
            mCallback->onAcquired(info, vendorCode);
            break;
        }
        case FingerprintMsg::kTypeEnroll:
            mCallback->onEnrollmentProgress(static_cast<int32_t>(message.fid), message.remaining);
            break;
        case FingerprintMsg::kTypeRemoved:
            mCallback->onEnrollmentsRemoved({static_cast<int32_t>(message.fid)});
            break;
        case FingerprintMsg::kTypeAuthenticated:
            if (message.fid != 0) {
                mCallback->onAuthenticationSucceeded(static_cast<int32_t>(message.fid),
                                                      fromTaAuthToken(message.token));
            } else {
                mCallback->onAuthenticationFailed();
            }
            break;
        case FingerprintMsg::kTypeInteractionDetected:
            mCallback->onInteractionDetected();
            break;
        case FingerprintMsg::kTypeError:
            if (message.acquired != FingerprintMsg::kErrorCanceled) {
                mCallback->onError(static_cast<Error>(message.acquired), 0);
            }
            break;
        default:
            break;
    }
}

void BiometricsFpSession::dispatchTouch(bool down) {
    if (mIgnoreDisplayTouches || mContext == nullptr || mContext->core() == nullptr) {
        return;
    }
    if (down) {
        mContext->postTouchDown(PerfTrace::Source::Pointer);
    } else {
        mContext->core()->doTouchUpEvent();
    }
}

void BiometricsFpSession::setTouchReport(bool enable) {
    if (mContext != nullptr && mContext->device() != nullptr) {
        mContext->device()->controlTp(enable);
    }
}

int BiometricsFpSession::bindGroup() {
    if (mContext == nullptr || mContext->core() == nullptr) {
        return -1;
    }
    char path[48];
    snprintf(path, sizeof(path), kUserDataPathFormat, mUserId);
    return mContext->core()->setActiveGroup(static_cast<uint32_t>(mUserId), path);
}

ndk::ScopedAStatus BiometricsFpSession::generateChallenge() {
    std::lock_guard<std::mutex> lock(mMutex);
    mChallenge = static_cast<int64_t>(Utils::getTimeUs());
    if (mCallback != nullptr) {
        mCallback->onChallengeGenerated(mChallenge);
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::revokeChallenge(int64_t challenge) {
    std::lock_guard<std::mutex> lock(mMutex);
    mChallenge = 0;
    if (mCallback != nullptr) {
        mCallback->onChallengeRevoked(challenge);
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::enroll(const HardwareAuthToken& hat,
                                               std::shared_ptr<ICancellationSignal>* out) {
    if (mContext == nullptr || mContext->core() == nullptr) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    IFingerprintCore* core = mContext->core();
    const auto setupStart = std::chrono::steady_clock::now();
    mContext->beginUireadyOperation(false, false);
    mContext->waitForWorkIdle();
    if (mContext->common() != nullptr) {
        mContext->common()->clearUireadyCancellation();
    }
    mContext->perf().clearSetup();
    mAcceptNotifications = true;
    core->preEnroll();
    core->enroll(toTaAuthToken(hat), static_cast<uint32_t>(mUserId));
    core->setWorkMode(WorkMode::Enroll);
    setTouchReport(true);
    mContext->perf().recordSetup("enroll", elapsedUs(setupStart));
    if (out != nullptr) {
        *out = makeCancellationSignal();
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::authenticate(int64_t operationId,
                                                     std::shared_ptr<ICancellationSignal>* out) {
    return authenticateInternal(operationId, false, out);
}

ndk::ScopedAStatus BiometricsFpSession::authenticateInternal(
        int64_t operationId, bool reuseUiready,
        std::shared_ptr<ICancellationSignal>* out) {
    if (mContext == nullptr || mContext->core() == nullptr) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    IFingerprintCore* core = mContext->core();
    const auto setupStart = std::chrono::steady_clock::now();
    mContext->beginUireadyOperation(true, reuseUiready);
    mContext->waitForWorkIdle();
    if (mContext->common() != nullptr) {
        mContext->common()->clearUireadyCancellation();
    }
    mContext->perf().clearSetup();
    mAcceptNotifications = true;
    core->authenticate(static_cast<uint64_t>(operationId), static_cast<uint32_t>(mUserId));
    core->setWorkMode(WorkMode::Authenticate);
    core->prepareAuthenticate();
    setTouchReport(true);
    mContext->perf().recordSetup("auth", elapsedUs(setupStart));
    if (out != nullptr) {
        *out = makeCancellationSignal();
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::detectInteraction(
        std::shared_ptr<ICancellationSignal>* out) {
    if (mContext == nullptr || mContext->core() == nullptr) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    const auto setupStart = std::chrono::steady_clock::now();
    mContext->beginUireadyOperation(false, false);
    mContext->waitForWorkIdle();
    if (mContext->common() != nullptr) {
        mContext->common()->clearUireadyCancellation();
    }
    mContext->perf().clearSetup();
    mAcceptNotifications = true;
    mContext->core()->setWorkMode(WorkMode::Detect);
    setTouchReport(true);
    mContext->perf().recordSetup("detect", elapsedUs(setupStart));
    if (out != nullptr) {
        *out = makeCancellationSignal();
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::enumerateEnrollments() {
    if (mContext == nullptr || mContext->core() == nullptr) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    mContext->waitForWorkIdle();
    std::vector<uint32_t> fingerIds;
    const int ret = mContext->core()->enumerate(&fingerIds);
    if (ret != 0) {
        LOG(ERROR) << "BiometricsFpSession: enumeration failed: " << ret;
        fingerIds.clear();
    }
    if (mCallback != nullptr) {
        std::vector<int32_t> ids;
        ids.reserve(fingerIds.size());
        for (uint32_t id : fingerIds) {
            ids.push_back(static_cast<int32_t>(id));
        }
        mCallback->onEnrollmentsEnumerated(ids);
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::removeEnrollments(
        const std::vector<int32_t>& enrollmentIds) {
    if (mContext == nullptr || mContext->core() == nullptr) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    mContext->waitForWorkIdle();
    mAcceptNotifications = true;
    for (int32_t id : enrollmentIds) {
        mContext->core()->remove(static_cast<uint32_t>(mUserId), static_cast<uint32_t>(id));
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::getAuthenticatorId() {
    if (mContext == nullptr || mContext->core() == nullptr) {
        return ndk::ScopedAStatus::fromExceptionCode(EX_ILLEGAL_STATE);
    }
    mContext->waitForWorkIdle();
    uint64_t id = 0;
    const int ret = mContext->core()->getAuthenticatorId(&id);
    if (ret != 0) {
        LOG(ERROR) << "BiometricsFpSession: authenticator id query failed: " << ret;
    } else {
        mAuthenticatorId = static_cast<int64_t>(id);
    }
    if (mCallback != nullptr) {
        mCallback->onAuthenticatorIdRetrieved(static_cast<int64_t>(id));
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::invalidateAuthenticatorId() {
    if (mCallback != nullptr) {
        mCallback->onAuthenticatorIdInvalidated(mAuthenticatorId);
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::resetLockout(const HardwareAuthToken& hat) {
    (void)hat;
    if (mCallback != nullptr) {
        mCallback->onLockoutCleared();
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::close() {
    std::lock_guard<std::mutex> lock(mMutex);
    if (mClosed) {
        return ndk::ScopedAStatus::ok();
    }
    mClosed = true;
    mAcceptNotifications = false;
    if (mContext != nullptr && mContext->core() != nullptr) {
        mContext->core()->setWorkMode(WorkMode::Idle);
        mContext->core()->cancel();
    }
    if (mContext != nullptr && mContext->common() != nullptr) {
        mContext->common()->cancelUiready();
    }
    if (mContext != nullptr) {
        mContext->disableUireadyReuse();
    }
    setTouchReport(false);
    if (mContext != nullptr) {
        mContext->waitForWorkIdle();
    }
    if (mContext != nullptr && mContext->notify() != nullptr) {
        mContext->notify()->setNotify(nullptr);
    }
    if (mCallback != nullptr) {
        mCallback->onSessionClosed();
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::onPointerDown(int32_t pointerId, int32_t x, int32_t y,
                                                      float minor, float major) {
    (void)pointerId;
    (void)x;
    (void)y;
    (void)minor;
    (void)major;
    dispatchTouch(true);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::onPointerUp(int32_t pointerId) {
    (void)pointerId;
    dispatchTouch(false);
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::onUiReady() {
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::authenticateWithContext(
        int64_t operationId,
        const aidl::android::hardware::biometrics::common::OperationContext& context,
        std::shared_ptr<ICancellationSignal>* out) {
    return authenticateInternal(operationId,
                                shouldReuseUiready(context.displayState), out);
}

ndk::ScopedAStatus BiometricsFpSession::enrollWithContext(
        const HardwareAuthToken& hat,
        const aidl::android::hardware::biometrics::common::OperationContext& context,
        std::shared_ptr<ICancellationSignal>* out) {
    (void)context;
    return enroll(hat, out);
}

ndk::ScopedAStatus BiometricsFpSession::detectInteractionWithContext(
        const aidl::android::hardware::biometrics::common::OperationContext& context,
        std::shared_ptr<ICancellationSignal>* out) {
    (void)context;
    return detectInteraction(out);
}

ndk::ScopedAStatus BiometricsFpSession::onPointerDownWithContext(
        const aidl::android::hardware::biometrics::fingerprint::PointerContext& context) {
    return onPointerDown(context.pointerId, static_cast<int32_t>(context.x),
                         static_cast<int32_t>(context.y), context.minor, context.major);
}

ndk::ScopedAStatus BiometricsFpSession::onPointerUpWithContext(
        const aidl::android::hardware::biometrics::fingerprint::PointerContext& context) {
    return onPointerUp(context.pointerId);
}

ndk::ScopedAStatus BiometricsFpSession::onContextChanged(
        const aidl::android::hardware::biometrics::common::OperationContext& context) {
    if (mContext != nullptr) {
        mContext->updateUireadyDisplayState(
                shouldReuseUiready(context.displayState));
    }
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::onPointerCancelWithContext(
        const aidl::android::hardware::biometrics::fingerprint::PointerContext& context) {
    (void)context;
    return ndk::ScopedAStatus::ok();
}

ndk::ScopedAStatus BiometricsFpSession::setIgnoreDisplayTouches(bool shouldIgnore) {
    mIgnoreDisplayTouches = shouldIgnore;
    return ndk::ScopedAStatus::ok();
}

}  // namespace fingerprint
}  // namespace android
