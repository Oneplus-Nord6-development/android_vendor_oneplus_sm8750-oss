/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#include "QseeCa.h"

#include "ByteBuffer.h"

#include <BufferAllocator/BufferAllocatorWrapper.h>
#include <android-base/logging.h>
#include <android-base/properties.h>
#include <sys/mman.h>
#include <unistd.h>

#include <array>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace android {
namespace fingerprint {
namespace {
constexpr uint32_t kSharedHeaderSize = 0x40;
constexpr uint32_t kStartBufferSize = 0x80;
constexpr uint32_t kSharedStatusOffset = 0x10;
constexpr uint32_t kCmdBufOffset = 4;

constexpr uint32_t kKeymasterCmd = 0x205;
constexpr uint32_t kKeymasterSub = 0x2;
constexpr uint32_t kKeymasterRespSize = 0x100;
constexpr char kKeymasterTa[] = "keymaster64";
constexpr char kKeymasterPath[] = "odm/vendor/firmware";

constexpr char kQseecomHeapName[] = "qcom,qseecom";
constexpr uint32_t kPageSize = 4096;

uint32_t alignPage(uint32_t size) {
    return (size + kPageSize - 1) & ~(kPageSize - 1);
}

BufferAllocator* bufferAllocator() {
    static BufferAllocator* allocator = CreateDmabufHeapBufferAllocator();
    return allocator;
}

int allocDmaBuf(size_t size, void** outMap) {
    BufferAllocator* allocator = bufferAllocator();
    if (allocator == nullptr) {
        LOG(ERROR) << "QseeCa: dmabuf allocator unavailable";
        return -1;
    }
    const int handleFd = DmabufHeapAlloc2(allocator, kQseecomHeapName, size, 0);
    if (handleFd < 0) {
        LOG(ERROR) << "QseeCa: DmabufHeapAlloc2(" << kQseecomHeapName << ") failed";
        return -1;
    }
    void* map = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_SHARED, handleFd, 0);
    if (map == MAP_FAILED) {
        ::close(handleFd);
        return -1;
    }
    *outMap = map;
    return handleFd;
}

void freeDmaBuf(int fd, void* map, size_t size) {
    if (map != nullptr && map != MAP_FAILED) {
        munmap(map, size);
    }
    if (fd >= 0) {
        ::close(fd);
    }
}

bool taLogEnabled() {
    static const bool enabled =
            ::android::base::GetBoolProperty("persist.vendor.fingerprint.talog", false);
    return enabled;
}

void dumpTaLog(const void* payload, uint32_t cmdLength, uint32_t extraLength) {
    if (extraLength < 1) {
        return;
    }
    const auto* const base = static_cast<const uint8_t*>(payload);
    const char* line = reinterpret_cast<const char*>(base + cmdLength);
    const char* const end = line + extraLength;
    while (line < end && *line != '\0') {
        const char* const newline = static_cast<const char*>(memchr(line, '\n', end - line));
        if (newline == nullptr) {
            return;
        }
        const std::string_view text(line, newline - line);
        if (text.find("[D]") == std::string_view::npos &&
            text.find("[V]") == std::string_view::npos) {
            LOG(INFO) << "[talog] " << text;
        }
        line = newline + 1;
    }
}

}  // namespace

QseeCa::QseeCa() : FpCa("qsee") {}

QseeCa::~QseeCa() {
    closeTa();
}

int QseeCa::doStartTa(TaName name) {
    const std::string_view ta = taNameToString(name);
    if (ta.empty()) {
        LOG(ERROR) << "QseeCa: invalid TA index " << static_cast<int>(name);
        return -1;
    }
    for (const std::string_view candidate : {ta, taAltNameToString(name)}) {
        if (candidate.empty()) {
            continue;
        }
        const std::string appName(candidate);
        for (const char* path : kTaFirmwarePaths) {
            mHandle = nullptr;
            if (QSEECom_start_app(&mHandle, path, appName.c_str(), kStartBufferSize) == 0) {
                LOG(INFO) << "QseeCa: loaded TA " << appName << " from " << path;
                return 0;
            }
        }
    }
    LOG(ERROR) << "QseeCa: failed to load TA " << ta;
    return -1;
}

int QseeCa::doCloseTa() {
    std::lock_guard<std::mutex> lock(mMutex);
    if (mHandle != nullptr) {
        QSEECom_shutdown_app(&mHandle);
        mHandle = nullptr;
    }
    freePayloadBuffer();
    return 0;
}

int QseeCa::managePayloadBuffer(uint32_t size) {
    if (size <= mPayloadSize) {
        return 0;
    }
    void* map = nullptr;
    const int fd = allocDmaBuf(size, &map);
    if (fd < 0) {
        return -1;
    }
    freePayloadBuffer();
    mPayloadFd = fd;
    mPayloadMap = map;
    mPayloadSize = size;
    return 0;
}

void QseeCa::freePayloadBuffer() {
    freeDmaBuf(mPayloadFd, mPayloadMap, mPayloadSize);
    mPayloadFd = -1;
    mPayloadMap = nullptr;
    mPayloadSize = 0;
}

int QseeCa::doSendCommand(std::span<uint8_t> buffer) {
    if (buffer.empty() || mHandle == nullptr) {
        return -1;
    }

    const uint32_t extra = readU32(buffer.data() + 0x1c);
    const uint32_t length = static_cast<uint32_t>(buffer.size());
    const uint32_t total = extra + length;
    const uint32_t allocated = alignPage(total);

    std::lock_guard<std::mutex> lock(mMutex);
    if (managePayloadBuffer(allocated) != 0) {
        LOG(ERROR) << "QseeCa: payload dma-buf allocation failed";
        return -1;
    }
    auto* payload = static_cast<uint8_t*>(mPayloadMap);
    memcpy(payload, buffer.data(), length);
    if (extra > 0) {
        payload[length] = '\0';
    }

    auto* shared = static_cast<uint8_t*>(mHandle->ion_sbuffer);
    memset(shared, 0, kSharedHeaderSize);
    writeU32(shared, total);

    qsee::IonFdInfo ifd = {};
    ifd.data[0].fd = mPayloadFd;
    ifd.data[0].cmdBufOffset = kCmdBufOffset;

    const int ret = QSEECom_send_modified_cmd(mHandle, shared, kSharedHeaderSize, shared,
                                              kSharedHeaderSize, &ifd);

    uint32_t status = 0;
    if (ret == 0) {
        status = readU32(shared + kSharedStatusOffset);
        if (status != 0 || taLogEnabled()) {
            dumpTaLog(payload, length, extra);
        }
    }

    memcpy(buffer.data(), payload, length);

    if (ret != 0) {
        LOG(ERROR) << "QseeCa: send_modified_cmd failed: " << ret;
        return kTaSendFailed;
    }

    if (status != 0) {
        LOG(ERROR) << "QseeCa: TA status " << status;
        return static_cast<int>(status);
    }
    return 0;
}

int QseeCa::sendHmacKeyToFpta() {
    qsee::QSEECom_handle* keymasterHandle = nullptr;
    if (QSEECom_start_app(&keymasterHandle, kKeymasterPath, kKeymasterTa, kKeymasterRespSize) != 0) {
        LOG(ERROR) << "QseeCa: cannot start keymaster TA";
        return -1;
    }

    std::vector<uint8_t> keymasterResp(kKeymasterRespSize, 0);
    uint32_t request[2] = {kKeymasterCmd, kKeymasterSub};
    const int ret = QSEECom_send_cmd(keymasterHandle, request, sizeof(request), keymasterResp.data(),
                                     kKeymasterRespSize);
    QSEECom_shutdown_app(&keymasterHandle);
    if (ret != 0) {
        LOG(ERROR) << "QseeCa: keymaster HMAC request failed";
        return -1;
    }

    const uint32_t keyOffset = readU32(keymasterResp.data() + 4);
    const uint32_t keyLength = readU32(keymasterResp.data() + 8);
    LOG(INFO) << "QseeCa: keymaster HMAC key offset=" << keyOffset << " len=" << keyLength;

    std::array<uint8_t, 0x130> buffer = {};
    writeU32(buffer.data(), kModuleFingerprint);
    writeU32(buffer.data() + 4, static_cast<uint32_t>(TaCmd::HmacKey));
    writeU32(buffer.data() + 0x18, static_cast<uint32_t>(buffer.size()));
    memcpy(buffer.data() + 0x30, keymasterResp.data(), kKeymasterRespSize);

    const int result = doSendCommand(buffer);
    if (result != 0) {
        LOG(ERROR) << "QseeCa: HMAC key transfer failed: " << result;
        return result;
    }
    LOG(INFO) << "QseeCa: HMAC key transferred";
    return 0;
}

}  // namespace fingerprint
}  // namespace android
