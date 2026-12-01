/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <cstdint>

namespace android {
namespace fingerprint {
namespace qsee {
struct QSEECom_handle {
    void* ion_sbuffer;
    uint32_t sbuffer_len;
};

struct IonFdData {
    int32_t fd;
    uint32_t cmdBufOffset;
};

struct IonFdInfo {
    IonFdData data[4];
};

}  // namespace qsee
}  // namespace fingerprint
}  // namespace android

extern "C" {
int QSEECom_start_app(android::fingerprint::qsee::QSEECom_handle** handle, const char* path,
                      const char* appName, uint32_t size);
int QSEECom_shutdown_app(android::fingerprint::qsee::QSEECom_handle** handle);
int QSEECom_send_cmd(android::fingerprint::qsee::QSEECom_handle* handle, void* req,
                     uint32_t reqLen, void* resp, uint32_t respLen);
int QSEECom_send_modified_cmd(android::fingerprint::qsee::QSEECom_handle* handle, void* req,
                              uint32_t reqLen, void* resp, uint32_t respLen,
                              android::fingerprint::qsee::IonFdInfo* ionFdInfo);

}  // extern "C"
