/*
 * Copyright (C) 2026 The YAAP Project
 *
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include "FpCa.h"
#include "QseeComApi.h"

#include <cstdint>
#include <mutex>

namespace android {
namespace fingerprint {
class QseeCa : public FpCa {
  public:
    QseeCa();
    ~QseeCa() override;

    int sendHmacKeyToFpta() override;

  protected:
    int doStartTa(TaName name) override;
    int doCloseTa() override;
    int doSendCommand(std::span<uint8_t> buffer) override;

  private:
    int managePayloadBuffer(uint32_t size);
    void freePayloadBuffer();

    qsee::QSEECom_handle* mHandle = nullptr;
    std::mutex mMutex;
    int mPayloadFd = -1;
    void* mPayloadMap = nullptr;
    uint32_t mPayloadSize = 0;
};

}  // namespace fingerprint
}  // namespace android
