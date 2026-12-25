/****************************************************************************
 *
 * Copyright (c) 2020 Intel Corporation
 *
 * Licensed under the Apache License, Version 2.0 (the "License"),
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 ******************************************************************/

#ifndef OC_OSCORE_CONTEXT_INTERNAL_H
#define OC_OSCORE_CONTEXT_INTERNAL_H

#include "messaging/coap/oscore_constants.h"
#include "oc_endpoint.h"
#include "oc_helpers.h"
#include "oc_uuid.h"
#include "util/oc_compiler.h"
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct oc_oscore_context_t
{
  struct oc_oscore_context_t *next;
  /* Provisioned parameters */
  void *cred; /* cred entry contains the master secret */
  size_t device;
  uint8_t sendid[OSCORE_CTXID_LEN];
  uint8_t sendid_len;
  uint8_t recvid[OSCORE_CTXID_LEN];
  uint8_t recvid_len;
  uint64_t ssn;
  uint8_t idctx[OSCORE_IDCTX_LEN];
  uint8_t idctx_len;
  oc_string_t desc;
  /* Derived parameters */
  /* 128-bit keys */
  uint8_t sendkey[OSCORE_KEY_LEN];
  uint8_t recvkey[OSCORE_KEY_LEN];
  /* Common IV */
  uint8_t commoniv[OSCORE_COMMON_IV_LEN];
  /* Replay Window (RFC 8613, section 7.4) */
  uint64_t rwin_highest; ///< the highest verified Partial IV
  uint32_t rwin_bitmap;  ///< bit i is set if Partial IV rwin_highest - i was
                         ///< verified
  bool rwin_valid;       ///< rwin_highest and rwin_bitmap are valid
} oc_oscore_context_t;

/**
 * @brief Check if the Partial IV of a request was already received or is
 * older than the replay window.
 *
 * @param ctx the OSCORE context (cannot be NULL)
 * @param piv the Partial IV of the request
 * @return true if the request must be rejected as a replay
 */
bool oc_oscore_replay_window_check(const oc_oscore_context_t *ctx, uint64_t piv)
  OC_NONNULL();

/**
 * @brief Add the Partial IV of a request to the replay window. Call only after
 * the request was successfully verified.
 *
 * @param ctx the OSCORE context (cannot be NULL)
 * @param piv the Partial IV of the request
 */
void oc_oscore_replay_window_update(oc_oscore_context_t *ctx, uint64_t piv)
  OC_NONNULL();

int oc_oscore_context_derive_param(const uint8_t *id, uint8_t id_len,
                                   const uint8_t *id_ctx, uint8_t id_ctx_len,
                                   const char *type, const uint8_t *secret,
                                   uint8_t secret_len, const uint8_t *salt,
                                   uint8_t salt_len, uint8_t *param,
                                   uint8_t param_len);

void oc_oscore_free_context(oc_oscore_context_t *ctx);

oc_oscore_context_t *oc_oscore_add_context(size_t device, const char *senderid,
                                           const char *recipientid,
                                           uint64_t ssn, const char *desc,
                                           void *cred, bool from_storagw);

oc_oscore_context_t *oc_oscore_find_context_by_UUID(size_t device,
                                                    const oc_uuid_t *uuid);

oc_oscore_context_t *oc_oscore_find_context_by_kid(oc_oscore_context_t *ctx,
                                                   size_t device,
                                                   const uint8_t *kid,
                                                   uint8_t kid_len);

/**
 * @brief find the OSCORE context of a request by the token and the message id
 * of the response and the endpoint of the peer that sent the response
 */
oc_oscore_context_t *oc_oscore_find_context_by_token_mid(
  const oc_endpoint_t *endpoint, const uint8_t *token, uint8_t token_len,
  uint16_t mid, const uint8_t **request_piv, uint8_t *request_piv_len)
  OC_NONNULL(1, 5, 6);

oc_oscore_context_t *oc_oscore_find_group_context(void);

#ifdef __cplusplus
}
#endif

#endif /* OC_OSCORE_CONTEXT_INTERNAL_H */
