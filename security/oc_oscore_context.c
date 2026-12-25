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

#if defined(OC_SECURITY) && defined(OC_OSCORE)
#include "oc_oscore_context_internal.h"
#include "messaging/coap/transactions_internal.h"
#include "oc_api.h"
#include "oc_client_state.h"
#ifdef OC_CLIENT
#include "api/client/oc_client_cb_internal.h"
#endif /* OC_CLIENT */
#include "oc_cred.h"
#include "oc_oscore_crypto_internal.h"
#include "oc_rep.h"
#include "oc_store.h"
#include "port/oc_log_internal.h"
OC_LIST(contexts);
OC_MEMB(ctx_s, oc_oscore_context_t, 1);

oc_oscore_context_t *
oc_oscore_find_group_context(void)
{
  oc_oscore_context_t *ctx = (oc_oscore_context_t *)oc_list_head(contexts);

  while (ctx != NULL) {
    const oc_sec_cred_t *cred = (oc_sec_cred_t *)ctx->cred;

    if (cred->credtype == OC_CREDTYPE_OSCORE_MCAST_CLIENT) {
      return ctx;
    }
    ctx = ctx->next;
  }

  return NULL;
}

oc_oscore_context_t *
oc_oscore_find_context_by_kid(oc_oscore_context_t *ctx, size_t device,
                              const uint8_t *kid, uint8_t kid_len)
{
  if (!ctx) {
    ctx = (oc_oscore_context_t *)oc_list_head(contexts);
  }
  while (ctx != NULL) {
    if (ctx->device == device && kid_len == ctx->recvid_len &&
        memcmp(kid, ctx->recvid, kid_len) == 0) {
      return ctx;
    }
    ctx = ctx->next;
  }
  return ctx;
}

oc_oscore_context_t *
oc_oscore_find_context_by_token_mid(const oc_endpoint_t *endpoint,
                                    const uint8_t *token, uint8_t token_len,
                                    uint16_t mid, const uint8_t **request_piv,
                                    uint8_t *request_piv_len)
{
  const oc_uuid_t *uuid;
#ifdef OC_CLIENT
  /* Search for client cb by token */
  const oc_client_cb_t *cb =
    oc_client_cb_find_by_token_and_endpoint(token, token_len, endpoint);

  if (cb) {
    *request_piv = cb->piv;
    *request_piv_len = cb->piv_len;
    uuid = &cb->endpoint.di;
  } else {
#endif /* OC_CLIENT */
    /* Search transactions by token and mid */
    const coap_transaction_t *t =
      coap_get_transaction_by_token(token, token_len, endpoint);
    if (!t) {
      if ((endpoint->flags & TCP) == 0) {
        t = coap_get_transaction_by_mid(mid, endpoint);
      }
      if (!t) {
        OC_ERR("***could not find matching OSCORE context***");
        return NULL;
      }
    }
    *request_piv = t->message->endpoint.piv;
    *request_piv_len = t->message->endpoint.piv_len;
    uuid = &t->message->endpoint.di;
#ifdef OC_CLIENT
  }
#endif /* OC_CLIENT */
  oc_oscore_context_t *ctx = (oc_oscore_context_t *)oc_list_head(contexts);
  while (ctx != NULL) {
    const oc_sec_cred_t *cred = (oc_sec_cred_t *)ctx->cred;
    if (memcmp(cred->subjectuuid.id, uuid->id, sizeof(uuid->id)) == 0 &&
        ctx->device == endpoint->device) {
      return ctx;
    }
    ctx = ctx->next;
  }
  return NULL;
}

#if OSCORE_REPLAY_WINDOW_SIZE > 32
#error "OSCORE_REPLAY_WINDOW_SIZE must fit into the bitmap of the replay window"
#endif

bool
oc_oscore_replay_window_check(const oc_oscore_context_t *ctx, uint64_t piv)
{
  if (!ctx->rwin_valid || piv > ctx->rwin_highest) {
    return false;
  }
  uint64_t diff = ctx->rwin_highest - piv;
  if (diff >= OSCORE_REPLAY_WINDOW_SIZE) {
    // older than the replay window
    return true;
  }
  return (ctx->rwin_bitmap & ((uint32_t)1 << diff)) != 0;
}

void
oc_oscore_replay_window_update(oc_oscore_context_t *ctx, uint64_t piv)
{
  if (!ctx->rwin_valid) {
    ctx->rwin_highest = piv;
    ctx->rwin_bitmap = 1;
    ctx->rwin_valid = true;
    return;
  }
  if (piv > ctx->rwin_highest) {
    uint64_t shift = piv - ctx->rwin_highest;
    ctx->rwin_bitmap =
      shift >= OSCORE_REPLAY_WINDOW_SIZE ? 0 : ctx->rwin_bitmap << shift;
    ctx->rwin_bitmap |= 1;
    ctx->rwin_highest = piv;
    return;
  }
  uint64_t diff = ctx->rwin_highest - piv;
  if (diff < OSCORE_REPLAY_WINDOW_SIZE) {
    ctx->rwin_bitmap |= (uint32_t)1 << diff;
  }
}

oc_oscore_context_t *
oc_oscore_find_context_by_UUID(size_t device, const oc_uuid_t *uuid)
{
  oc_oscore_context_t *ctx = (oc_oscore_context_t *)oc_list_head(contexts);
  while (ctx != NULL) {
    const oc_sec_cred_t *cred = (oc_sec_cred_t *)ctx->cred;
    if (memcmp(cred->subjectuuid.id, uuid->id, sizeof(uuid->id)) == 0 &&
        ctx->device == device) {
      return ctx;
    }
    ctx = ctx->next;
  }
  return ctx;
}

void
oc_oscore_free_context(oc_oscore_context_t *ctx)
{
  if (ctx) {
    if (ctx->desc.size > 0) {
      oc_free_string(&ctx->desc);
    }
    oc_list_remove(contexts, ctx);
    oc_memb_free(&ctx_s, ctx);
  }
}

oc_oscore_context_t *
oc_oscore_add_context(size_t device, const char *senderid,
                      const char *recipientid, uint64_t ssn, const char *desc,
                      void *cred_entry, bool from_storage)
{
  if ((!senderid && !recipientid) || !cred_entry) {
    OC_ERR("oc_oscore_add_context: invalid parameters");
    return NULL;
  }

  oc_oscore_context_t *ctx = (oc_oscore_context_t *)oc_memb_alloc(&ctx_s);
  if (ctx == NULL) {
    OC_ERR("oc_oscore_add_context: no memory to add new context");
    return NULL;
  }

  ctx->device = device;
  ctx->ssn = ssn;
  /* To prevent SSN reuse, bump to higher value that could've been previously
   * used, accounting for any failed writes to nonvolatile storage.
   */
  if (from_storage) {
    ctx->ssn += OSCORE_SSN_WRITE_FREQ_K + OSCORE_SSN_PAD_F;
  }
  ctx->cred = cred_entry;
  if (desc) {
    oc_new_string(&ctx->desc, desc, strlen(desc));
  }
  size_t id_len = OSCORE_CTXID_LEN;

  if (senderid) {
    if (oc_conv_hex_string_to_byte_array(senderid, strlen(senderid),
                                         ctx->sendid, &id_len) < 0) {
      goto add_oscore_context_error;
    }

    ctx->sendid_len = id_len;
  }

  id_len = OSCORE_CTXID_LEN;

  if (recipientid) {
    if (oc_conv_hex_string_to_byte_array(recipientid, strlen(recipientid),
                                         ctx->recvid, &id_len) < 0) {
      goto add_oscore_context_error;
    }

    ctx->recvid_len = id_len;
  }

  oc_sec_cred_t *cred = (oc_sec_cred_t *)cred_entry;

  OC_DBG("### Reading OSCORE context ###");
  if (senderid) {
    OC_DBG("### \t\tderiving Sender key ###");
    if (oc_oscore_context_derive_param(
          ctx->sendid, ctx->sendid_len, ctx->idctx, ctx->idctx_len, "Key",
          oc_cast(cred->privatedata.data, uint8_t),
          oc_string_len(cred->privatedata.data), NULL, 0, ctx->sendkey,
          OSCORE_KEY_LEN) < 0) {
      OC_ERR("*** error deriving Sender key ###");
      goto add_oscore_context_error;
    }

    OC_DBG("### derived Sender key ###");
  }

  if (recipientid) {
    OC_DBG("### \t\tderiving Recipient key ###");
    if (oc_oscore_context_derive_param(
          ctx->recvid, ctx->recvid_len, ctx->idctx, ctx->idctx_len, "Key",
          oc_cast(cred->privatedata.data, uint8_t),
          oc_string_len(cred->privatedata.data), NULL, 0, ctx->recvkey,
          OSCORE_KEY_LEN) < 0) {
      OC_ERR("*** error deriving Recipient key ###");
      goto add_oscore_context_error;
    }

    OC_DBG("### derived Recipient key ###");
  }

  OC_DBG("### \t\tderiving Common IV ###");
  if (oc_oscore_context_derive_param(NULL, 0, ctx->idctx, ctx->idctx_len, "IV",
                                     oc_cast(cred->privatedata.data, uint8_t),
                                     oc_string_len(cred->privatedata.data),
                                     NULL, 0, ctx->commoniv,
                                     OSCORE_COMMON_IV_LEN) < 0) {
    OC_ERR("*** error deriving Common IV ###");
    goto add_oscore_context_error;
  }

  OC_DBG("### derived Common IV ###");

  oc_list_add(contexts, ctx);

  return ctx;

add_oscore_context_error:
  oc_memb_free(&ctx_s, ctx);
  return NULL;
}

int
oc_oscore_context_derive_param(const uint8_t *id, uint8_t id_len,
                               const uint8_t *id_ctx, uint8_t id_ctx_len,
                               const char *type, const uint8_t *secret,
                               uint8_t secret_len, const uint8_t *salt,
                               uint8_t salt_len, uint8_t *param,
                               uint8_t param_len)
{
  CborError err = CborNoError;

  /* From RFC 8613: Section 3.2.1:
      info = [
        id : bstr,
        id_context : bstr / nil,
        alg_aead : int / tstr,
        type : tstr,
        L : uint,
      ]
  */
  CborEncoder e;
  uint8_t info[OSCORE_INFO_MAX_LEN];
  cbor_encoder_init(&e, info, OSCORE_INFO_MAX_LEN, 0);
  CborEncoder a;
  /* Array of 5 elements */
  err |= cbor_encoder_create_array(&e, &a, 5);
  /* Sender ID, Recipient ID or empty string for Common IV */
  if (id_len > 0) {
    err |= cbor_encode_byte_string(&a, id, id_len);
  } else {
    // we need a non-NULL pointer otherwise UBSAN detects an issue
    err |= cbor_encode_byte_string(&a, (const uint8_t *)"", 0);
  }
  /* id_context or null if not provided */
  if (id_ctx_len > 0) {
    err |= cbor_encode_byte_string(&a, id_ctx, id_ctx_len);
  } else {
    err |= cbor_encode_null(&a);
  }
  /* alg_aead for AES-CCM-16-64-128 = 10 from RFC 8152 */
  err |= cbor_encode_int(&a, 10);
  /* type: "Key" or "IV" based on deriving a key of the Common IV */
  err |= cbor_encode_text_string(&a, type, strlen(type));
  /* Size of the key/nonce for the AEAD Algorithm used, in bytes */
  err |= cbor_encode_uint(&a, param_len);
  err |= cbor_encoder_close_container(&e, &a);

  if (err != CborNoError) {
    return -1;
  }

  return HKDF_SHA256(salt, salt_len, secret, secret_len, info,
                     cbor_encoder_get_buffer_size(&e, info), param, param_len);
}

#else  /* OC_SECURITY && OC_OSCORE */
typedef int dummy_declaration;
#endif /* !OC_SECURITY && !OC_OSCORE */
