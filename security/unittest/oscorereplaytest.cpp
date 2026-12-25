/******************************************************************
 *
 * Copyright 2026 plgd.dev s.r.o. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"),
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 ******************************************************************/

#include "oc_config.h"

#if defined(OC_SECURITY) && defined(OC_OSCORE)

#include "api/oc_events_internal.h"
#include "api/oc_message_buffer_internal.h"
#include "api/oc_message_internal.h"
#include "api/oc_ri_internal.h"
#include "api/oc_runtime_internal.h"
#include "messaging/coap/coap_internal.h"
#include "messaging/coap/constants.h"
#include "messaging/coap/engine_internal.h"
#include "messaging/coap/options_internal.h"
#include "messaging/coap/oscore_internal.h"
#include "oc_cred.h"
#include "port/oc_connectivity.h"
#include "port/oc_network_event_handler_internal.h"
#include "security/oc_oscore_context_internal.h"
#include "security/oc_oscore_crypto_internal.h"
#include "security/oc_oscore_internal.h"

#include "gtest/gtest.h"

#include <array>
#include <cstring>
#include <optional>
#include <string>

TEST(TestOSCOREReplayWindow, Empty)
{
  oc_oscore_context_t ctx{};
  EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, 0));
  EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, 42));
}

TEST(TestOSCOREReplayWindow, Replay)
{
  oc_oscore_context_t ctx{};
  oc_oscore_replay_window_update(&ctx, 0);
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, 0));
  EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, 1));

  oc_oscore_replay_window_update(&ctx, 40);
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, 40));
  // reordered requests inside the window are accepted once
  EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, 39));
  oc_oscore_replay_window_update(&ctx, 39);
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, 39));
  // older than the window
  EXPECT_TRUE(
    oc_oscore_replay_window_check(&ctx, 40 - OSCORE_REPLAY_WINDOW_SIZE));
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, 0));
  EXPECT_FALSE(
    oc_oscore_replay_window_check(&ctx, 40 - OSCORE_REPLAY_WINDOW_SIZE + 1));
}

TEST(TestOSCOREReplayWindow, SlideWindow)
{
  oc_oscore_context_t ctx{};
  oc_oscore_replay_window_update(&ctx, 40);
  // many newer requests do not make the old request valid again
  for (uint64_t piv = 41; piv < 41 + 2 * OSCORE_REPLAY_WINDOW_SIZE; ++piv) {
    EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, piv));
    oc_oscore_replay_window_update(&ctx, piv);
    EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, 40));
  }
  // all requests in the window are remembered
  uint64_t highest = 40 + 2 * OSCORE_REPLAY_WINDOW_SIZE;
  for (uint64_t i = 0; i < OSCORE_REPLAY_WINDOW_SIZE; ++i) {
    EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, highest - i));
  }

  // a large jump clears the window
  oc_oscore_replay_window_update(&ctx, highest + 1000);
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, highest + 1000));
  EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, highest + 999));
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, highest));
}

TEST(TestOSCOREReplayWindow, CheckDoesNotUpdate)
{
  oc_oscore_context_t ctx{};
  oc_oscore_replay_window_update(&ctx, 40);
  // checks of requests that fail the verification do not change the window
  for (uint64_t piv = 41; piv < 41 + 2 * OSCORE_REPLAY_WINDOW_SIZE; ++piv) {
    EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, piv));
  }
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, 40));
  EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, 41));
}

struct OSCORERequest
{
  uint16_t mid;
  uint64_t piv;
  bool withKid{ true };
  bool withPiv{ true };
  bool tamper{ false };
  uint8_t code{ COAP_GET };
};

/* Process OSCORE protected messages by the OSCORE engine and check if they
 * are accepted and passed to the CoAP engine or rejected with an error */
class TestOSCOREEngineReplay : public testing::Test {
public:
  struct Result
  {
    bool accepted;
    std::optional<uint8_t> errorCode;
  };

  void SetUp() override
  {
    oc_network_event_handler_mutex_init();
    oc_runtime_init();
    oc_ri_init();

    cred_.credtype = OC_CREDTYPE_OSCORE;
    std::string secret = "0123456789abcdef";
    oc_new_string(&cred_.privatedata.data, secret.c_str(), secret.length());
    ctx_ = oc_oscore_add_context(/*device*/ 0, "01", "02", 0, nullptr, &cred_,
                                 false);
    ASSERT_NE(nullptr, ctx_);
  }

  void TearDown() override
  {
    oc_oscore_free_context(ctx_);
    oc_free_string(&cred_.privatedata.data);
    oc_ri_shutdown();
    oc_runtime_shutdown();
    oc_network_event_handler_mutex_destroy();
  }

  oc_message_t *CreateMessage(const OSCORERequest &req) const
  {
    coap_packet_t pkt;
    coap_message_type_t type = COAP_TYPE_NON;
    coap_udp_init_message(&pkt, type, req.code, req.mid);
    std::array<uint8_t, 2> token = { 0x42, 0x24 };
    coap_set_token(&pkt, token.data(), token.size());
    // the options are serialized from the referenced buffers
    std::string uri = "oic/d";
    if (req.code <= OC_FETCH) {
      coap_options_set_uri_path(&pkt, uri.c_str(), uri.length());
    }

    std::array<uint8_t, 256> payload{};
    size_t plaintext_len =
      oscore_serialize_plaintext(&pkt, payload.data(), payload.size());
    EXPECT_LT(0, plaintext_len);

    std::array<uint8_t, OSCORE_PIV_LEN> piv{};
    uint8_t piv_len = piv.size();
    oscore_store_piv(req.piv, piv.data(), &piv_len);

    std::array<uint8_t, OSCORE_AAD_MAX_LEN> AAD{};
    uint8_t AAD_len = AAD.size();
    EXPECT_EQ(0,
              oc_oscore_compose_AAD(ctx_->recvid, ctx_->recvid_len, piv.data(),
                                    piv_len, AAD.data(), &AAD_len));
    std::array<uint8_t, OSCORE_AEAD_NONCE_LEN> nonce{};
    oc_oscore_AEAD_nonce(ctx_->recvid, ctx_->recvid_len, piv.data(), piv_len,
                         ctx_->commoniv, nonce.data(), nonce.size());
    EXPECT_EQ(0, oc_oscore_encrypt(payload.data(), plaintext_len,
                                   OSCORE_AEAD_TAG_LEN, ctx_->recvkey,
                                   OSCORE_KEY_LEN, nonce.data(), nonce.size(),
                                   AAD.data(), AAD_len, payload.data()));
    size_t payload_len = plaintext_len + OSCORE_AEAD_TAG_LEN;
    if (req.tamper) {
      payload[payload_len - 1] ^= 0xFF; // NOSONAR(cpp:S6022) CoAP payload
    }
    pkt.payload = payload.data();
    pkt.payload_len = static_cast<uint32_t>(payload_len);
    pkt.code = static_cast<uint8_t>(oscore_get_outer_code(&pkt));
    coap_set_header_oscore(&pkt, req.withPiv ? piv.data() : nullptr,
                           req.withPiv ? piv_len : 0,
                           req.withKid ? ctx_->recvid : nullptr,
                           req.withKid ? ctx_->recvid_len : 0, nullptr, 0);

    oc_message_t *msg = oc_allocate_message();
    EXPECT_NE(nullptr, msg);
    if (msg == nullptr) {
      return nullptr;
    }
    msg->length =
      oscore_serialize_message(&pkt, msg->data, oc_message_buffer_size(msg));
    EXPECT_LT(0, msg->length);
    msg->endpoint.flags = IPV4;
    msg->endpoint.device = 0;
    msg->endpoint.addr.ipv4.port = 5683;
    msg->endpoint.addr.ipv4.address[0] = 127;
    msg->endpoint.addr.ipv4.address[3] = 1;
    return msg;
  }

  static bool DropMessage(oc_process_event_t, oc_process_data_t data,
                          const void *user_data)
  {
    if (data != user_data) {
      return false;
    }
    oc_message_unref(static_cast<oc_message_t *>(data));
    return true;
  }

  struct ErrorResponse
  {
    std::optional<uint8_t> *code;
  };

  static bool DropErrorResponse(oc_process_event_t ev, oc_process_data_t data,
                                const void *user_data)
  {
    if (ev != oc_event_to_oc_process_event(OUTBOUND_NETWORK_EVENT)) {
      return false;
    }
    auto *msg = static_cast<oc_message_t *>(data);
    if (coap_packet_t pkt; coap_udp_parse_message(&pkt, msg->data, msg->length,
                                                  false) == COAP_NO_ERROR) {
      *static_cast<const ErrorResponse *>(user_data)->code = pkt.code;
    }
    oc_message_unref(msg);
    return true;
  }

  Result Receive(const OSCORERequest &req) const
  {
    oc_message_t *msg = CreateMessage(req);
    if (msg == nullptr) {
      return {};
    }
    // keep the message alive to check that a rejected message is released
    oc_message_add_ref(msg);
    oc_process_post_synch(&oc_oscore_handler,
                          oc_event_to_oc_process_event(INBOUND_OSCORE_EVENT),
                          msg);
    Result res{};
    // accepted messages are passed to the CoAP engine, rejected messages are
    // released
    res.accepted = oc_process_drop(&g_coap_engine, DropMessage, msg) > 0;
    if (!res.accepted) {
      EXPECT_EQ(1, msg->ref_count);
    }
    oc_message_unref(msg);
    ErrorResponse errorResponse{ &res.errorCode };
    oc_process_drop(&oc_message_buffer_handler, DropErrorResponse,
                    &errorResponse);
    return res;
  }

  oc_sec_cred_t cred_{};
  oc_oscore_context_t *ctx_{ nullptr };
};

TEST_F(TestOSCOREEngineReplay, AcceptRequest)
{
  auto res = Receive({ /*mid*/ 1, /*piv*/ 5 });
  EXPECT_TRUE(res.accepted);
  EXPECT_FALSE(res.errorCode.has_value());
  // the Partial IV of the verified request is added to the replay window
  EXPECT_TRUE(oc_oscore_replay_window_check(ctx_, 5));
  EXPECT_FALSE(oc_oscore_replay_window_check(ctx_, 6));
}

TEST_F(TestOSCOREEngineReplay, RejectReplayedRequest)
{
  ASSERT_TRUE(Receive({ /*mid*/ 1, /*piv*/ 5 }).accepted);

  // the same Partial IV in a new CoAP message is rejected
  auto res = Receive({ /*mid*/ 2, /*piv*/ 5 });
  EXPECT_FALSE(res.accepted);
  ASSERT_TRUE(res.errorCode.has_value());
  EXPECT_EQ(UNAUTHORIZED_4_01, *res.errorCode);

  // a newer Partial IV is accepted
  EXPECT_TRUE(Receive({ /*mid*/ 3, /*piv*/ 6 }).accepted);
  // a reordered older Partial IV inside the window is accepted once
  EXPECT_TRUE(Receive({ /*mid*/ 4, /*piv*/ 4 }).accepted);
  res = Receive({ /*mid*/ 5, /*piv*/ 4 });
  EXPECT_FALSE(res.accepted);
  ASSERT_TRUE(res.errorCode.has_value());
  EXPECT_EQ(UNAUTHORIZED_4_01, *res.errorCode);
}

TEST_F(TestOSCOREEngineReplay, RejectRequestOlderThanWindow)
{
  uint64_t highest = 100;
  ASSERT_TRUE(Receive({ /*mid*/ 1, highest }).accepted);
  auto res = Receive({ /*mid*/ 2, highest - OSCORE_REPLAY_WINDOW_SIZE });
  EXPECT_FALSE(res.accepted);
  ASSERT_TRUE(res.errorCode.has_value());
  EXPECT_EQ(UNAUTHORIZED_4_01, *res.errorCode);
}

TEST_F(TestOSCOREEngineReplay, FailedVerificationDoesNotUpdateWindow)
{
  OSCORERequest req{ /*mid*/ 1, /*piv*/ 7 };
  req.tamper = true;
  auto res = Receive(req);
  EXPECT_FALSE(res.accepted);
  ASSERT_TRUE(res.errorCode.has_value());
  EXPECT_EQ(BAD_REQUEST_4_00, *res.errorCode);
  EXPECT_FALSE(oc_oscore_replay_window_check(ctx_, 7));

  // the valid request with the same Partial IV is still accepted
  EXPECT_TRUE(Receive({ /*mid*/ 2, /*piv*/ 7 }).accepted);
  EXPECT_TRUE(oc_oscore_replay_window_check(ctx_, 7));
}

TEST_F(TestOSCOREEngineReplay, RejectRequestWithoutKid)
{
  OSCORERequest req{ /*mid*/ 1, /*piv*/ 5 };
  req.withKid = false;
  auto res = Receive(req);
  EXPECT_FALSE(res.accepted);
  ASSERT_TRUE(res.errorCode.has_value());
  EXPECT_EQ(BAD_OPTION_4_02, *res.errorCode);
  EXPECT_FALSE(oc_oscore_replay_window_check(ctx_, 5));
}

TEST_F(TestOSCOREEngineReplay, RejectRequestWithoutPartialIV)
{
  OSCORERequest req{ /*mid*/ 1, /*piv*/ 5 };
  req.withPiv = false;
  auto res = Receive(req);
  EXPECT_FALSE(res.accepted);
  ASSERT_TRUE(res.errorCode.has_value());
  EXPECT_EQ(BAD_OPTION_4_02, *res.errorCode);
}

TEST_F(TestOSCOREEngineReplay, ResponseWithoutKidAndPartialIV)
{
  // responses do not require kid and Partial IV, the response is rejected
  // because there is no matching request
  OSCORERequest req{ /*mid*/ 1, /*piv*/ 0 };
  req.withKid = false;
  req.withPiv = false;
  req.code = CONTENT_2_05;
  auto res = Receive(req);
  EXPECT_FALSE(res.accepted);
  ASSERT_TRUE(res.errorCode.has_value());
  EXPECT_EQ(UNAUTHORIZED_4_01, *res.errorCode);
}

#endif /* OC_SECURITY && OC_OSCORE */
