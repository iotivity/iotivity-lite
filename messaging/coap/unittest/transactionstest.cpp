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

#include "api/oc_message_internal.h"
#include "messaging/coap/coap_internal.h"
#include "messaging/coap/engine_internal.h"
#include "messaging/coap/transactions_internal.h"
#include "oc_api.h"
#include "tests/gtest/Device.h"
#include "tests/gtest/Endpoint.h"

#ifdef OC_CLIENT
#include "api/client/oc_client_cb_internal.h"
#endif /* OC_CLIENT */

#ifdef OC_BLOCK_WISE
#include "api/oc_blockwise_internal.h"
#endif /* OC_BLOCK_WISE */

#include "gtest/gtest.h"

#include <array>
#include <string>
#include <vector>

class TestTransactionsWithServer : public testing::Test {
public:
  static void SetUpTestCase() { ASSERT_TRUE(oc::TestDevice::StartServer()); }

  static void TearDownTestCase() { oc::TestDevice::StopServer(); }
};

TEST_F(TestTransactionsWithServer, GetByMid)
{
  oc_endpoint_t ep1 = oc::endpoint::FromString("coap://[::1]:42");
  oc_endpoint_t ep2 = oc::endpoint::FromString("coap://[::1]:43");
  uint16_t mid = coap_get_mid();
  coap_transaction_t *t = coap_new_transaction(mid, nullptr, 0, &ep1);
  ASSERT_NE(nullptr, t);

  EXPECT_EQ(t, coap_get_transaction_by_mid(mid, &ep1));
  // different peer
  EXPECT_EQ(nullptr, coap_get_transaction_by_mid(mid, &ep2));
  // different message id
  EXPECT_EQ(nullptr, coap_get_transaction_by_mid(mid + 1, &ep1));

  coap_clear_transaction(t);
  EXPECT_EQ(nullptr, coap_get_transaction_by_mid(mid, &ep1));
}

TEST_F(TestTransactionsWithServer, GetByToken)
{
  oc_endpoint_t ep1 = oc::endpoint::FromString("coap://[::1]:42");
  oc_endpoint_t ep2 = oc::endpoint::FromString("coap://[::1]:43");
  std::array<uint8_t, 4> token{ 1, 2, 3, 4 };
  coap_transaction_t *t =
    coap_new_transaction(coap_get_mid(), token.data(), token.size(), &ep1);
  ASSERT_NE(nullptr, t);

  EXPECT_EQ(t, coap_get_transaction_by_token(token.data(), token.size(), &ep1));
  // different peer
  EXPECT_EQ(nullptr,
            coap_get_transaction_by_token(token.data(), token.size(), &ep2));
  // different token
  std::array<uint8_t, 4> other{ 1, 2, 3, 5 };
  EXPECT_EQ(nullptr,
            coap_get_transaction_by_token(other.data(), other.size(), &ep1));

  coap_clear_transaction(t);
}

#if defined(OC_CLIENT) && defined(OC_BLOCK_WISE)

// a response with the message ID of a pending block-wise request sent by
// another peer must not be matched with the request
TEST_F(TestTransactionsWithServer, BlockwiseRequestFromOtherPeer)
{
  oc_endpoint_t peer = oc::endpoint::FromString("coap://[::1]:42");
  oc_endpoint_t other = oc::endpoint::FromString("coap://[::1]:43");

  auto handler = [](oc_client_response_t *) {
    // no response is expected
  };
  ASSERT_TRUE(oc_init_post("/a", &peer, nullptr, handler, HIGH_QOS, nullptr));
  oc_rep_start_root_object();
  std::string value(OC_BLOCK_SIZE * 2, 'a');
  oc_rep_set_text_string(root, v, value.c_str());
  oc_rep_end_root_object();
  ASSERT_TRUE(oc_do_post());

  const oc_client_cb_t *cb = oc_ri_get_client_cb("/a", &peer, OC_POST);
  ASSERT_NE(nullptr, cb);
  oc_blockwise_state_t *request =
    oc_blockwise_find_request_buffer_by_client_cb(&peer, cb);
  ASSERT_NE(nullptr, request);
  uint16_t mid = request->mid;
  EXPECT_EQ(request, oc_blockwise_find_request_buffer_by_mid(mid, &peer));
  EXPECT_EQ(nullptr, oc_blockwise_find_request_buffer_by_mid(mid, &other));
  const coap_transaction_t *transaction =
    coap_get_transaction_by_mid(mid, &peer);
  ASSERT_NE(nullptr, transaction);

  // ACK 4.13 Request Entity Too Large without a token from the other peer
  std::vector<uint8_t> data = { 0x60, 0x8d, static_cast<uint8_t>(mid >> 8),
                                static_cast<uint8_t>(mid) };
  oc_message_t *msg = oc_allocate_message();
  ASSERT_NE(nullptr, msg);
  memcpy(msg->data, data.data(), data.size());
  msg->length = data.size();
  msg->endpoint = other;
  coap_process_inbound_message(msg);
  oc_message_unref(msg);

  // the exchange with the peer is not affected
  EXPECT_EQ(request, oc_blockwise_find_request_buffer_by_mid(mid, &peer));
  EXPECT_EQ(transaction, coap_get_transaction_by_mid(mid, &peer));

  // no block was sent to the other peer
  for (uint16_t i = 1; i < 16; ++i) {
    EXPECT_EQ(nullptr, coap_get_transaction_by_mid(
                         static_cast<uint16_t>(mid + i), &other));
  }

  oc_ri_free_client_cbs_by_endpoint_v1(&peer, OC_CANCELLED);
}

#endif /* OC_CLIENT && OC_BLOCK_WISE */
