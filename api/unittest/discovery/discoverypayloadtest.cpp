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

#include "util/oc_features.h"

#ifdef OC_CLIENT

#include "api/oc_discovery_internal.h"
#include "oc_endpoint.h"
#include "oc_uuid.h"
#include "tests/gtest/Device.h"

#include <cbor.h>
#include <gtest/gtest.h>

#include <array>
#include <string>
#include <vector>

class TestDiscoveryPayload : public testing::Test {
public:
  static void SetUpTestCase() { ASSERT_TRUE(oc::TestDevice::StartServer()); }

  static void TearDownTestCase() { oc::TestDevice::StopServer(); }

  struct Result
  {
    int count;
    std::string anchor;
    oc_uuid_t di;
  };

  static oc_discovery_flags_t onDiscovery(
    const char *anchor, const char *, oc_string_array_t, oc_interface_mask_t,
    const oc_endpoint_t *endpoint, oc_resource_properties_t,
    void *user_data) // NOSONAR(cpp:S5008) callback signature
  {
    auto *res = static_cast<Result *>(user_data);
    ++res->count;
    res->anchor = anchor;
    res->di = endpoint->di;
    return OC_CONTINUE_DISCOVERY;
  }

  static Result Process(const std::vector<uint8_t> &payload)
  {
    oc_endpoint_t ep{};
    ep.flags = IPV6;
    Result res{};
    oc_client_handler_t handler{};
    handler.discovery = onDiscovery;
    oc_discovery_process_payload(payload.data(), payload.size(), handler, &ep,
                                 &res);
    return res;
  }

  static std::vector<uint8_t> EncodeLink(const std::string &anchor,
                                         bool anchor_last = false)
  {
    std::array<uint8_t, 256> buf{};
    CborEncoder encoder;
    cbor_encoder_init(&encoder, buf.data(), buf.size(), 0);
    CborEncoder links;
    EXPECT_EQ(CborNoError, cbor_encoder_create_array(&encoder, &links, 1));
    CborEncoder link;
    EXPECT_EQ(CborNoError, cbor_encoder_create_map(&links, &link, 4));
    EXPECT_EQ(CborNoError, cbor_encode_text_stringz(&link, "href"));
    EXPECT_EQ(CborNoError, cbor_encode_text_stringz(&link, "/a"));
    if (!anchor_last) {
      EXPECT_EQ(CborNoError, cbor_encode_text_stringz(&link, "anchor"));
      EXPECT_EQ(CborNoError, cbor_encode_text_stringz(&link, anchor.c_str()));
    }
    EXPECT_EQ(CborNoError, cbor_encode_text_stringz(&link, "rt"));
    CborEncoder rt;
    EXPECT_EQ(CborNoError, cbor_encoder_create_array(&link, &rt, 1));
    EXPECT_EQ(CborNoError, cbor_encode_text_stringz(&rt, "x"));
    EXPECT_EQ(CborNoError, cbor_encoder_close_container(&link, &rt));
    EXPECT_EQ(CborNoError, cbor_encode_text_stringz(&link, "eps"));
    CborEncoder eps;
    EXPECT_EQ(CborNoError, cbor_encoder_create_array(&link, &eps, 1));
    CborEncoder eph;
    EXPECT_EQ(CborNoError, cbor_encoder_create_map(&eps, &eph, 1));
    EXPECT_EQ(CborNoError, cbor_encode_text_stringz(&eph, "ep"));
    EXPECT_EQ(CborNoError, cbor_encode_text_stringz(&eph, "coap://[::1]:1234"));
    EXPECT_EQ(CborNoError, cbor_encoder_close_container(&eps, &eph));
    EXPECT_EQ(CborNoError, cbor_encoder_close_container(&link, &eps));
    if (anchor_last) {
      EXPECT_EQ(CborNoError, cbor_encode_text_stringz(&link, "anchor"));
      EXPECT_EQ(CborNoError, cbor_encode_text_stringz(&link, anchor.c_str()));
    }
    EXPECT_EQ(CborNoError, cbor_encoder_close_container(&links, &link));
    EXPECT_EQ(CborNoError, cbor_encoder_close_container(&encoder, &links));
    size_t size = cbor_encoder_get_buffer_size(&encoder, buf.data());
    return { buf.data(), buf.data() + size };
  }
};

TEST_F(TestDiscoveryPayload, Anchor)
{
  std::string uuid = "12345678-1234-5678-1234-567812345678";
  auto res = Process(EncodeLink("ocf://" + uuid));
  EXPECT_EQ(1, res.count);
  std::array<char, OC_UUID_LEN> di{};
  oc_uuid_to_str(&res.di, di.data(), di.size());
  EXPECT_STREQ(uuid.c_str(), di.data());
}

TEST_F(TestDiscoveryPayload, ShortAnchor)
{
  oc_uuid_t empty{};
  for (const char *anchor :
       { "", "o", "ocf:/", "ocf://", "ocf://1", "ocf://1234" }) {
    auto res = Process(EncodeLink(anchor));
    EXPECT_EQ(1, res.count) << anchor;
    EXPECT_EQ(anchor, res.anchor);
    EXPECT_TRUE(oc_uuid_is_equal(empty, res.di)) << anchor;
  }
}

TEST_F(TestDiscoveryPayload, AnchorAfterEndpoints)
{
  std::string uuid = "12345678-1234-5678-1234-567812345678";
  auto res = Process(EncodeLink("ocf://" + uuid, true));
  EXPECT_EQ(1, res.count);
  std::array<char, OC_UUID_LEN> di{};
  oc_uuid_to_str(&res.di, di.data(), di.size());
  EXPECT_STREQ(uuid.c_str(), di.data());
}

TEST_F(TestDiscoveryPayload, InvalidAnchor)
{
  oc_uuid_t empty{};
  for (const char *anchor : {
         "ocf://::::::::::::::::::::::::::::::::",
         "ocf://1234567g-1234-5678-1234-567812345678",
         "ocf://12345678-1234-5678-1234-567812345678x",
       }) {
    auto res = Process(EncodeLink(anchor));
    EXPECT_EQ(1, res.count) << anchor;
    EXPECT_TRUE(oc_uuid_is_equal(empty, res.di)) << anchor;
  }
}

TEST_F(TestDiscoveryPayload, InvalidRoot)
{
  std::vector<std::vector<uint8_t>> payloads = {
    // {"x": 1} encoded in CBOR
    { 0xa1, 0x61, 'x', 0x01 },
    // {"x": "abc"} encoded in CBOR
    { 0xa1, 0x61, 'x', 0x63, 'a', 'b', 'c' },
    // {"links": 1} encoded in CBOR
    { 0xa1, 0x65, 'l', 'i', 'n', 'k', 's', 0x01 },
    // [1] encoded in CBOR
    { 0x81, 0x01 },
  };
  for (const auto &payload : payloads) {
    auto res = Process(payload);
    EXPECT_EQ(0, res.count);
  }
}

#endif /* OC_CLIENT */
