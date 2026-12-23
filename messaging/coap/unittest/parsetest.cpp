/****************************************************************************
 *
 * Copyright (c) 2026 plgd.dev s.r.o.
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
 ***************************************************************************/

#include "util/oc_features.h"

#include "api/oc_message_internal.h"
#include "messaging/coap/coap_internal.h"
#include "messaging/coap/constants.h"
#include "messaging/coap/engine_internal.h"
#include "messaging/coap/options_internal.h"
#include "oc_buffer.h"
#include "tests/gtest/Device.h"

#if defined(OC_SECURITY) && defined(OC_OSCORE)
#include "messaging/coap/oscore_constants.h"
#include "messaging/coap/oscore_internal.h"
#endif /* OC_SECURITY && OC_OSCORE */

#include "gtest/gtest.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <memory>
#include <vector>

using Bytes = std::vector<uint8_t>;

// copy the data to a buffer of the exact size, so that a read behind the data
// is detected by the sanitizers
static std::unique_ptr<uint8_t[]>
copyToExactBuffer(const Bytes &data)
{
  auto buf = std::make_unique<uint8_t[]>(data.empty() ? 1 : data.size());
  std::copy(data.begin(), data.end(), buf.get());
  return buf;
}

class TestCoapParse : public testing::Test {
public:
  static coap_status_t ParseUDP(const Bytes &data)
  {
    auto buf = copyToExactBuffer(data);
    coap_packet_t packet{};
    return coap_udp_parse_message(&packet, buf.get(), data.size(), false);
  }

#ifdef OC_TCP
  static coap_status_t ParseTCP(const Bytes &data)
  {
    auto buf = copyToExactBuffer(data);
    coap_packet_t packet{};
    return coap_tcp_parse_message(&packet, buf.get(), data.size(), false);
  }
#endif /* OC_TCP */
};

TEST_F(TestCoapParse, UDP)
{
  // CON GET, MID 0x1234, token 0x01, Uri-Path "a"
  EXPECT_EQ(COAP_NO_ERROR,
            ParseUDP({ 0x41, 0x01, 0x12, 0x34, 0x01, 0xb1, 'a' }));
}

TEST_F(TestCoapParse, UDP_FailShortHeader)
{
  EXPECT_EQ(BAD_REQUEST_4_00, ParseUDP({}));
  EXPECT_EQ(BAD_REQUEST_4_00, ParseUDP({ 0x40 }));
  EXPECT_EQ(BAD_REQUEST_4_00, ParseUDP({ 0x40, 0x01, 0x12 }));
}

TEST_F(TestCoapParse, UDP_FailTruncatedToken)
{
  // token length 8, no token bytes
  EXPECT_EQ(BAD_REQUEST_4_00, ParseUDP({ 0x48, 0x01, 0x12, 0x34 }));
  // token length 2, 1 token byte
  EXPECT_EQ(BAD_REQUEST_4_00, ParseUDP({ 0x42, 0x01, 0x12, 0x34, 0x01 }));
}

TEST_F(TestCoapParse, UDP_FailTruncatedOptionHeader)
{
  // extended delta (13) without the extended byte
  EXPECT_EQ(BAD_REQUEST_4_00, ParseUDP({ 0x40, 0x01, 0x12, 0x34, 0xd0 }));
  // extended delta (14) with only one of the two extended bytes
  EXPECT_EQ(BAD_REQUEST_4_00, ParseUDP({ 0x40, 0x01, 0x12, 0x34, 0xe0, 0x00 }));
  // extended length (13) without the extended byte
  EXPECT_EQ(BAD_REQUEST_4_00, ParseUDP({ 0x40, 0x01, 0x12, 0x34, 0x1d }));
  // extended length (14) with only one of the two extended bytes
  EXPECT_EQ(BAD_REQUEST_4_00, ParseUDP({ 0x40, 0x01, 0x12, 0x34, 0x1e, 0x00 }));
  // reserved length (15)
  EXPECT_EQ(BAD_REQUEST_4_00, ParseUDP({ 0x40, 0x01, 0x12, 0x34, 0x1f }));
  // option value exceeds the message
  EXPECT_EQ(BAD_REQUEST_4_00, ParseUDP({ 0x40, 0x01, 0x12, 0x34, 0xb2, 'a' }));
}

#ifdef OC_TCP

TEST_F(TestCoapParse, TCP)
{
  // length 2 (Uri-Path "a"), token length 1, GET
  EXPECT_EQ(COAP_NO_ERROR, ParseTCP({ 0x21, 0x01, 0x01, 0xb1, 'a' }));
}

TEST_F(TestCoapParse, TCP_FailTruncated)
{
  EXPECT_EQ(BAD_REQUEST_4_00, ParseTCP({}));
  // no code byte
  EXPECT_EQ(BAD_REQUEST_4_00, ParseTCP({ 0x00 }));
  // extended length (1 byte), no code byte
  EXPECT_EQ(BAD_REQUEST_4_00, ParseTCP({ 0xd0, 0x00 }));
  // token length 8, no token bytes
  EXPECT_EQ(BAD_REQUEST_4_00, ParseTCP({ 0x08, 0x01 }));
  // truncated option header
  EXPECT_EQ(BAD_REQUEST_4_00, ParseTCP({ 0x10, 0x01, 0xd0 }));
}

TEST_F(TestCoapParse, TCP_ExtendedLength)
{
  // 1 byte extended length: 13 + 0
  Bytes data{ 0xd0, 0x00, 0x01, 0xff };
  data.resize(data.size() + 12, 'a');
  EXPECT_EQ(COAP_NO_ERROR, ParseTCP(data));
  // 2 bytes extended length: 269 + 0
  data = { 0xe0, 0x00, 0x00, 0x01, 0xff };
  data.resize(data.size() + 268, 'a');
  EXPECT_EQ(COAP_NO_ERROR, ParseTCP(data));
  // token and options are counted out of the declared length
  data = { 0x24, 0x01, 0x01, 0x02, 0x03, 0x04, 0xb1, 'a' };
  EXPECT_EQ(COAP_NO_ERROR, ParseTCP(data));
}

TEST_F(TestCoapParse, TCP_FailDeclaredLength)
{
  // declared length 1, no data
  EXPECT_EQ(BAD_REQUEST_4_00, ParseTCP({ 0x10, 0x01 }));
  // declared length 13, only 12 bytes
  Bytes data{ 0xd0, 0x00, 0x01, 0xff };
  data.resize(data.size() + 11, 'a');
  EXPECT_EQ(BAD_REQUEST_4_00, ParseTCP(data));
  // maximal 4 bytes extended length
  EXPECT_EQ(BAD_REQUEST_4_00,
            ParseTCP({ 0xf0, 0xff, 0xff, 0xff, 0xff, 0x01, 0xff, 'a' }));
}

TEST_F(TestCoapParse, TCP_IgnoreDataAfterMessage)
{
  // only the declared message is parsed, the data after it are ignored
  EXPECT_EQ(COAP_NO_ERROR, ParseTCP({ 0x00, 0x01, 0xd0 }));
  EXPECT_EQ(COAP_NO_ERROR, ParseTCP({ 0x00, 0x01, 0x00, 0x01 }));
  // an invalid option after the declared message is not parsed
  EXPECT_EQ(COAP_NO_ERROR, ParseTCP({ 0x00, 0x01, 0xf0 }));
}

TEST_F(TestCoapParse, TCP_LengthHeaderSize)
{
  EXPECT_EQ(1, coap_tcp_get_length_header_size(0x00));
  EXPECT_EQ(1, coap_tcp_get_length_header_size(0xc8));
  EXPECT_EQ(2, coap_tcp_get_length_header_size(0xd0));
  EXPECT_EQ(3, coap_tcp_get_length_header_size(0xe0));
  EXPECT_EQ(5, coap_tcp_get_length_header_size(0xf0));
}

#endif /* OC_TCP */

#if defined(OC_SECURITY) && defined(OC_OSCORE)

static int
parseOSCOREOption(const Bytes &option, coap_packet_t *packet)
{
  auto buf = copyToExactBuffer(option);
  return coap_parse_oscore_option(packet, buf.get(), option.size());
}

TEST_F(TestCoapParse, OSCOREOption)
{
  coap_packet_t packet{};
  // partial IV of 5 bytes, kid context of 2 bytes, kid of 1 byte
  ASSERT_EQ(
    0, parseOSCOREOption({ 0x1d, 1, 2, 3, 4, 5, 2, 0xa, 0xb, 0xc }, &packet));
  EXPECT_EQ(OSCORE_PIV_LEN, packet.piv_len);
  EXPECT_EQ(2, packet.kid_ctx_len);
  EXPECT_EQ(1, packet.kid_len);
}

TEST_F(TestCoapParse, OSCOREOption_FailPartialIV)
{
  coap_packet_t packet{};
  // n = 6 and n = 7 are reserved
  EXPECT_EQ(-1, parseOSCOREOption({ 0x06, 1, 2, 3, 4, 5, 6 }, &packet));
  EXPECT_EQ(-1, parseOSCOREOption({ 0x07, 1, 2, 3, 4, 5, 6, 7 }, &packet));
  // the partial IV exceeds the option
  EXPECT_EQ(-1, parseOSCOREOption({ 0x05, 1, 2 }, &packet));
  EXPECT_EQ(0, packet.piv_len);
}

TEST_F(TestCoapParse, OSCOREOption_FailKidContext)
{
  coap_packet_t packet{};
  // the kid context length is missing
  EXPECT_EQ(-1, parseOSCOREOption({ 0x11, 1 }, &packet));
  // the kid context exceeds the option
  EXPECT_EQ(-1, parseOSCOREOption({ 0x11, 1, 4, 0xa }, &packet));
}

TEST_F(TestCoapParse, OSCOREInnerMessage_FailEmpty)
{
  coap_packet_t packet{};
  std::array<uint8_t, 1> data{};
  EXPECT_EQ(BAD_REQUEST_4_00,
            oscore_parse_inner_message(data.data(), 0, &packet));
}

class TestCoapParseWithServer : public testing::Test {
public:
  void SetUp() override { ASSERT_TRUE(oc::TestDevice::StartServer()); }

  void TearDown() override { oc::TestDevice::StopServer(); }

  static oc_message_t *NewMessage(const Bytes &data, transport_flags flags)
  {
    oc_message_t *msg = oc_allocate_message();
    if (msg == nullptr) {
      return nullptr;
    }
    memcpy(msg->data, data.data(), data.size());
    msg->length = data.size();
    msg->endpoint.flags = flags;
    return msg;
  }
};

TEST_F(TestCoapParseWithServer, IsOSCOREMessage)
{
  // OSCORE option (number 9) with flags 0x00 followed by Uri-Path "a"
  oc_message_t *msg =
    NewMessage({ 0x40, 0x01, 0x12, 0x34, 0x91, 0x00, 0x21, 'a' }, IPV6);
  ASSERT_NE(nullptr, msg);
  EXPECT_TRUE(oscore_is_oscore_message(msg));
  oc_message_unref(msg);
}

TEST_F(TestCoapParseWithServer, IsOSCOREMessage_FailTruncated)
{
  std::vector<Bytes> messages = {
    { 0x40, 0x01 },
    // token length 8, no token bytes
    { 0x48, 0x01, 0x12, 0x34 },
    // truncated extended option delta
    { 0x40, 0x01, 0x12, 0x34, 0xe0, 0x00 },
  };
  for (const auto &data : messages) {
    oc_message_t *msg = NewMessage(data, IPV6);
    ASSERT_NE(nullptr, msg);
    EXPECT_FALSE(oscore_is_oscore_message(msg));
    coap_packet_t packet{};
    EXPECT_NE(COAP_NO_ERROR, oscore_parse_outer_message(msg, &packet));
    oc_message_unref(msg);
  }
}

TEST_F(TestCoapParseWithServer, OSCOREOuterMessage_FailShortCiphertext)
{
  // OSCORE option (number 9) with flags 0x00, payload marker and ciphertext
  Bytes header = { 0x40, 0x02, 0x12, 0x34, 0x91, 0x00, 0xff };
  Bytes ciphertext(OSCORE_AEAD_TAG_LEN, 0xaa);
  Bytes data = header;
  data.insert(data.end(), ciphertext.begin(), ciphertext.end());
  oc_message_t *msg = NewMessage(data, IPV6);
  ASSERT_NE(nullptr, msg);
  coap_packet_t packet{};
  EXPECT_EQ(COAP_NO_ERROR, oscore_parse_outer_message(msg, &packet));
  oc_message_unref(msg);

  // the ciphertext is shorter than the authentication tag
  data.pop_back();
  msg = NewMessage(data, IPV6);
  ASSERT_NE(nullptr, msg);
  packet = {};
  EXPECT_EQ(BAD_REQUEST_4_00, oscore_parse_outer_message(msg, &packet));
  oc_message_unref(msg);
}

#ifdef OC_TCP
TEST_F(TestCoapParseWithServer, IsOSCOREMessageTCP)
{
  // OSCORE option (number 9) with flags 0x00 followed by Uri-Path "a"
  oc_message_t *msg = NewMessage({ 0x40, 0x01, 0x91, 0x00, 0x21, 'a' }, TCP);
  ASSERT_NE(nullptr, msg);
  EXPECT_TRUE(oscore_is_oscore_message(msg));
  oc_message_unref(msg);
}

TEST_F(TestCoapParseWithServer, IsOSCOREMessageTCP_FailDeclaredLength)
{
  std::vector<Bytes> messages = {
    // declared length 4, only 2 bytes
    { 0x40, 0x01, 0x91, 0x00 },
    // maximal 4 bytes extended length
    { 0xf0, 0xff, 0xff, 0xff, 0xff, 0x01, 0x91, 0x00 },
  };
  for (const auto &data : messages) {
    oc_message_t *msg = NewMessage(data, TCP);
    ASSERT_NE(nullptr, msg);
    EXPECT_FALSE(oscore_is_oscore_message(msg));
    coap_packet_t packet{};
    EXPECT_NE(COAP_NO_ERROR, oscore_parse_outer_message(msg, &packet));
    oc_message_unref(msg);
  }

  // the OSCORE option is behind the declared message
  oc_message_t *msg = NewMessage({ 0x00, 0x01, 0x91, 0x00 }, TCP);
  ASSERT_NE(nullptr, msg);
  EXPECT_FALSE(oscore_is_oscore_message(msg));
  oc_message_unref(msg);
}
#endif /* OC_TCP */

#endif /* OC_SECURITY && OC_OSCORE */

#if defined(OC_TCP) && defined(OC_BLOCK_WISE)

class TestCoapEngineWithServer : public testing::Test {
public:
  void SetUp() override { ASSERT_TRUE(oc::TestDevice::StartServer()); }

  void TearDown() override { oc::TestDevice::StopServer(); }

  static void Process(const Bytes &data)
  {
    oc_message_t *msg = oc_allocate_message();
    ASSERT_NE(nullptr, msg);
    memcpy(msg->data, data.data(), data.size());
    msg->length = data.size();
    msg->endpoint.flags = static_cast<transport_flags>(IPV6 | TCP);
    coap_process_inbound_message(msg);
    oc_message_unref(msg);
  }
};

// a TCP message with a block option is rejected without using the state of
// the previously processed message
TEST_F(TestCoapEngineWithServer, TCPMessageWithBlockOption)
{
  // GET with a Block1 option as the first message
  Process({ 0x30, 0x01, 0xd1, 0x0e, 0x06 });
  // GET /oic/res and then the GET with the Block1 option
  Process({ 0x80, 0x01, 0xb3, 'o', 'i', 'c', 0x03, 'r', 'e', 's' });
  Process({ 0x30, 0x01, 0xd1, 0x0e, 0x06 });
}

#endif /* OC_TCP && OC_BLOCK_WISE */
