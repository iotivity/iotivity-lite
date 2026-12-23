/******************************************************************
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
 ******************************************************************/

#include "oc_config.h"

#if defined(OC_SECURITY) && defined(OC_TCP)

#include "api/oc_endpoint_internal.h"
#include "messaging/coap/signal_internal.h"
#include "oc_buffer.h"
#include "port/oc_log_internal.h"
#include "security/oc_pstat_internal.h"
#include "security/oc_tls_internal.h"
#include "tests/gtest/Device.h"
#include "tests/gtest/tls/DTLS.h"
#include "tests/gtest/tls/DTLSClient.h"

#include "gtest/gtest.h"

#include "mbedtls/build_info.h"

#if defined(MBEDTLS_NET_C) && defined(MBEDTLS_TIMING_C) && !defined(__MINGW32__)

#include <array>
#include <chrono>
#include <memory>
#include <string>
#include <vector>

static constexpr size_t kDeviceID{ 0 };

class TestTLSTCPWithServer : public testing::Test {
public:
  static void SetUpTestCase()
  {
    ASSERT_TRUE(oc::TestDevice::StartServer());
    oc_sec_get_pstat(kDeviceID)->s = OC_DOS_RFNOP;
  }

  static void TearDownTestCase() { oc::TestDevice::StopServer(); }

  void TearDown() override
  {
    oc_tls_close_peers(nullptr, nullptr);
    oc::TestDevice::Reset();
  }
};

namespace {

bool
retryIO(int ret)
{
  if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
    oc::TestDevice::PoolEventsMs(10);
    return true;
  }
  return false;
}

// connect the client running in this thread to the server: with static
// allocation mbedtls uses a global memory buffer that cannot be shared by
// threads
void
connectClient(oc::tls::DTLSClient &tls,
              std::chrono::steady_clock::time_point deadline)
{
#ifdef OC_IPV4
  // IPv6 loopback is not available in all environments
  unsigned flags = SECURED | TCP | IPV4;
  std::string host = "127.0.0.1"; // NOSONAR(cpp:S1313) loopback
#else                             /* !OC_IPV4 */
  unsigned flags = SECURED | TCP | IPV6;
  std::string host = "::1"; // NOSONAR(cpp:S1313) loopback
#endif                            /* OC_IPV4 */
  // the number of TLS peers can be limited (OC_MAX_TLS_PEERS), so the peers
  // of the previous tests must be closed
  oc_tls_close_peers(nullptr, nullptr);
  oc::TestDevice::PoolEventsMs(10);
  ASSERT_EQ(0, oc_tls_num_peers(kDeviceID));

  auto epOpt = oc::TestDevice::GetEndpoint(kDeviceID, flags, /*exclude*/ 0);
  ASSERT_TRUE(epOpt.has_value());
  auto ep = std::move(*epOpt);

  oc::tls::PreSharedKey psk = {
    0xD1, 0xD0, 0xDB, 0x1F, 0x8B, 0xB2, 0x40, 0x55,
    0x9B, 0x07, 0xB8, 0x76, 0x50, 0x7E, 0x25, 0xCF,
  };
  auto hint = oc::tls::AddPresharedKey(kDeviceID, psk);
  ASSERT_TRUE(hint.has_value());
  tls.SetPresharedKey(psk, *hint);

  ASSERT_LE(0, tls.Connect(host, static_cast<uint16_t>(oc_endpoint_port(&ep))));
  ASSERT_EQ(0, mbedtls_net_set_nonblock(tls.GetNetContext()));
  mbedtls_ssl_set_bio(tls.GetSSLContext(), tls.GetNetContext(),
                      mbedtls_net_send, mbedtls_net_recv, nullptr);
  int ret;
  do {
    ret = mbedtls_ssl_handshake(tls.GetSSLContext());
  } while (retryIO(ret) && std::chrono::steady_clock::now() < deadline);
  ASSERT_EQ(0, ret) << "handshake failed";
}

// read the expected data from the server
void
expectReceived(oc::tls::DTLSClient &tls, const std::vector<uint8_t> &expected,
               std::chrono::steady_clock::time_point deadline)
{
  std::vector<uint8_t> received{};
  std::array<uint8_t, 64> buf{};
  while (received.size() < expected.size() &&
         std::chrono::steady_clock::now() < deadline) {
    int ret = mbedtls_ssl_read(tls.GetSSLContext(), buf.data(), buf.size());
    if (retryIO(ret)) {
      continue;
    }
    ASSERT_LT(0, ret) << "read failed";
    received.insert(received.end(), buf.begin(), buf.begin() + ret);
  }
  EXPECT_EQ(expected, received);
}

int
captureSend(void *ctx, const unsigned char *buf, size_t len)
{
  auto *captured = static_cast<std::vector<uint8_t> *>(ctx);
  captured->insert(captured->end(), buf, buf + len);
  return static_cast<int>(len);
}

} // namespace

// several CoAP messages in one TLS record are processed one by one
TEST_F(TestTLSTCPWithServer, PipelinedMessages)
{
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  oc::tls::DTLSClient tls{ /*stream*/ true };
  ASSERT_NO_FATAL_FAILURE(connectClient(tls, deadline));

  // empty 7.02 Ping signal messages in one write; static builds have only a
  // few message buffers for both the requests and the responses
  constexpr size_t kCount = 2;
  std::vector<uint8_t> pings{};
  std::vector<uint8_t> pongs{};
  for (size_t i = 0; i < kCount; ++i) {
    pings.insert(pings.end(), { 0x00, PING_7_02 });
    pongs.insert(pongs.end(), { 0x00, PONG_7_03 });
  }
  int ret;
  do {
    ret = mbedtls_ssl_write(tls.GetSSLContext(), pings.data(), pings.size());
  } while (retryIO(ret) && std::chrono::steady_clock::now() < deadline);
  ASSERT_EQ(static_cast<int>(pings.size()), ret) << "write failed";

  // expect a 7.03 Pong signal message for each Ping
  expectReceived(tls, pongs, deadline);
}

// several TLS records in one TCP segment are processed one by one
TEST_F(TestTLSTCPWithServer, PipelinedRecords)
{
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  oc::tls::DTLSClient tls{ /*stream*/ true };
  ASSERT_NO_FATAL_FAILURE(connectClient(tls, deadline));

  // encrypt each empty 7.02 Ping signal message to its own TLS record and send
  // the records together
  constexpr size_t kCount = 2;
  std::vector<uint8_t> records{};
  std::vector<uint8_t> pongs{};
  mbedtls_ssl_set_bio(tls.GetSSLContext(), &records, captureSend, nullptr,
                      nullptr);
  for (size_t i = 0; i < kCount; ++i) {
    std::array<uint8_t, 2> ping{ 0x00, PING_7_02 };
    ASSERT_EQ(static_cast<int>(ping.size()),
              mbedtls_ssl_write(tls.GetSSLContext(), ping.data(), ping.size()));
    pongs.insert(pongs.end(), { 0x00, PONG_7_03 });
  }
  mbedtls_ssl_set_bio(tls.GetSSLContext(), tls.GetNetContext(),
                      mbedtls_net_send, mbedtls_net_recv, nullptr);
  size_t sent = 0;
  while (sent < records.size() && std::chrono::steady_clock::now() < deadline) {
    int ret = mbedtls_net_send(tls.GetNetContext(), records.data() + sent,
                               records.size() - sent);
    if (retryIO(ret)) {
      continue;
    }
    ASSERT_LT(0, ret) << "send failed";
    sent += static_cast<size_t>(ret);
  }
  ASSERT_EQ(records.size(), sent);

  // expect a 7.03 Pong signal message for each Ping
  expectReceived(tls, pongs, deadline);
}

#ifndef OC_DYNAMIC_ALLOCATION

// a received TLS record waits until a buffer for the decrypted message is
// released
TEST_F(TestTLSTCPWithServer, ReadAfterBufferReleased)
{
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  oc::tls::DTLSClient tls{ /*stream*/ true };
  ASSERT_NO_FATAL_FAILURE(connectClient(tls, deadline));
  std::array<uint8_t, 2> ping{ 0x00, PING_7_02 };
  auto sendPing = [&tls, &ping, deadline]() {
    int ret;
    do {
      ret = mbedtls_ssl_write(tls.GetSSLContext(), ping.data(), ping.size());
    } while (retryIO(ret) && std::chrono::steady_clock::now() < deadline);
    ASSERT_EQ(static_cast<int>(ping.size()), ret) << "write failed";
  };
  // after a message is processed, the peer has no buffer for the next one
  ASSERT_NO_FATAL_FAILURE(sendPing());
  ASSERT_NO_FATAL_FAILURE(expectReceived(tls, { 0x00, PONG_7_03 }, deadline));

  // keep a single incoming buffer free: it is used to receive the TLS record,
  // no buffer is left for the decrypted message
  // the buffers are released also when an assertion fails
  using MessagePtr = std::unique_ptr<oc_message_t, decltype(&oc_message_unref)>;
  std::vector<MessagePtr> held{};
  for (oc_message_t *msg = oc_allocate_message(); msg != nullptr;
       msg = oc_allocate_message()) {
    held.emplace_back(msg, &oc_message_unref);
  }
  ASSERT_FALSE(held.empty());
  held.pop_back();

  ASSERT_NO_FATAL_FAILURE(sendPing());
  oc::TestDevice::PoolEventsMs(100);

  held.clear();

  // expect a 7.03 Pong signal message
  expectReceived(tls, { 0x00, PONG_7_03 }, deadline);
}

#endif /* !OC_DYNAMIC_ALLOCATION */

#endif /* MBEDTLS_NET_C && MBEDTLS_TIMING_C && !__MINGW32__ */

#endif /* OC_SECURITY && OC_TCP */
