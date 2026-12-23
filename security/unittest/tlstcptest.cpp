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

// several CoAP messages in one TLS record are processed one by one
TEST_F(TestTLSTCPWithServer, PipelinedMessages)
{
#ifdef OC_IPV4
  // IPv6 loopback is not available in all environments
  unsigned flags = SECURED | TCP | IPV4;
  std::string host = "127.0.0.1";
#else  /* !OC_IPV4 */
  unsigned flags = SECURED | TCP | IPV6;
  std::string host = "::1";
#endif /* OC_IPV4 */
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

  oc::tls::DTLSClient tls{ /*stream*/ true };
  tls.SetPresharedKey(psk, *hint);

  // the client runs in this thread: with static allocation mbedtls uses a
  // global memory buffer that cannot be shared by threads
  ASSERT_LE(0, tls.Connect(host, static_cast<uint16_t>(oc_endpoint_port(&ep))));
  ASSERT_EQ(0, mbedtls_net_set_nonblock(tls.GetNetContext()));
  mbedtls_ssl_set_bio(tls.GetSSLContext(), tls.GetNetContext(),
                      mbedtls_net_send, mbedtls_net_recv, nullptr);
  auto retry = [](int ret) {
    if (ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
      oc::TestDevice::PoolEventsMs(10);
      return true;
    }
    return false;
  };
  auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
  int ret;
  do {
    ret = mbedtls_ssl_handshake(tls.GetSSLContext());
  } while (retry(ret) && std::chrono::steady_clock::now() < deadline);
  ASSERT_EQ(0, ret) << "handshake failed";

  // empty 7.02 Ping signal messages in one write; static builds have only a
  // few message buffers for both the requests and the responses
  constexpr size_t kCount = 2;
  std::vector<uint8_t> pings{};
  std::vector<uint8_t> pongs{};
  for (size_t i = 0; i < kCount; ++i) {
    pings.insert(pings.end(), { 0x00, PING_7_02 });
    pongs.insert(pongs.end(), { 0x00, PONG_7_03 });
  }
  do {
    ret = mbedtls_ssl_write(tls.GetSSLContext(), pings.data(), pings.size());
  } while (retry(ret) && std::chrono::steady_clock::now() < deadline);
  ASSERT_EQ(static_cast<int>(pings.size()), ret) << "write failed";

  // expect a 7.03 Pong signal message for each Ping
  std::vector<uint8_t> received{};
  std::array<uint8_t, 64> buf{};
  while (received.size() < pongs.size() &&
         std::chrono::steady_clock::now() < deadline) {
    ret = mbedtls_ssl_read(tls.GetSSLContext(), buf.data(), buf.size());
    if (retry(ret)) {
      continue;
    }
    ASSERT_LT(0, ret) << "read failed";
    received.insert(received.end(), buf.begin(), buf.begin() + ret);
  }

  EXPECT_EQ(pongs, received);
}

#endif /* MBEDTLS_NET_C && MBEDTLS_TIMING_C && !__MINGW32__ */

#endif /* OC_SECURITY && OC_TCP */
