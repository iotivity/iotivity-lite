/******************************************************************
 *
 * Copyright (c) 2023 plgd.dev s.r.o.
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

#ifdef OC_SECURITY

#include "api/oc_core_res_internal.h"
#include "api/oc_endpoint_internal.h"
#include "api/oc_events_internal.h"
#include "oc_buffer.h"
#include "port/oc_clock.h"
#include "port/oc_log_internal.h"
#include "security/oc_pstat_internal.h"
#include "security/oc_tls_internal.h"
#include "tests/gtest/Device.h"
#include "tests/gtest/Endpoint.h"
#include "tests/gtest/tls/DTLS.h"
#include "tests/gtest/tls/DTLSClient.h"
#include "util/oc_macros_internal.h"

#include "gtest/gtest.h"

#include <atomic>
#include <string>
#include <vector>

// TODO: upgrade mingw, because on v10.2 std::thread doesn't work correctly
#if defined(__MINGW32__) && defined(__GNUC__) && (__GNUC__ < 12)
#define MINGW_WINTHREAD
#include <windows.h>
#else /* __MINGW32__ */
#include <thread>
#endif /* __MINGW32__ */

#include "mbedtls/build_info.h"

#if defined(MBEDTLS_NET_C) && defined(MBEDTLS_TIMING_C)

static constexpr size_t kDeviceID{ 0 };

class TestDTLSWithServer : public testing::Test {
public:
  static void SetUpTestCase()
  {
    ASSERT_TRUE(oc::TestDevice::StartServer());
    oc_sec_pstat_t *pstat = oc_sec_get_pstat(kDeviceID);
    pstat->s = OC_DOS_RFNOP;
  }

  static void TearDownTestCase() { oc::TestDevice::StopServer(); }

  void TearDown() override
  {
    oc_tls_close_peers(nullptr, nullptr);
    oc_sec_pstat_t *pstat = oc_sec_get_pstat(kDeviceID);
    pstat->s = OC_DOS_RFNOP;

    oc::TestDevice::Reset();
  }
};

enum class DTLS_STATUS : int {
  DTLS_INIT = 0,
  DTLS_HANDSHAKE_DONE = 1,
  DTLS_ERROR = -1,
};

struct DTLSData
{
  oc::tls::DTLSClient *client;
  const oc_endpoint_t *ep;
  std::atomic<DTLS_STATUS> *status;
};

#ifdef MINGW_WINTHREAD
static DWORD
dtls_thread_win32(void *data)
{
  DTLSData *obj = static_cast<DTLSData *>(data);
  OC_DBG("dtls helper thread started");
  if (!obj->client->ConnectWithHandshake(
        "::1", static_cast<uint16_t>(oc_endpoint_port(obj->ep)))) {
    obj->status->store(DTLS_STATUS::DTLS_ERROR);
    ADD_FAILURE();
    return -1;
  }
  obj->status->store(DTLS_STATUS::DTLS_HANDSHAKE_DONE);
  obj->client->Run();
  return 0;
}
#endif /* MINGW_WINTHREAD */

TEST_F(TestDTLSWithServer, DTLSInactivityMonitor)
{
  oc_clock_time_t timeout_default = oc_dtls_inactivity_timeout();
  oc_dtls_set_inactivity_timeout(OC_CLOCK_SECOND);

  // secured UDP endpoint (TCP endpoints are excluded)
  auto epOpt = oc::TestDevice::GetEndpoint(kDeviceID, SECURED, TCP);
  ASSERT_TRUE(epOpt.has_value());
  auto ep = std::move(*epOpt);

  oc::tls::PreSharedKey psk = {
    0xD1, 0xD0, 0xDB, 0x1F, 0x8B, 0xB2, 0x40, 0x55,
    0x9B, 0x07, 0xB8, 0x76, 0x50, 0x7E, 0x25, 0xCF,
  };
  auto hint = oc::tls::AddPresharedKey(kDeviceID, psk);
  ASSERT_TRUE(hint.has_value());

  std::atomic dtls_status{ DTLS_STATUS::DTLS_INIT };
  oc::tls::DTLSClient dtls{};
  dtls.SetPresharedKey(psk, *hint);
  DTLSData data{};
  data.client = &dtls;
  data.ep = &ep;
  data.status = &dtls_status;

#ifdef MINGW_WINTHREAD
  DWORD dtls_thread_id;
  HANDLE dtls_thread =
    CreateThread(nullptr, 0, dtls_thread_win32, &data, 0, &dtls_thread_id);
#else  /* !MINGW_WINTHREAD */
  std::thread dtls_thread{ [&data] {
    OC_DBG("DTLS helper thread started");
    if (!data.client->ConnectWithHandshake(
          "::1", static_cast<uint16_t>(oc_endpoint_port(data.ep)))) {
      data.status->store(DTLS_STATUS::DTLS_ERROR);
      GTEST_FAIL();
    }
    data.status->store(DTLS_STATUS::DTLS_HANDSHAKE_DONE);
    data.client->Run();
  } };
#endif /* MINGW_WINTHREAD */

  while (dtls_status.load() == DTLS_STATUS::DTLS_INIT) {
    oc::TestDevice::PoolEventsMs(50);
  }

  ASSERT_EQ(1, oc_tls_num_peers(kDeviceID));
  uint64_t timeout_msecs =
    (oc_dtls_inactivity_timeout() / OC_CLOCK_SECOND) * 1000;
  oc::TestDevice::PoolEventsMs(timeout_msecs * 2);
  EXPECT_EQ(0, oc_tls_num_peers(kDeviceID));

  dtls.Stop();
#ifdef MINGW_WINTHREAD
  WaitForSingleObject(dtls_thread, INFINITE);
  TerminateThread(dtls_thread, 0);
#else  /* !MINGW_WINTHREAD */
  dtls_thread.join();
#endif /* MINGW_WINTHREAD */

  /* restore defaults */
  oc_dtls_set_inactivity_timeout(timeout_default);
}

#ifndef MINGW_WINTHREAD

// connect and send only the ClientHello without a cookie
static bool
SendClientHelloWithoutCookie(oc::tls::DTLSClient &dtls, uint16_t port)
{
  if (dtls.Connect("::1", port) < 0) {
    return false;
  }
  mbedtls_ssl_context *ssl = dtls.GetSSLContext();
  while (ssl->state != MBEDTLS_SSL_SERVER_HELLO) {
    if (mbedtls_ssl_handshake_step(ssl) != 0) {
      return false;
    }
  }
  return true;
}

// the server must not keep a peer for a ClientHello without a valid cookie
TEST_F(TestDTLSWithServer, ClientHelloWithoutCookie)
{
  // secured UDP endpoint (TCP endpoints are excluded)
  auto epOpt = oc::TestDevice::GetEndpoint(kDeviceID, SECURED, TCP);
  ASSERT_TRUE(epOpt.has_value());
  auto ep = std::move(*epOpt);

  oc::tls::PreSharedKey psk = {
    0xD1, 0xD0, 0xDB, 0x1F, 0x8B, 0xB2, 0x40, 0x55,
    0x9B, 0x07, 0xB8, 0x76, 0x50, 0x7E, 0x25, 0xCF,
  };
  auto hint = oc::tls::AddPresharedKey(kDeviceID, psk);
  ASSERT_TRUE(hint.has_value());

  oc::tls::DTLSClient dtls{};
  dtls.SetPresharedKey(psk, *hint);

  std::atomic<bool> hello_sent{ false };
  std::atomic<bool> proceed{ false };
  std::atomic dtls_status{ DTLS_STATUS::DTLS_INIT };
  std::thread dtls_thread{ [&dtls, &ep, &hello_sent, &proceed, &dtls_status] {
    bool sent = SendClientHelloWithoutCookie(
      dtls, static_cast<uint16_t>(oc_endpoint_port(&ep)));
    if (!sent) {
      dtls_status.store(DTLS_STATUS::DTLS_ERROR);
    }
    hello_sent.store(true);
    if (!sent) {
      return;
    }
    while (!proceed.load()) {
      std::this_thread::yield();
    }
    // finish the handshake with the cookie
    dtls_status.store(dtls.Handshake() == 0 ? DTLS_STATUS::DTLS_HANDSHAKE_DONE
                                            : DTLS_STATUS::DTLS_ERROR);
  } };

  while (!hello_sent.load()) {
    oc::TestDevice::PoolEventsMs(10);
  }
  // HelloVerifyRequest has been sent and no state is kept
  oc::TestDevice::PoolEventsMs(200);
  EXPECT_EQ(0, oc_tls_num_peers(kDeviceID));

  proceed.store(true);
  while (dtls_status.load() == DTLS_STATUS::DTLS_INIT) {
    oc::TestDevice::PoolEventsMs(50);
  }
  dtls_thread.join();
  ASSERT_EQ(DTLS_STATUS::DTLS_HANDSHAKE_DONE, dtls_status.load());
  oc::TestDevice::PoolEventsMs(50);
  EXPECT_EQ(1, oc_tls_num_peers(kDeviceID));
}

#endif /* !MINGW_WINTHREAD */

static int
CaptureSend(void *ctx, const unsigned char *buf, size_t len)
{
  auto *out = static_cast<std::vector<unsigned char> *>(ctx);
  out->insert(out->end(), buf, buf + len);
  return static_cast<int>(len);
}

static int
NoReceive(void *, unsigned char *, size_t, uint32_t)
{
  return MBEDTLS_ERR_SSL_WANT_READ;
}

// the first flight of a client: a ClientHello without a cookie
static std::vector<unsigned char>
ClientHelloWithoutCookie()
{
  oc::tls::DTLSClient dtls{};
  oc::tls::PreSharedKey psk = {
    0xD1, 0xD0, 0xDB, 0x1F, 0x8B, 0xB2, 0x40, 0x55,
    0x9B, 0x07, 0xB8, 0x76, 0x50, 0x7E, 0x25, 0xCF,
  };
  auto hint = oc::tls::AddPresharedKey(kDeviceID, psk);
  if (!hint.has_value()) {
    return {};
  }
  dtls.SetPresharedKey(psk, *hint);
  std::vector<unsigned char> out{};
  mbedtls_ssl_context *ssl = dtls.GetSSLContext();
  mbedtls_ssl_set_bio(ssl, &out, CaptureSend, nullptr, NoReceive);
  while (ssl->state != MBEDTLS_SSL_SERVER_HELLO) {
    if (mbedtls_ssl_handshake_step(ssl) != 0) {
      return {};
    }
  }
  return out;
}

static oc_endpoint_t
ClientEndpoint(uint16_t port)
{
  std::string addr = "coaps://[::1]:" + std::to_string(port); // NOSONAR
  oc_endpoint_t ep = oc::endpoint::FromString(addr);
  ep.device = kDeviceID;
  return ep;
}

static oc_message_t *
EncryptedMessage(const oc_endpoint_t &ep,
                 const std::vector<unsigned char> &data)
{
  oc_message_t *msg = oc_allocate_message();
  if (msg == nullptr) {
    return nullptr;
  }
  memcpy(&msg->endpoint, &ep, sizeof(oc_endpoint_t));
  memcpy(msg->data, data.data(), data.size());
  msg->length = data.size();
  msg->encrypted = 1;
  return msg;
}

// the server peer is freed when the retried handshake sends a
// HelloVerifyRequest
TEST_F(TestDTLSWithServer, RetryHandshakeWithClientHelloWithoutCookie)
{
  auto hello = ClientHelloWithoutCookie();
  ASSERT_FALSE(hello.empty());

  oc_endpoint_t ep = ClientEndpoint(40001);
  oc_tls_peer_t *peer =
    oc_tls_add_or_get_peer(&ep, MBEDTLS_SSL_IS_SERVER, nullptr);
  ASSERT_NE(nullptr, peer);

  // the retry timer of the peer is not running, so the handshake is retried;
  // the peer waits for the ClientHello
  ASSERT_EQ(OC_PROCESS_ERR_OK,
            oc_process_post(&oc_tls_handler, OC_PROCESS_EVENT_TIMER, nullptr));
  oc::TestDevice::PoolEventsMs(50);
  ASSERT_EQ(peer, oc_tls_get_peer(&ep));

  oc_message_t *msg = EncryptedMessage(ep, hello);
  ASSERT_NE(nullptr, msg);
  oc_list_add(peer->recv_q, msg);
  oc_etimer_stop(&peer->timer.fin_timer);
  ASSERT_EQ(OC_PROCESS_ERR_OK,
            oc_process_post(&oc_tls_handler, OC_PROCESS_EVENT_TIMER, nullptr));
  oc::TestDevice::PoolEventsMs(50);
  EXPECT_EQ(nullptr, oc_tls_get_peer(&ep));
}

// mbedTLS handles the HelloVerifyRequest on the client side internally, the
// role of a server peer is changed to check that a client peer is not freed
// but its session is reset
TEST_F(TestDTLSWithServer, HelloVerifyRequiredForClientPeer)
{
  auto hello = ClientHelloWithoutCookie();
  ASSERT_FALSE(hello.empty());

  oc_endpoint_t ep = ClientEndpoint(40002);
  oc_tls_peer_t *peer =
    oc_tls_add_or_get_peer(&ep, MBEDTLS_SSL_IS_SERVER, nullptr);
  ASSERT_NE(nullptr, peer);
  peer->role = MBEDTLS_SSL_IS_CLIENT;
  oc_message_t *msg = EncryptedMessage(ep, hello);
  ASSERT_NE(nullptr, msg);
  ASSERT_EQ(OC_PROCESS_ERR_OK,
            oc_process_post(&oc_tls_handler,
                            oc_event_to_oc_process_event(UDP_TO_TLS_EVENT),
                            msg));
  oc::TestDevice::PoolEventsMs(50);
  // the session has been reset and the peer waits for the next message
  ASSERT_EQ(peer, oc_tls_get_peer(&ep));
  EXPECT_NE(MBEDTLS_SSL_HANDSHAKE_OVER, peer->ssl_ctx.state);
  EXPECT_EQ(nullptr, oc_list_head(peer->recv_q));

  // the retried handshake of the client peer fails with the same ClientHello
  // (the reset has removed the transport ID of the client)
  ASSERT_EQ(0, mbedtls_ssl_set_client_transport_id(
                 &peer->ssl_ctx,
                 reinterpret_cast<const unsigned char *>(&peer->endpoint.addr),
                 sizeof(peer->endpoint.addr)));
  msg = EncryptedMessage(ep, hello);
  ASSERT_NE(nullptr, msg);
  oc_list_add(peer->recv_q, msg);
  oc_etimer_stop(&peer->timer.fin_timer);
  ASSERT_EQ(OC_PROCESS_ERR_OK,
            oc_process_post(&oc_tls_handler, OC_PROCESS_EVENT_TIMER, nullptr));
  oc::TestDevice::PoolEventsMs(50);
  EXPECT_EQ(nullptr, oc_tls_get_peer(&ep));
}

#ifndef OC_DYNAMIC_ALLOCATION

static bool
DropEvent(oc_process_event_t ev, oc_process_data_t, const void *)
{
  return ev == OC_PROCESS_EVENT_CONTINUE;
}

// receive the message when the queue of the events is full
static void
ReceiveWithFullEventQueue(oc_message_t *msg)
{
  while (oc_process_post(&oc_tls_handler, OC_PROCESS_EVENT_CONTINUE, nullptr) ==
         OC_PROCESS_ERR_OK) {
  }
  oc_process_post_synch(&oc_tls_handler,
                        oc_event_to_oc_process_event(UDP_TO_TLS_EVENT), msg);
  EXPECT_LT(0, oc_process_drop(&oc_tls_handler, DropEvent, nullptr));
}

// a new peer is freed when the read of its message cannot be scheduled, an
// existing peer is kept
TEST_F(TestDTLSWithServer, ReceiveWhenReadCannotBeScheduled)
{
  auto hello = ClientHelloWithoutCookie();
  ASSERT_FALSE(hello.empty());

  oc_endpoint_t ep = ClientEndpoint(40003);
  oc_message_t *msg = EncryptedMessage(ep, hello);
  ASSERT_NE(nullptr, msg);
  ReceiveWithFullEventQueue(msg);
  EXPECT_EQ(nullptr, oc_tls_get_peer(&ep));

  oc_tls_peer_t *peer =
    oc_tls_add_or_get_peer(&ep, MBEDTLS_SSL_IS_SERVER, nullptr);
  ASSERT_NE(nullptr, peer);
  msg = EncryptedMessage(ep, hello);
  ASSERT_NE(nullptr, msg);
  ReceiveWithFullEventQueue(msg);
  ASSERT_EQ(peer, oc_tls_get_peer(&ep));
  EXPECT_EQ(msg, oc_list_head(peer->recv_q));
}

#endif /* !OC_DYNAMIC_ALLOCATION */

#endif /* MBEDTLS_NET_C && MBEDTLS_TIMING_C */

#endif /* OC_SECURITY */
