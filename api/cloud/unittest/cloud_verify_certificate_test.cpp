/****************************************************************************
 *
 * Copyright (c) 2026 plgd.dev s.r.o.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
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
 ****************************************************************************/

#include "oc_config.h"

#if defined(OC_SECURITY) && defined(OC_PKI) && defined(OC_CLIENT) &&           \
  (defined(OC_DYNAMIC_ALLOCATION) || defined(OC_TEST))

#include "api/cloud/oc_cloud_access_internal.h"
#include "api/cloud/oc_cloud_context_internal.h"
#include "api/cloud/oc_cloud_internal.h"
#include "oc_cloud.h"
#include "oc_uuid.h"
#include "security/oc_certs_internal.h"
#include "security/oc_pstat_internal.h"
#include "security/oc_tls_internal.h"
#include "tests/gtest/Device.h"
#include "tests/gtest/Endpoint.h"
#include "tests/gtest/KeyPair.h"
#include "tests/gtest/PKI.h"

#include "gtest/gtest.h"
#include "mbedtls/x509_crt.h"

#include <array>
#include <string>
#include <vector>

static constexpr size_t kDeviceID{ 0 };

class TestCloudVerifyCertificate : public testing::Test {
public:
  static void SetUpTestCase()
  {
    ASSERT_TRUE(oc::TestDevice::StartServer());
    // peers are created only in the RFNOP state
    oc_sec_get_pstat(kDeviceID)->s = OC_DOS_RFNOP;

    auto root_kp = oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1);
    auto kp = oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1);
    s_cert_pem = oc::pki::GeneratIdentityCertificate(kp, root_kp);
    ASSERT_FALSE(s_cert_pem.empty());
  }

  static void TearDownTestCase()
  {
    s_cert_pem.clear();
    oc::TestDevice::StopServer();
  }

  void SetUp() override
  {
    mbedtls_x509_crt_init(&crt_);
    ASSERT_EQ(
      0, mbedtls_x509_crt_parse(&crt_, s_cert_pem.data(), s_cert_pem.size()));
    std::array<char, OC_UUID_LEN> uuid{};
    ASSERT_TRUE(oc_certs_extract_CN_for_UUID(&crt_, uuid.data(), uuid.size()));
    cert_uuid_ = uuid.data();

    oc_endpoint_t ep = oc::endpoint::FromString("coaps://[ff02::43]:1338");
    ep.device = kDeviceID;
    peer_ = oc_tls_add_or_get_peer(&ep, MBEDTLS_SSL_IS_SERVER, nullptr);
    ASSERT_NE(nullptr, peer_);
  }

  void TearDown() override
  {
    mbedtls_x509_crt_free(&crt_);
    oc_tls_close_peers(nullptr, nullptr);
    oc_cloud_context_clear(oc_cloud_get_context(kDeviceID), false);
    oc::TestDevice::Reset();
  }

  static void SetServerID(const std::string &sid)
  {
    oc_cloud_context_t *ctx = oc_cloud_get_context(kDeviceID);
    ASSERT_NE(nullptr, ctx);
    ASSERT_EQ(0, oc_cloud_provision_conf_resource(ctx, "coaps+tcp://[::1]:5684",
                                                  "access_token", sid.c_str(),
                                                  "auth_provider"));
  }

  static std::vector<unsigned char> s_cert_pem;
  mbedtls_x509_crt crt_{};
  std::string cert_uuid_{};
  oc_tls_peer_t *peer_{ nullptr };
};

std::vector<unsigned char> TestCloudVerifyCertificate::s_cert_pem{};

TEST_F(TestCloudVerifyCertificate, MatchingServerID)
{
  SetServerID(cert_uuid_);
  uint32_t flags = 0;
  EXPECT_EQ(0, oc_cloud_verify_certificate(peer_, &crt_, 0, &flags));
  oc_uuid_t uuid{};
  oc_str_to_uuid(cert_uuid_.c_str(), &uuid);
  EXPECT_TRUE(oc_uuid_is_equal(uuid, peer_->uuid));
}

TEST_F(TestCloudVerifyCertificate, MismatchingServerID)
{
  oc_uuid_t sid{};
  oc_gen_uuid(&sid);
  std::array<char, OC_UUID_LEN> sid_str{};
  oc_uuid_to_str(&sid, sid_str.data(), sid_str.size());
  ASSERT_STRNE(cert_uuid_.c_str(), sid_str.data());
  SetServerID(sid_str.data());
  uint32_t flags = 0;
  EXPECT_EQ(-1, oc_cloud_verify_certificate(peer_, &crt_, 0, &flags));
  // only the end-entity certificate carries the identity of the cloud
  EXPECT_EQ(0, oc_cloud_verify_certificate(peer_, &crt_, 1, &flags));
}

TEST_F(TestCloudVerifyCertificate, CertificateWithoutUUID)
{
  // the Common Name of a root certificate does not contain a UUID, so the
  // peer gets the wildcard UUID, which must not match a configured server id
  auto kp = oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1);
  auto pem = oc::pki::GenerateRootCertificate(kp);
  ASSERT_FALSE(pem.empty());
  mbedtls_x509_crt crt;
  mbedtls_x509_crt_init(&crt);
  ASSERT_EQ(0, mbedtls_x509_crt_parse(&crt, pem.data(), pem.size()));

  SetServerID(cert_uuid_);
  uint32_t flags = 0;
  EXPECT_EQ(-1, oc_cloud_verify_certificate(peer_, &crt, 0, &flags));
  mbedtls_x509_crt_free(&crt);
}

TEST_F(TestCloudVerifyCertificate, WildcardServerID)
{
  // a sid of "*" (accepted by the conf resource) identifies no cloud, so it is
  // handled like an unset sid
  oc_cloud_context_t *ctx = oc_cloud_get_context(kDeviceID);
  ASSERT_NE(nullptr, ctx);
  oc_cloud_conf_update_t data{};
  oc_string_t server{};
  oc_new_string(&server, "coaps+tcp://[::1]:5684",
                OC_CHAR_ARRAY_LEN("coaps+tcp://[::1]:5684"));
  data.ci_server = &server;
  ASSERT_EQ(1, oc_str_to_uuid_v1("*", 1, &data.sid));
  bool ok = cloud_set_cloudconf(ctx, &data);
  oc_free_string(&server);
  ASSERT_TRUE(ok);
  const oc_uuid_t *sid = oc_cloud_get_server_id(ctx);
  ASSERT_NE(nullptr, sid);
  ASSERT_EQ('*', sid->id[0]);

  auto kp = oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1);
  auto pem = oc::pki::GenerateRootCertificate(kp);
  ASSERT_FALSE(pem.empty());
  mbedtls_x509_crt crt;
  mbedtls_x509_crt_init(&crt);
  ASSERT_EQ(0, mbedtls_x509_crt_parse(&crt, pem.data(), pem.size()));
  uint32_t flags = 0;
  EXPECT_EQ(0, oc_cloud_verify_certificate(peer_, &crt, 0, &flags));
  mbedtls_x509_crt_free(&crt);
}

TEST_F(TestCloudVerifyCertificate, ServerIDStartingWithWildcardByte)
{
  // the first byte of a valid UUID can be the value of '*' of the wildcard
  oc_uuid_t uuid{};
  oc_gen_uuid(&uuid);
  uuid.id[0] = '*';
  auto root_kp = oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1);
  auto kp = oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1);
  auto pem = oc::pki::GeneratIdentityCertificate(kp, root_kp, uuid);
  ASSERT_FALSE(pem.empty());
  mbedtls_x509_crt crt;
  mbedtls_x509_crt_init(&crt);
  ASSERT_EQ(0, mbedtls_x509_crt_parse(&crt, pem.data(), pem.size()));

  std::array<char, OC_UUID_LEN> uuid_str{};
  oc_uuid_to_str(&uuid, uuid_str.data(), uuid_str.size());
  SetServerID(uuid_str.data());
  uint32_t flags = 0;
  EXPECT_EQ(0, oc_cloud_verify_certificate(peer_, &crt, 0, &flags));
  mbedtls_x509_crt_free(&crt);
}

TEST_F(TestCloudVerifyCertificate, ReuseConnection)
{
  SetServerID(cert_uuid_);
  uint32_t flags = 0;
  ASSERT_EQ(0, oc_cloud_verify_certificate(peer_, &crt_, 0, &flags));

  // not connected
  EXPECT_FALSE(oc_cloud_tls_peer_usable(peer_));

  // simulate an established client connection
  int role = peer_->role;
  int state = peer_->ssl_ctx.state;
  peer_->role = MBEDTLS_SSL_IS_CLIENT;
  peer_->ssl_ctx.state = MBEDTLS_SSL_HANDSHAKE_OVER;
  EXPECT_TRUE(oc_cloud_tls_peer_usable(peer_));

  // the cloud server id has changed since the handshake
  oc_uuid_t sid{};
  oc_gen_uuid(&sid);
  std::array<char, OC_UUID_LEN> sid_str{};
  oc_uuid_to_str(&sid, sid_str.data(), sid_str.size());
  SetServerID(sid_str.data());
  EXPECT_FALSE(oc_cloud_tls_peer_usable(peer_));

  peer_->role = role;
  peer_->ssl_ctx.state = state;
}

TEST_F(TestCloudVerifyCertificate, ServerIDNotSet)
{
  uint32_t flags = 0;
  EXPECT_EQ(0, oc_cloud_verify_certificate(peer_, &crt_, 0, &flags));
}

#endif /* OC_SECURITY && OC_PKI && OC_CLIENT && (OC_DYNAMIC_ALLOCATION ||      \
          OC_TEST) */
