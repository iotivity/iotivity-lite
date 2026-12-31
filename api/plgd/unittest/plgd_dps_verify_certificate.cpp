/****************************************************************************
 *
 * Copyright (c) 2022-2024 plgd.dev, s.r.o.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"),
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
 * either express or implied. See the License for the specific
 * language governing permissions and limitations under the License.
 *
 ****************************************************************************/

#include "util/oc_features.h"

#ifdef OC_HAS_FEATURE_PLGD_DEVICE_PROVISIONING

#include "api/plgd/device-provisioning-client/plgd_dps_endpoint_internal.h"
#include "api/plgd/device-provisioning-client/plgd_dps_verify_certificate_internal.h"
#include "plgd_dps_test.h"
#include "port/oc_random.h"
#include "security/oc_entropy_internal.h"
#include "security/oc_obt_internal.h"
#include "security/oc_pstat_internal.h"
#include "security/oc_tls_internal.h"
#include "tests/gtest/Device.h"
#include "tests/gtest/KeyPair.h"

#include "gtest/gtest.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/md.h"
#include "mbedtls/pk.h"
#include "mbedtls/x509_crt.h"

#include <algorithm>
#include <array>
#include <cstdlib>
#include <string>
#include <vector>

static constexpr size_t kDeviceID = 0;

class TestVerifyCertificate : public testing::Test {};

TEST_F(TestVerifyCertificate, AllocateVerifyCertificateData)
{
  dps_verify_certificate_data_free(nullptr);

  oc_pki_user_data_t pud{};
  pud.data = malloc(42);
  pud.free = free;

  dps_verify_certificate_data_t *dvcd =
    dps_verify_certificate_data_new({ pud, nullptr });

  dps_verify_certificate_data_free(dvcd);
}

TEST_F(TestVerifyCertificate, VerifyCertificate_FailInvalidDevice)
{
  oc_tls_peer_t peer{};
  peer.endpoint.device = 42;
  mbedtls_x509_crt crt{};
  uint32_t flags{};
  EXPECT_EQ(-1, dps_verify_certificate(&peer, &crt, 0, &flags));
}

TEST_F(TestVerifyCertificate, VerifyCertificate_FailMissingPeerContext)
{
  auto ctx = dps::make_unique_context(kDeviceID);
  dps_context_list_add(ctx.get());

  oc_tls_peer_t peer{};
  peer.endpoint.device = kDeviceID;
  mbedtls_x509_crt crt{};
  uint32_t flags{};
  EXPECT_EQ(-1, dps_verify_certificate(&peer, &crt, 0, &flags));

  dps_context_list_remove(ctx.get());
}

TEST_F(TestVerifyCertificate, VerifyCertificate_FailInvalidFingerprint)
{
  auto ctx = dps::make_unique_context(kDeviceID);
  dps_context_list_add(ctx.get());

  oc_tls_peer_t peer{};
  peer.endpoint.device = kDeviceID;
  dps_verify_certificate_data_t vcd{};
  peer.user_data.data = &vcd;
  mbedtls_x509_crt crt{};
  uint32_t flags{};

  // unsupported algorithm
  ctx->certificate_fingerprint.md_type = MBEDTLS_MD_MD5;
  EXPECT_EQ(-1, dps_verify_certificate(&peer, &crt, 0, &flags));
  dps_context_list_remove(ctx.get());
}

class TestVerifyCertificateWithDevice : public testing::Test {
protected:
  void SetUp() override
  {
    EXPECT_TRUE(oc::TestDevice::StartServer());

    oc_sec_pstat_t *pstat = oc_sec_get_pstat(kDeviceID);
    pstat->s = OC_DOS_RFNOP;
    plgd_dps_init();
  }

  void TearDown() override
  {
    plgd_dps_shutdown();
    oc::TestDevice::StopServer();
  }

public:
  static oc_endpoint_t getEndpoint(const std::string &ep)
  {
    oc_string_t ep_str;
    oc_new_string(&ep_str, ep.c_str(), ep.length());
    oc_endpoint_t endpoint;
    EXPECT_EQ(0, oc_string_to_endpoint(&ep_str, &endpoint, nullptr));
    oc_free_string(&ep_str);
    return endpoint;
  }
};

TEST_F(TestVerifyCertificateWithDevice, VerifyCertificate)
{
  oc_endpoint_t ep = getEndpoint("coaps://[ff02::43]:1338");

  std::string data = "c8:21:63:6f:61:70:73:2b:74:63:70:3a:2f:2f:6d:6f:63:6b:2e:"
                     "70:6c:67:64:2e:63:6c:6f:75:64:3a:32:36:"
                     "36:38:34:c9:20:a1:e1:c3:4c:3e:3:17:8d:e4:77:79:f9:92:28:"
                     "7d:fe:b4:b7:70:2f:80:ee:d9:15:dd:ec:d6:"
                     "54:e4:c6:4f:e2:ca:6:53:48:41:32:35:36";
  ssize_t ret =
    plgd_dps_hex_string_to_bytes(data.c_str(), data.length(), nullptr, 0);
  ASSERT_EQ(77, ret);
  std::array<uint8_t, 77> buf;
  ret = plgd_dps_hex_string_to_bytes(data.c_str(), data.length(), &buf[0], ret);
  ASSERT_EQ(77, ret);
  EXPECT_EQ(PLGD_DPS_DHCP_SET_VALUES_NEED_REPROVISION,
            plgd_dps_dhcp_set_values_from_vendor_encapsulated_options(
              plgd_dps_get_context(kDeviceID), &buf[0], ret));

  /*
   * Convert a certificate from PEM to hex for embedding into C-code
   * $ openssl x509 -outform der -in certificate.pem -out certificate.der
   * $ xxd -i certificate.der
   */
  std::array<uint8_t, 401> certificate = {
    0x30, 0x82, 0x01, 0x8d, 0x30, 0x82, 0x01, 0x32, 0xa0, 0x03, 0x02, 0x01,
    0x02, 0x02, 0x11, 0x00, 0xa7, 0x5b, 0x88, 0x93, 0x82, 0x6a, 0xba, 0xf8,
    0x60, 0xfd, 0xf6, 0x38, 0x8a, 0xca, 0xc9, 0xa1, 0x30, 0x0a, 0x06, 0x08,
    0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x30, 0x12, 0x31, 0x10,
    0x30, 0x0e, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x07, 0x70, 0x6c, 0x67,
    0x64, 0x2d, 0x63, 0x61, 0x30, 0x1e, 0x17, 0x0d, 0x32, 0x32, 0x31, 0x32,
    0x30, 0x31, 0x31, 0x31, 0x33, 0x38, 0x33, 0x37, 0x5a, 0x17, 0x0d, 0x32,
    0x33, 0x31, 0x32, 0x30, 0x31, 0x31, 0x31, 0x33, 0x38, 0x33, 0x37, 0x5a,
    0x30, 0x1a, 0x31, 0x18, 0x30, 0x16, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13,
    0x0f, 0x6d, 0x6f, 0x63, 0x6b, 0x2e, 0x70, 0x6c, 0x67, 0x64, 0x2e, 0x63,
    0x6c, 0x6f, 0x75, 0x64, 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x31, 0xe7, 0xc9, 0x43, 0xbf,
    0xd7, 0xfb, 0x88, 0x91, 0x78, 0xad, 0xcc, 0x0b, 0xd1, 0x54, 0xe4, 0x50,
    0xac, 0xb2, 0xbb, 0x6b, 0xa0, 0xec, 0x56, 0x6e, 0x96, 0x6d, 0x34, 0x6b,
    0xde, 0x03, 0x2f, 0x6a, 0x9c, 0x8e, 0x15, 0x2c, 0x1b, 0x37, 0x8e, 0x78,
    0x30, 0xe8, 0x7d, 0xba, 0xbe, 0x43, 0x33, 0x87, 0xab, 0x5e, 0x33, 0xe9,
    0x87, 0xe3, 0x32, 0x4a, 0xa5, 0x7e, 0xe5, 0x8e, 0xd6, 0x47, 0x78, 0xa3,
    0x61, 0x30, 0x5f, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x16,
    0x30, 0x14, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
    0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02, 0x30, 0x0c,
    0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00,
    0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80,
    0x14, 0xb3, 0x75, 0xa7, 0xac, 0x25, 0x64, 0x51, 0x5d, 0xe6, 0x15, 0x5d,
    0x15, 0x16, 0xe2, 0xe8, 0x5f, 0xff, 0xc9, 0x3d, 0x91, 0x30, 0x0f, 0x06,
    0x03, 0x55, 0x1d, 0x11, 0x04, 0x08, 0x30, 0x06, 0x87, 0x04, 0x7f, 0x00,
    0x00, 0x01, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
    0x03, 0x02, 0x03, 0x49, 0x00, 0x30, 0x46, 0x02, 0x21, 0x00, 0xc0, 0x7d,
    0xe9, 0x7b, 0x47, 0x40, 0x8f, 0x0e, 0xfe, 0x86, 0x17, 0xf8, 0xbd, 0xde,
    0x4a, 0x60, 0x34, 0x9b, 0xca, 0x97, 0xcc, 0x8e, 0xed, 0x55, 0xd3, 0xbe,
    0xcb, 0xdc, 0x37, 0xa5, 0x48, 0x75, 0x02, 0x21, 0x00, 0x93, 0x88, 0x3e,
    0x53, 0x7c, 0xa6, 0x1e, 0xc9, 0x04, 0x9a, 0x6d, 0xf8, 0x4f, 0x72, 0xd3,
    0x7a, 0x84, 0x11, 0xad, 0xef, 0x4e, 0x76, 0xb5, 0x87, 0xe1, 0x1e, 0x97,
    0x0e, 0x21, 0xfb, 0x94, 0xd0
  };

  oc_tls_peer_t *peer = dps_endpoint_add_peer(&ep);
  ASSERT_NE(nullptr, peer);
  ASSERT_NE(nullptr, peer->verify_certificate);

  mbedtls_x509_crt crt;
  memset(&crt, 0, sizeof(mbedtls_x509_crt));

  // validate intermediate certificate
  uint32_t flags = MBEDTLS_X509_BADCERT_NOT_TRUSTED;
  ASSERT_EQ(0, peer->verify_certificate(peer, &crt, 1, &flags));
  ASSERT_EQ(0, flags);

  // validate leaf certificate
  flags = MBEDTLS_X509_BADCERT_NOT_TRUSTED;
  ASSERT_EQ(-1, peer->verify_certificate(peer, &crt, 0, &flags));
  ASSERT_EQ(MBEDTLS_X509_BADCERT_NOT_TRUSTED, flags);

  // validate leaf with good certificate
  crt.raw.p = &certificate[0];
  crt.raw.len = certificate.size();
  flags = MBEDTLS_X509_BADCERT_NOT_TRUSTED;
  ASSERT_EQ(0, peer->verify_certificate(peer, &crt, 0, &flags));
  ASSERT_EQ(0, flags);
}

#ifdef OC_DYNAMIC_ALLOCATION

/// Verify certificate chains with mbedTLS like the TLS handshake does
class TestVerifyCertificateChain : public testing::Test {
public:
  static void SetUpTestCase() { oc_random_init(); }

  static void TearDownTestCase() { oc_random_destroy(); }

  void SetUp() override
  {
    ctx_ = dps::make_unique_context(kDeviceID);
    dps_context_list_add(ctx_.get());
  }

  void TearDown() override { dps_context_list_remove(ctx_.get()); }

  static std::vector<unsigned char> PEM(const std::vector<unsigned char> &buf)
  {
    // keep the terminating null character
    auto end = std::find(buf.begin(), buf.end(), '\0');
    return { buf.begin(), end == buf.end() ? end : end + 1 };
  }

  static std::vector<unsigned char> RootCertificate(const std::string &name,
                                                    const oc::keypair_t &kp)
  {
    oc_obt_generate_root_cert_data_t data = {
      /*.subject_name = */ name.c_str(),
      /*.public_key =*/kp.public_key.data(),
      /*.public_key_size =*/kp.public_key_size,
      /*.private_key =*/kp.private_key.data(),
      /*.private_key_size =*/kp.private_key_size,
      /*.signature_md_alg=*/MBEDTLS_MD_SHA256,
    };
    std::vector<unsigned char> buf(4096, '\0');
    EXPECT_EQ(0, oc_obt_generate_self_signed_root_cert_pem(data, buf.data(),
                                                           buf.size()));
    return PEM(buf);
  }

  static std::vector<unsigned char> LeafCertificate(
    const oc::keypair_t &kp, const std::string &issuer_name,
    const oc::keypair_t &issuer_kp)
  {
    std::string subject =
      "C=US, O=OCF, CN=uuid:aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
    oc_obt_generate_identity_cert_data_t data = {
      /*.subject_name =*/subject.c_str(),
      /*.public_key =*/kp.public_key.data(),
      /*.public_key_size =*/kp.public_key_size,
      /*.issuer_name =*/issuer_name.c_str(),
      /*.issuer_private_key =*/issuer_kp.private_key.data(),
      /*.issuer_private_key_size =*/issuer_kp.private_key_size,
      /*.signature_md_alg=*/MBEDTLS_MD_SHA256,
    };
    std::vector<unsigned char> buf(4096, '\0');
    EXPECT_EQ(0,
              oc_obt_generate_identity_cert_pem(data, buf.data(), buf.size()));
    return PEM(buf);
  }

  // certificate signed by the issuer key with the given validity period
  // (format YYYYMMDDhhmmss)
  static std::vector<unsigned char> Certificate(
    const std::string &subject, const oc::keypair_t &kp,
    const std::string &issuer, const oc::keypair_t &issuer_kp, bool is_ca,
    const std::string &not_before = "20200101000000",
    const std::string &not_after = "20991231235959")
  {
    mbedtls_entropy_context entropy;
    mbedtls_entropy_init(&entropy);
    oc_entropy_add_source(&entropy);
    mbedtls_ctr_drbg_context drbg;
    mbedtls_ctr_drbg_init(&drbg);
    EXPECT_EQ(0, mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                                       nullptr, 0));
    mbedtls_pk_context subject_pk;
    mbedtls_pk_init(&subject_pk);
    EXPECT_EQ(0, mbedtls_pk_parse_public_key(&subject_pk, kp.public_key.data(),
                                             kp.public_key_size));
    mbedtls_pk_context issuer_pk;
    mbedtls_pk_init(&issuer_pk);
    EXPECT_EQ(0, mbedtls_pk_parse_key(&issuer_pk, issuer_kp.private_key.data(),
                                      issuer_kp.private_key_size, nullptr, 0,
                                      mbedtls_ctr_drbg_random, &drbg));
    mbedtls_x509write_cert crt;
    mbedtls_x509write_crt_init(&crt);
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    std::array<unsigned char, 8> serial{};
    EXPECT_EQ(0, mbedtls_ctr_drbg_random(&drbg, serial.data(), serial.size()));
    // a positive serial number without a leading zero
    serial[0] = 0x01;
    EXPECT_EQ(0, mbedtls_x509write_crt_set_serial_raw(&crt, serial.data(),
                                                      serial.size()));
    EXPECT_EQ(0, mbedtls_x509write_crt_set_validity(&crt, not_before.c_str(),
                                                    not_after.c_str()));
    EXPECT_EQ(0, mbedtls_x509write_crt_set_subject_name(&crt, subject.c_str()));
    EXPECT_EQ(0, mbedtls_x509write_crt_set_issuer_name(&crt, issuer.c_str()));
    mbedtls_x509write_crt_set_subject_key(&crt, &subject_pk);
    mbedtls_x509write_crt_set_issuer_key(&crt, &issuer_pk);
    EXPECT_EQ(0, mbedtls_x509write_crt_set_basic_constraints(
                   &crt, is_ca ? 1 : 0, is_ca ? -1 : 0));
    std::vector<unsigned char> buf(4096, '\0');
    EXPECT_EQ(0, mbedtls_x509write_crt_pem(&crt, buf.data(), buf.size(),
                                           mbedtls_ctr_drbg_random, &drbg));
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&issuer_pk);
    mbedtls_pk_free(&subject_pk);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    return PEM(buf);
  }

  static std::vector<unsigned char> Fingerprint(
    const std::vector<unsigned char> &pem)
  {
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    EXPECT_EQ(0, mbedtls_x509_crt_parse(&crt, pem.data(), pem.size()));
    std::vector<unsigned char> fp(
      mbedtls_md_get_size(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256)));
    EXPECT_EQ(0, mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                            crt.raw.p, crt.raw.len, fp.data()));
    mbedtls_x509_crt_free(&crt);
    return fp;
  }

  void SetFingerprint(const std::vector<unsigned char> &pem) const
  {
    auto fp = Fingerprint(pem);
    ASSERT_TRUE(plgd_dps_set_certificate_fingerprint(
      ctx_.get(), MBEDTLS_MD_SHA256, fp.data(), fp.size()));
  }

  static int OrigVerify(oc_tls_peer_t *, const mbedtls_x509_crt *, int,
                        uint32_t *)
  {
    return 0;
  }

  // the same handling of the result as in tls_verify_certificate
  static int TLSVerify(void *opq, mbedtls_x509_crt *crt, int depth,
                       uint32_t *flags)
  {
    auto *peer = static_cast<oc_tls_peer_t *>(opq);
    int ret = peer->verify_certificate(peer, crt, depth, flags);
    if (ret == 0 && *flags != 0) {
      ret = -1;
    }
    return ret;
  }

  // verify the chain (end-entity certificate first) with the trust anchors
  static int Verify(oc_tls_peer_t *peer,
                    const std::vector<std::vector<unsigned char>> &chain,
                    const std::vector<std::vector<unsigned char>> &roots)
  {
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    for (const auto &c : chain) {
      EXPECT_EQ(0, mbedtls_x509_crt_parse(&crt, c.data(), c.size()));
    }
    mbedtls_x509_crt ca;
    mbedtls_x509_crt_init(&ca);
    for (const auto &root : roots) {
      EXPECT_EQ(0, mbedtls_x509_crt_parse(&ca, root.data(), root.size()));
    }
    uint32_t flags = 0;
    int ret =
      mbedtls_x509_crt_verify(&crt, roots.empty() ? nullptr : &ca, nullptr,
                              nullptr, &flags, TLSVerify, peer);
    mbedtls_x509_crt_free(&ca);
    mbedtls_x509_crt_free(&crt);
    return ret;
  }

  struct Peer
  {
    Peer()
    {
      vcd =
        dps_verify_certificate_data_new({ { nullptr, nullptr }, OrigVerify });
      EXPECT_NE(nullptr, vcd);
      peer.endpoint.device = kDeviceID;
      peer.user_data = { vcd, nullptr };
      peer.verify_certificate = dps_verify_certificate;
    }
    ~Peer() { dps_verify_certificate_data_free(vcd); }
    Peer(const Peer &) = delete;
    Peer &operator=(const Peer &) = delete;

    oc_tls_peer_t peer{};
    dps_verify_certificate_data_t *vcd{};
  };

  dps::context_unique_ptr ctx_{ nullptr, nullptr };
  const std::string ca_name_{ "C=US, O=OCF, CN=DPS CA" };
  const std::string attacker_ca_name_{ "C=US, O=OCF, CN=Other CA" };
  const std::string leaf_name_{
    "C=US, O=OCF, CN=uuid:aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
  };
  oc::keypair_t ca_kp_{ oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1) };
  oc::keypair_t attacker_kp_{ oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1) };
  oc::keypair_t leaf_kp_{ oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1) };
};

// a chain valid under the trust anchors is accepted without a fingerprint
TEST_F(TestVerifyCertificateChain, TrustedChainWithoutFingerprint)
{
  auto ca = RootCertificate(ca_name_, ca_kp_);
  auto leaf = LeafCertificate(leaf_kp_, ca_name_, ca_kp_);
  Peer p{};
  EXPECT_EQ(0, Verify(&p.peer, { leaf, ca }, { ca }));
  // an untrusted chain is rejected
  EXPECT_NE(0, Verify(&p.peer, { leaf, ca }, {}));
  EXPECT_EQ(0, Verify(&p.peer, { leaf }, { ca }));
}

// a chain valid under the trust anchors is accepted even if the fingerprint
// does not match
TEST_F(TestVerifyCertificateChain, TrustedChainWithNonMatchingFingerprint)
{
  auto ca = RootCertificate(ca_name_, ca_kp_);
  auto leaf = LeafCertificate(leaf_kp_, ca_name_, ca_kp_);
  auto other = RootCertificate(attacker_ca_name_, attacker_kp_);
  SetFingerprint(other);
  Peer p{};
  EXPECT_EQ(0, Verify(&p.peer, { leaf, ca }, { ca }));
}

// an untrusted chain is rejected if the fingerprint does not match any
// certificate of the chain
TEST_F(TestVerifyCertificateChain, UntrustedChainWithNonMatchingFingerprint)
{
  auto ca = RootCertificate(ca_name_, ca_kp_);
  auto attacker_ca = RootCertificate(attacker_ca_name_, attacker_kp_);
  auto attacker_leaf =
    LeafCertificate(leaf_kp_, attacker_ca_name_, attacker_kp_);
  SetFingerprint(ca);
  Peer p{};
  EXPECT_NE(0, Verify(&p.peer, { attacker_leaf, attacker_ca }, {}));
  EXPECT_NE(0, Verify(&p.peer, { attacker_leaf, attacker_ca }, { ca }));
  EXPECT_NE(0, Verify(&p.peer, { attacker_leaf }, {}));

  // skip verify does not disable the verification if a fingerprint is set
  plgd_dps_set_skip_verify(ctx_.get(), true);
  EXPECT_NE(0, Verify(&p.peer, { attacker_leaf, attacker_ca }, {}));
}

// an untrusted chain is accepted if the fingerprint matches the end-entity
// certificate or a certificate that correctly signed it
TEST_F(TestVerifyCertificateChain, UntrustedChainWithMatchingFingerprint)
{
  auto ca = RootCertificate(ca_name_, ca_kp_);
  auto leaf = LeafCertificate(leaf_kp_, ca_name_, ca_kp_);
  Peer p{};

  SetFingerprint(leaf);
  EXPECT_EQ(0, Verify(&p.peer, { leaf, ca }, {}));
  EXPECT_EQ(0, Verify(&p.peer, { leaf }, {}));

  SetFingerprint(ca);
  EXPECT_EQ(0, Verify(&p.peer, { leaf, ca }, {}));
}

// the fingerprint of a CA certificate does not authorize an end-entity
// certificate that only has the name of the CA as the issuer
TEST_F(TestVerifyCertificateChain, FingerprintOfCANotSigningLeaf)
{
  auto ca = RootCertificate(ca_name_, ca_kp_);
  // issuer name of the CA, signed by another key
  auto forged_leaf = LeafCertificate(leaf_kp_, ca_name_, attacker_kp_);
  SetFingerprint(ca);
  Peer p{};
  EXPECT_NE(0, Verify(&p.peer, { forged_leaf, ca }, {}));

  // the state of a rejected chain is not used for the next chain
  auto leaf = LeafCertificate(leaf_kp_, ca_name_, ca_kp_);
  EXPECT_EQ(0, Verify(&p.peer, { leaf, ca }, {}));
  EXPECT_NE(0, Verify(&p.peer, { forged_leaf, ca }, {}));
}

// the validity period of the certificates is ignored when the time of the
// device is fetched, otherwise it is an error of the certificate
TEST_F(TestVerifyCertificateChain, ValidityOfLeafBelowPinnedCA)
{
  auto ca = RootCertificate(ca_name_, ca_kp_);
  auto expired = Certificate(leaf_name_, leaf_kp_, ca_name_, ca_kp_, false,
                             "20000101000000", "20010101000000");
  auto future = Certificate(leaf_name_, leaf_kp_, ca_name_, ca_kp_, false,
                            "20980101000000", "20990101000000");
  SetFingerprint(ca);

  Peer p{};
  EXPECT_NE(0, Verify(&p.peer, { expired, ca }, {}));
  EXPECT_NE(0, Verify(&p.peer, { future, ca }, {}));

  Peer time{};
  time.vcd->ignored_flags = DPS_VERIFY_CERTIFICATE_TIME_IGNORED_FLAGS;
  EXPECT_EQ(0, Verify(&time.peer, { expired, ca }, {}));
  EXPECT_EQ(0, Verify(&time.peer, { future, ca }, {}));
  // other errors are not ignored
  auto forged = Certificate(leaf_name_, leaf_kp_, ca_name_, attacker_kp_, false,
                            "20000101000000", "20010101000000");
  EXPECT_NE(0, Verify(&time.peer, { forged, ca }, {}));
}

// a chain whose verification was aborted before the end-entity certificate
// does not influence the next chain
TEST_F(TestVerifyCertificateChain, AbortedChain)
{
  auto ca = RootCertificate(ca_name_, ca_kp_);
  auto leaf = LeafCertificate(leaf_kp_, ca_name_, ca_kp_);
  auto attacker_ca = RootCertificate(attacker_ca_name_, attacker_kp_);
  auto other = RootCertificate("C=US, O=OCF, CN=Pinned CA", leaf_kp_);
  mbedtls_x509_crt crt;
  mbedtls_x509_crt_init(&crt);
  ASSERT_EQ(
    0, mbedtls_x509_crt_parse(&crt, attacker_ca.data(), attacker_ca.size()));
  Peer p{};
  // the walk of an untrusted chain is aborted after its top certificate
  // (e.g. by another verification callback)
  auto abort = [&p, &crt](int depth) {
    uint32_t flags = MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    EXPECT_EQ(0, dps_verify_certificate(&p.peer, &crt, depth, &flags));
  };

  // trusted chain, the fingerprint does not match (mbedTLS verifies also the
  // trust anchor, the walk starts at depth 1)
  SetFingerprint(other);
  abort(3);
  EXPECT_EQ(0, Verify(&p.peer, { leaf }, { ca }));
  abort(1);
  EXPECT_EQ(0, Verify(&p.peer, { leaf, ca }, { ca }));
  // a walk that starts one level below the aborted certificate cannot be
  // distinguished from its continuation, the error of the aborted certificate
  // is kept (fail closed) and the state is reset at the end-entity certificate
  abort(2);
  EXPECT_NE(0, Verify(&p.peer, { leaf, ca }, { ca }));
  EXPECT_EQ(0, Verify(&p.peer, { leaf, ca }, { ca }));

  // untrusted chain with the pinned leaf
  SetFingerprint(leaf);
  abort(2);
  EXPECT_EQ(0, Verify(&p.peer, { leaf }, {}));
  abort(3);
  EXPECT_EQ(0, Verify(&p.peer, { leaf, ca }, {}));
  mbedtls_x509_crt_free(&crt);
}

// a pinned intermediate CA authorizes only end-entity certificates correctly
// signed by it
TEST_F(TestVerifyCertificateChain, PinnedIntermediate)
{
  auto root = RootCertificate(ca_name_, ca_kp_);
  std::string intermediate_name = "C=US, O=OCF, CN=DPS Intermediate CA";
  oc::keypair_t intermediate_kp = oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1);
  auto intermediate =
    Certificate(intermediate_name, intermediate_kp, ca_name_, ca_kp_, true);
  auto leaf = Certificate(leaf_name_, leaf_kp_, intermediate_name,
                          intermediate_kp, false);
  // issuer name of the intermediate CA, signed by another key
  auto forged =
    Certificate(leaf_name_, leaf_kp_, intermediate_name, attacker_kp_, false);
  Peer p{};
  // trusted chain without fingerprint
  EXPECT_EQ(0, Verify(&p.peer, { leaf, intermediate, root }, { root }));
  EXPECT_NE(0, Verify(&p.peer, { forged, intermediate, root }, { root }));

  SetFingerprint(intermediate);
  EXPECT_EQ(0, Verify(&p.peer, { leaf, intermediate, root }, {}));
  EXPECT_EQ(0, Verify(&p.peer, { leaf, intermediate }, {}));
  EXPECT_NE(0, Verify(&p.peer, { forged, intermediate, root }, {}));
  EXPECT_NE(0, Verify(&p.peer, { forged, intermediate }, {}));

  // the pinned root does not authorize the forged leaf below the intermediate
  SetFingerprint(root);
  EXPECT_EQ(0, Verify(&p.peer, { leaf, intermediate, root }, {}));
  EXPECT_NE(0, Verify(&p.peer, { forged, intermediate, root }, {}));
}

#endif /* OC_DYNAMIC_ALLOCATION */

#endif /* OC_HAS_FEATURE_PLGD_DEVICE_PROVISIONING */
