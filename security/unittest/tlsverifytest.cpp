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

#if defined(OC_SECURITY) && defined(OC_PKI) && defined(OC_DYNAMIC_ALLOCATION)

#include "api/oc_core_res_internal.h"
#include "api/oc_ri_internal.h"
#include "api/oc_runtime_internal.h"
#include "oc_api.h"
#include "oc_core_res.h"
#include "oc_cred.h"
#include "oc_pki.h"
#include "port/oc_network_event_handler_internal.h"
#include "security/oc_cred_internal.h"
#include "security/oc_doxm_internal.h"
#include "security/oc_obt_internal.h"
#include "security/oc_pstat_internal.h"
#include "security/oc_svr_internal.h"
#include "security/oc_tls_internal.h"
#include "tests/gtest/Endpoint.h"
#include "tests/gtest/KeyPair.h"
#include "tests/gtest/PKI.h"

#ifdef OC_HAS_FEATURE_PUSH
#include "api/oc_push_internal.h"
#endif /* OC_HAS_FEATURE_PUSH */

#include "gtest/gtest.h"

#include <algorithm>
#include <string>
#include <vector>

static constexpr size_t kDeviceID = 0;

class TestTLSVerifyCertificate : public testing::Test {
public:
  void SetUp() override
  {
    oc_network_event_handler_mutex_init();
    oc_runtime_init();
    oc_ri_init();
    oc_core_init();
    oc_tls_init_context();
    oc_add_new_device_t cfg{};
    cfg.name = "Lamp";
    cfg.uri = "/oic/d";
    cfg.rt = "oic.d.light";
    cfg.spec_version = "ocf.1.0.0";
    cfg.data_model_version = "ocf.res.1.0.0";
    ASSERT_NE(nullptr, oc_core_add_new_device(cfg));
    oc_sec_svr_create();
    oc_sec_get_pstat(kDeviceID)->s = OC_DOS_RFNOP;
    oc_sec_get_doxm(kDeviceID)->owned = true;
  }

  void TearDown() override
  {
#ifdef OC_HAS_FEATURE_PUSH
    oc_push_free();
#endif /* OC_HAS_FEATURE_PUSH */
    oc_connectivity_shutdown(kDeviceID);
    oc_tls_shutdown();
    oc_sec_svr_free();
    oc_core_shutdown();
    oc_ri_shutdown();
    oc_runtime_shutdown();
    oc_network_event_handler_mutex_destroy();
  }

  static int AddTrustAnchor(const std::vector<unsigned char> &pem,
                            oc_sec_credusage_t credusage,
                            const std::string &subject)
  {
    oc_sec_encoded_data_t privatedata = { nullptr, 0, OC_ENCODING_UNSUPPORTED };
    oc_sec_encoded_data_t publicdata = { pem.data(), pem.size() - 1,
                                         OC_ENCODING_PEM };
    int credid = oc_sec_add_new_cred(
      kDeviceID, false, nullptr, -1, OC_CREDTYPE_CERT, credusage,
      subject.c_str(), privatedata, publicdata, OC_STRING_VIEW_NULL,
      OC_STRING_VIEW_NULL, OC_STRING_VIEW_NULL, nullptr);
    oc_tls_resolve_new_trust_anchors();
    return credid;
  }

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

  static std::vector<unsigned char> IdentityCertificate(
    const std::string &uuid, const oc::keypair_t &kp,
    const std::string &issuer_name, const oc::keypair_t &issuer_kp)
  {
    std::string subject = "C=US, O=OCF, CN=uuid:" + uuid;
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

  // verify the certificate of a peer like the handshake does
  static int Verify(oc_tls_peer_t *peer,
                    const std::vector<std::vector<unsigned char>> &roots,
                    const std::vector<unsigned char> &cert)
  {
    mbedtls_x509_crt ca;
    mbedtls_x509_crt_init(&ca);
    for (const auto &root : roots) {
      EXPECT_EQ(0, mbedtls_x509_crt_parse(&ca, root.data(), root.size()));
    }
    mbedtls_x509_crt crt;
    mbedtls_x509_crt_init(&crt);
    EXPECT_EQ(0, mbedtls_x509_crt_parse(&crt, cert.data(), cert.size()));
    uint32_t flags = 0;
    int ret =
      mbedtls_x509_crt_verify(&crt, &ca, nullptr, nullptr, &flags,
                              peer->ssl_conf.f_vrfy, peer->ssl_conf.p_vrfy);
    // the root of the chain is not kept after the verification
    EXPECT_EQ(nullptr, peer->verified_root);
    mbedtls_x509_crt_free(&crt);
    mbedtls_x509_crt_free(&ca);
    return ret;
  }
};

// the peer is authorized only by the trustca credential with a matching
// subject
TEST_F(TestTLSVerifyCertificate, AuthorizeByTrustAnchorSubject)
{
  oc::keypair_t mfg_kp = oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1);
  oc::keypair_t owner_kp = oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1);
  oc::keypair_t device_kp = oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1);
  oc::keypair_t peer_kp = oc::GetECPKeyPair(MBEDTLS_ECP_DP_SECP256R1);

  std::string mfg_name = "C=US, O=OCF, CN=Manufacturer CA";
  auto mfg_root = RootCertificate(mfg_name, mfg_kp);
  ASSERT_FALSE(mfg_root.empty());
  std::string owner_name = "C=US, O=OCF, CN=Owner CA";
  auto owner_root = RootCertificate(owner_name, owner_kp);
  ASSERT_FALSE(owner_root.empty());

  // the manufacturer trust anchor is installed before the owner trust anchor
  ASSERT_LT(0, oc_pki_add_mfg_trust_anchor(kDeviceID, mfg_root.data(),
                                           mfg_root.size()));
  std::string allowed = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
  int owner_credid = AddTrustAnchor(owner_root, OC_CREDUSAGE_TRUSTCA, allowed);
  ASSERT_LT(0, owner_credid);

  // identity certificate of the device
  auto device_cert = IdentityCertificate("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                                         device_kp, owner_name, owner_kp);
  ASSERT_FALSE(device_cert.empty());
  ASSERT_LT(0, oc_pki_add_identity_cert(
                 kDeviceID, device_cert.data(), device_cert.size(),
                 device_kp.private_key.data(), device_kp.private_key_size));
  oc_tls_resolve_new_identity_certs();

  oc_endpoint_t ep =
    oc::endpoint::FromString("coaps://[ff02::43]:1338"); // NOSONAR
  oc_tls_peer_t *peer =
    oc_tls_add_or_get_peer(&ep, MBEDTLS_SSL_IS_SERVER, nullptr);
  ASSERT_NE(nullptr, peer);

  auto allowed_cert =
    IdentityCertificate(allowed, peer_kp, owner_name, owner_kp);
  auto other_cert = IdentityCertificate("cccccccc-cccc-cccc-cccc-cccccccccccc",
                                        peer_kp, owner_name, owner_kp);
  // the subject matches the owner trust anchor, but the root does not
  auto mfg_cert = IdentityCertificate(allowed, peer_kp, mfg_name, mfg_kp);
  std::vector<std::vector<unsigned char>> roots = { mfg_root, owner_root };

  // a manufacturer certificate is not authorized by the owner trust anchor
  EXPECT_NE(0, Verify(peer, roots, mfg_cert));
  // the subject of the trust anchor does not match
  EXPECT_NE(0, Verify(peer, roots, other_cert));
  // the subject of the trust anchor matches
  EXPECT_EQ(0, Verify(peer, roots, allowed_cert));
  // the root of the previous chain is not used
  EXPECT_NE(0, Verify(peer, roots, mfg_cert));

  // the removed trust anchor is not used
  EXPECT_EQ(0, Verify(peer, roots, allowed_cert));
  ASSERT_TRUE(oc_sec_remove_cred_by_credid(owner_credid, kDeviceID));
  EXPECT_NE(0, Verify(peer, roots, allowed_cert));
}

#endif /* OC_SECURITY && OC_PKI && OC_DYNAMIC_ALLOCATION */
