/******************************************************************
 *
 * Copyright 2018 GRANITE RIVER LABS All Rights Reserved.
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

#include "api/oc_core_res_internal.h"
#include "api/oc_ri_internal.h"
#include "api/oc_runtime_internal.h"
#include "api/oc_swupdate_internal.h"
#include "oc_api.h"
#include "oc_core_res.h"
#include "oc_helpers.h"
#include "port/oc_network_event_handler_internal.h"
#include "security/oc_acl_internal.h"
#include "security/oc_cred_internal.h"
#include "security/oc_doxm_internal.h"
#include "security/oc_pstat_internal.h"
#include "tests/gtest/Device.h"
#include "tests/gtest/RepPool.h"
#include "util/oc_macros_internal.h"
#include "util/oc_secure_string_internal.h"

#ifdef OC_HAS_FEATURE_PUSH
#include "api/oc_push_internal.h"
#endif /* OC_HAS_FEATURE_PUSH */

#include "gtest/gtest.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <string>

using namespace std::chrono_literals;

static const std::string kDeviceName{ "Table Lamp" };
static const std::string kDeviceURI{ "/oic/d" };
static const std::string kDeviceType{ "oic.d.light" };
static const std::string kOCFSpecVersion{ "ocf.1.0.0" };
static const std::string kOCFDataModelVersion{ "ocf.res.1.0.0" };

static constexpr size_t kDevice1ID{ 0 };
static constexpr std::string_view kDevice1Name{ "Test Device 1" };
#if defined(OC_SERVER) && defined(OC_DYNAMIC_ALLOCATION)
static constexpr size_t kDevice2ID{ 1 };
static constexpr std::string_view kDevice2Name{ "Test Device 2" };
#endif /* OC_SERVER && OC_DYNAMIC_ALLOCATION */

class TestCoreResource : public testing::Test {
public:
  void SetUp() override
  {
    oc_network_event_handler_mutex_init();
    oc_runtime_init();
    oc_ri_init();
    oc_core_init();
  }

  void TearDown() override
  {
#ifdef OC_HAS_FEATURE_PUSH
    oc_push_free();
#endif /* OC_HAS_FEATURE_PUSH */
    oc_core_shutdown();
    oc_ri_shutdown();
    oc_runtime_shutdown();
    oc_network_event_handler_mutex_destroy();
  }
};

TEST_F(TestCoreResource, CoreDevice_P)
{
  oc_add_new_device_t cfg{};
  cfg.name = kDeviceName.c_str();
  cfg.uri = kDeviceURI.c_str();
  cfg.rt = kDeviceType.c_str();
  cfg.spec_version = kOCFSpecVersion.c_str();
  cfg.data_model_version = kOCFDataModelVersion.c_str();
  oc_device_info_t *addcoredevice = oc_core_add_new_device(cfg);
  ASSERT_NE(addcoredevice, nullptr);
  size_t numcoredevice = oc_core_get_num_devices();
  EXPECT_EQ(1, numcoredevice);
  oc_connectivity_shutdown(kDevice1ID);
}

static void
encodeInterfaces(unsigned iface_mask, std::vector<std::string> iface_strs = {},
                 bool includePrivate = false)
{
  oc::RepPool pool{};

  oc_rep_start_root_object();
  EXPECT_EQ(CborNoError, oc_rep_get_cbor_errno());
  oc_core_encode_interfaces_mask(oc_rep_object(root), iface_mask,
                                 includePrivate);
  EXPECT_EQ(CborNoError, oc_rep_get_cbor_errno());
  oc_rep_end_root_object();
  EXPECT_EQ(CborNoError, oc_rep_get_cbor_errno());

  oc::oc_rep_unique_ptr rep = pool.ParsePayload();
  ASSERT_NE(nullptr, rep.get());

  if (iface_mask == 0) {
    bool is_null = false;
    EXPECT_TRUE(oc_rep_is_null(rep.get(), "if", &is_null));
    EXPECT_TRUE(is_null);
    return;
  }

  auto decode_ifaces = [](const oc_rep_t *r) {
    oc_string_array_t ifaces_out;
    size_t ifaces_out_len;
    EXPECT_TRUE(oc_rep_get_string_array(r, "if", &ifaces_out, &ifaces_out_len));

    std::vector<std::string> ifaces;
    for (size_t i = 0; i < ifaces_out_len; ++i) {
      ifaces.emplace_back(oc_string_array_get_item(ifaces_out, i));
    }
    return ifaces;
  };

  auto ifaces = decode_ifaces(rep.get());
  EXPECT_EQ(iface_strs.size(), ifaces.size());
  std::sort(std::begin(iface_strs), std::end(iface_strs));
  std::sort(std::begin(ifaces), std::end(ifaces));
  for (size_t i = 0; i < iface_strs.size(); ++i) {
    EXPECT_EQ(iface_strs[i], ifaces[i]);
  }
}

TEST_F(TestCoreResource, EncodeInterfaces_P)
{
  bool includePrivateInterfaces = false;
#ifdef OC_HAS_FEATURE_ETAG_INTERFACE
  includePrivateInterfaces = true;
#endif /* OC_HAS_FEATURE_ETAG_INTERFACE */

  encodeInterfaces(0, {}, includePrivateInterfaces);

  std::vector<unsigned> all_ifs{
    OC_IF_BASELINE,
    OC_IF_LL,
    OC_IF_B,
    OC_IF_R,
    OC_IF_RW,
    OC_IF_A,
    OC_IF_S,
    OC_IF_CREATE,
    OC_IF_W,
    OC_IF_STARTUP,
    OC_IF_STARTUP_REVERT,
#ifdef OC_HAS_FEATURE_ETAG_INTERFACE
    PLGD_IF_ETAG,
#endif /* OC_HAS_FEATURE_ETAG_INTERFACE */
  };

  std::vector<std::string> all_ifstrs{
    OC_IF_BASELINE_STR,
    OC_IF_LL_STR,
    OC_IF_B_STR,
    OC_IF_R_STR,
    OC_IF_RW_STR,
    OC_IF_A_STR,
    OC_IF_S_STR,
    OC_IF_CREATE_STR,
    OC_IF_W_STR,
    OC_IF_STARTUP_STR,
    OC_IF_STARTUP_REVERT_STR,
#ifdef OC_HAS_FEATURE_ETAG_INTERFACE
    PLGD_IF_ETAG_STR,
#endif /* OC_HAS_FEATURE_ETAG_INTERFACE */
  };
  ASSERT_EQ(all_ifs.size(), all_ifstrs.size());

  unsigned all_ifs_mask = 0;
  for (size_t i = 0; i < all_ifs.size(); ++i) {
    encodeInterfaces(all_ifs[i], { all_ifstrs[i] }, includePrivateInterfaces);
    all_ifs_mask |= all_ifs[i];
  }

  encodeInterfaces(all_ifs_mask, all_ifstrs, includePrivateInterfaces);
}

TEST_F(TestCoreResource, StoreURI_P)
{
  oc_string_t uri;
  ASSERT_TRUE(oc_store_uri("oic/d", &uri));
  EXPECT_STREQ("/oic/d", oc_string(uri));
  oc_free_string(&uri);

  ASSERT_TRUE(oc_store_uri("/oic/d", &uri));
  EXPECT_STREQ("/oic/d", oc_string(uri));
  oc_free_string(&uri);
}

TEST_F(TestCoreResource, StoreURI_F)
{
  oc_string_t uri;
  std::string tooLong(OC_MAX_STRING_LENGTH + 1, 'a');
  ASSERT_FALSE(oc_store_uri(tooLong.c_str(), &uri));
}

class TestCoreResourceWithDevice : public testing::Test {
public:
#if defined(OC_SERVER) && defined(OC_DYNAMIC_ALLOCATION)
  static void AddDynamicResources()
  {
    oc::DynamicResourceHandler handlers{};
    handlers.onGet = oc::TestDevice::DummyHandler;

    std::vector<oc::DynamicResourceToAdd> dynResources = {
      oc::makeDynamicResourceToAdd(
        "Dynamic Device 1", "/dyn1", { "oic.d.dynamic", "oic.d.test" },
        { OC_IF_BASELINE, OC_IF_R }, handlers, OC_SECURE),
      oc::makeDynamicResourceToAdd(
        "Dynamic Device 2", "/dyn2", { "oic.d.dynamic", "oic.d.test" },
        { OC_IF_BASELINE, OC_IF_RW }, handlers, OC_SECURE),
    };
    size_t device = 0;
    for (const auto &dr : dynResources) {
      oc_resource_t *res = oc::TestDevice::AddDynamicResource(dr, device);
      EXPECT_NE(nullptr, res);
      device = (device + 1) % oc_core_get_num_devices();
    }
  }
#endif /* OC_SERVER && OC_DYNAMIC_ALLOCATION */

  static void SetUpTestCase()
  {
    oc::TestDevice::SetServerDevices({
      {
        /*rt=*/"oic.d.test1",
        /*name=*/std::string(kDevice1Name),
        /*spec_version=*/"ocf.1.0.0",
        /*data_model_version=*/"ocf.res.1.0.0",
        /*uri=*/"/oic/d",
      },
#if defined(OC_SERVER) && defined(OC_DYNAMIC_ALLOCATION)
      {
        /*rt=*/OCF_D_RT,
        /*name=*/std::string(kDevice2Name),
        /*spec_version=*/"ocf.1.0.0",
        /*data_model_version=*/"ocf.res.1.0.0",
        /*uri=*/"/oic/d",
      },
#endif /* OC_SERVER && OC_DYNAMIC_ALLOCATION */
    });
    EXPECT_TRUE(oc::TestDevice::StartServer());

#if defined(OC_SERVER) && defined(OC_DYNAMIC_ALLOCATION)
    AddDynamicResources();
#endif /* OC_SERVER && OC_DYNAMIC_ALLOCATION */
  }

  static void TearDownTestCase() { oc::TestDevice::StopServer(); }

  void TearDown() override { oc::TestDevice::Reset(); }
};

TEST_F(TestCoreResourceWithDevice, CoreGetDeviceID_F)
{
  EXPECT_EQ(nullptr, oc_core_get_device_id(SIZE_MAX));
}

TEST_F(TestCoreResourceWithDevice, CoreGetDeviceInfo_F)
{
  EXPECT_EQ(nullptr, oc_core_get_device_info(SIZE_MAX));
}

TEST_F(TestCoreResourceWithDevice, CoreGetResourceByIndex_F)
{
  EXPECT_EQ(nullptr, oc_core_get_resource_by_index(-1, kDevice1ID));
  EXPECT_EQ(nullptr, oc_core_get_resource_by_index(OCF_D + 1, kDevice1ID));
  EXPECT_EQ(nullptr, oc_core_get_resource_by_index(OCF_D, SIZE_MAX));
}

TEST_F(TestCoreResourceWithDevice, CoreGetResourceByURI_F)
{
  EXPECT_EQ(nullptr, oc_core_get_resource_by_uri("", kDevice1ID));
  EXPECT_EQ(nullptr, oc_core_get_resource_by_uri("/oic/d", SIZE_MAX));
  std::string invalid(OC_MAX_OCF_URI_PATH_SIZE, 'a');
  EXPECT_EQ(nullptr, oc_core_get_resource_by_uri(invalid.c_str(), kDevice1ID));

  EXPECT_EQ(nullptr, oc_core_get_resource_by_uri_v1("", 0, kDevice1ID));
  EXPECT_EQ(nullptr, oc_core_get_resource_by_uri_v1(
                       "/oic/d", OC_CHAR_ARRAY_LEN("/oic/d"), SIZE_MAX));
}

TEST_F(TestCoreResourceWithDevice, CoreGetResourceByIndex_P)
{
  auto check_resource = [](int type, size_t device) {
    oc_resource_t *res = oc_core_get_resource_by_index(type, device);
    EXPECT_NE(nullptr, res);
    EXPECT_EQ(type, oc_core_get_resource_type_by_uri(oc_string(res->uri),
                                                     oc_string_len(res->uri)));
  };

  // platform-wide resources are DCRs
  for (int type = 0; type < OCF_CON; ++type) {
    check_resource(type, kDevice1ID);
  }

  // logical device resources
  size_t devices = oc_core_get_num_devices();
  for (size_t i = 0; i < devices; ++i) {
    for (int type = OCF_CON; type <= OCF_D; ++type) {
      check_resource(type, i);
    }
  }
}

TEST_F(TestCoreResourceWithDevice, CoreGetResourceByURI_P)
{
  auto strip_leading_slash = [](const std::string &str) {
    if (str[0] == '/') {
      return str.substr(1);
    }
    return str;
  };

  std::vector<std::string> uris{};
  for (int type = 0; type <= OCF_D; ++type) {
    oc_resource_t *res = oc_core_get_resource_by_index(type, kDevice1ID);
    ASSERT_NE(nullptr, res) << "cannot get resource for type " << type;
    const char *res_uri = oc_string(res->uri);
    ASSERT_NE(nullptr, res_uri) << "invalid resource uri for type " << type;
    uris.push_back(strip_leading_slash(res_uri));
  }

  auto check_uri = [&strip_leading_slash](const std::string &uri,
                                          size_t device) {
    oc_resource_t *res =
      oc_core_get_resource_by_uri_v1(uri.c_str(), uri.length(), device);
    ASSERT_NE(nullptr, res) << "cannot get resource for uri " << uri;
    const char *res_uri = oc_string(res->uri);
    ASSERT_NE(nullptr, res_uri) << "invalid uri for resource for uri " << uri;
    EXPECT_STREQ(strip_leading_slash(uri).c_str(),
                 strip_leading_slash(res_uri).c_str());
  };

  // check uris without the leading '/'
  for (const auto &uri : uris) {
    check_uri(uri, kDevice1ID);
  }

#if defined(OC_SERVER) && defined(OC_DYNAMIC_ALLOCATION)
  // add leading '/' and recheck
  std::transform(uris.cbegin(), uris.cend(), uris.begin(),
                 [](const std::string &str) { return "/" + str; });
  for (const auto &uri : uris) {
    check_uri(uri, kDevice2ID);
  }
#endif /* OC_SERVER && OC_DYNAMIC_ALLOCATION */
}

TEST_F(TestCoreResourceWithDevice, CoreGetResourceIsDCR_P)
{
  EXPECT_FALSE(oc_core_is_DCR(nullptr, kDevice1ID));
  EXPECT_FALSE(
    oc_core_is_DCR(oc_core_get_resource_by_index(OCF_D, kDevice1ID), SIZE_MAX));
  // platform-wide resources are DCRs
  for (int i = 0; i < OCF_CON; ++i) {
    EXPECT_TRUE(
      oc_core_is_DCR(oc_core_get_resource_by_index(i, 0), kDevice1ID));
  }

  // logical device resources
  auto isNotDCR = [](int type) {
#ifdef OC_INTROSPECTION
    if (type == OCF_INTROSPECTION_WK || type == OCF_INTROSPECTION_DATA) {
      return true;
    }
#endif /* OC_INTROSPECTION */
    return type == OCF_CON;
  };
  for (size_t device = 0; device < oc_core_get_num_devices(); ++device) {
    for (int type = OCF_CON; type <= OCF_D; ++type) {
      EXPECT_EQ(
        !isNotDCR(type),
        oc_core_is_DCR(oc_core_get_resource_by_index(type, device), device));
    }
  }

#ifdef OC_SERVER
  for (const oc_resource_t *res = oc_ri_get_app_resources(); res != nullptr;
       res = res->next) {
    EXPECT_FALSE(oc_core_is_DCR(res, res->device));
  }
#endif /* OC_SERVER */
}

#ifdef OC_SECURITY

TEST_F(TestCoreResourceWithDevice, CoreGetResourceIsSVR_P)
{
  EXPECT_FALSE(oc_core_is_SVR(nullptr, kDevice1ID));
  EXPECT_FALSE(
    oc_core_is_SVR(oc_core_get_resource_by_index(OCF_D, kDevice1ID), SIZE_MAX));

  // platform-wide resources are not SVRs
  for (int i = 0; i < OCF_CON; ++i) {
    EXPECT_FALSE(
      oc_core_is_SVR(oc_core_get_resource_by_index(i, kDevice1ID), kDevice1ID));
  }

  // logical device resources
  auto isSVR = [](int type) { return type >= OCF_SEC_DOXM && type < OCF_D; };
  for (size_t device = 0; device < oc_core_get_num_devices(); ++device) {
    for (int type = OCF_CON; type <= OCF_D; ++type) {
      EXPECT_EQ(
        isSVR(type),
        oc_core_is_SVR(oc_core_get_resource_by_index(type, device), device));
    }
  }

#ifdef OC_SERVER
  for (const oc_resource_t *res = oc_ri_get_app_resources(); res != nullptr;
       res = res->next) {
    EXPECT_FALSE(oc_core_is_SVR(res, res->device));
  }
#endif /* OC_SERVER */
}

#endif /* OC_SECURITY */

TEST_F(TestCoreResourceWithDevice, CoreGetResourceIsVerticalResource_P)
{
  EXPECT_FALSE(oc_core_is_vertical_resource(nullptr, kDevice1ID));
  EXPECT_FALSE(oc_core_is_vertical_resource(
    oc_core_get_resource_by_index(OCF_D, kDevice1ID), SIZE_MAX));

  // platform-wide resources are DCRs
  for (int i = 0; i < OCF_CON; ++i) {
    EXPECT_TRUE(oc_core_is_vertical_resource(
      oc_core_get_resource_by_index(i, kDevice1ID), kDevice1ID));
  }

  for (size_t device = 0; device < oc_core_get_num_devices(); ++device) {
    for (int type = OCF_CON; type <= OCF_D; ++type) {
      EXPECT_FALSE(oc_core_is_vertical_resource(
        oc_core_get_resource_by_index(type, device), device));
    }
  }

#ifdef OC_SERVER
  for (const oc_resource_t *res = oc_ri_get_app_resources(); res != nullptr;
       res = res->next) {
    EXPECT_TRUE(oc_core_is_vertical_resource(res, res->device));
  }
#endif /* OC_SERVER */
}

TEST_F(TestCoreResourceWithDevice, GetDeviceIndex_P)
{
  EXPECT_TRUE(
    oc_core_get_device_index(oc_core_get_device_info(kDevice1ID)->di, nullptr));
#if defined(OC_SERVER) && defined(OC_DYNAMIC_ALLOCATION)
  size_t index{};
  EXPECT_TRUE(
    oc_core_get_device_index(oc_core_get_device_info(kDevice2ID)->di, &index));
  EXPECT_EQ(kDevice2ID, index);
#endif /* OC_SERVER && OC_DYNAMIC_ALLOCATION */
}

TEST_F(TestCoreResourceWithDevice, GetDeviceIndex_F)
{
  oc_uuid_t invalid{};
  EXPECT_FALSE(oc_core_get_device_index(invalid, nullptr));
}

TEST_F(TestCoreResourceWithDevice, SetName_P)
{
  std::string name = "new name";
  oc_core_device_set_name(kDevice1ID, name.c_str(), name.length());
  EXPECT_STREQ(name.c_str(),
               oc_string(oc_core_get_device_info(kDevice1ID)->name));

  // restore name
  oc_core_device_set_name(kDevice1ID, kDevice1Name.data(),
                          kDevice1Name.length());
  ASSERT_STREQ(kDevice1Name.data(),
               oc_string(oc_core_get_device_info(kDevice1ID)->name));
}

TEST_F(TestCoreResourceWithDevice, SetName_F)
{
  std::string name = "Test Device 2";
  oc_core_device_set_name(SIZE_MAX, name.c_str(), name.length());
  ASSERT_STRNE(name.c_str(),
               oc_string(oc_core_get_device_info(kDevice1ID)->name));
}

TEST_F(TestCoreResourceWithDevice, BindDeviceResourceType_F)
{
  oc_device_bind_resource_type(SIZE_MAX, "");
}

#ifdef OC_DYNAMIC_ALLOCATION

TEST_F(TestCoreResourceWithDevice, BindDeviceResourceType_P)
{
  auto epOpt = oc::TestDevice::GetEndpoint(kDevice1ID);
  ASSERT_TRUE(epOpt.has_value());
  auto ep = std::move(*epOpt);

  auto get_handler = [](oc_client_response_t *data) {
    ASSERT_EQ(OC_STATUS_OK, data->code);
    oc_string_array_t rt;
    size_t rt_len;
    oc_rep_get_string_array(data->payload, "rt", &rt, &rt_len);
    auto *rts = static_cast<std::vector<std::string> *>(data->user_data);
    for (size_t i = 0; i < rt_len; ++i) {
      rts->push_back(oc_string_array_get_item(rt, i));
    }
    oc::TestDevice::Terminate();
  };

  auto timeout = 1s;
  std::vector<std::string> rts;
  EXPECT_TRUE(oc_do_get_with_timeout("/oic/d", &ep, "if=oic.if.baseline",
                                     timeout.count(), get_handler, HIGH_QOS,
                                     &rts));
  oc::TestDevice::PoolEventsMsV1(timeout, true);
  sort(rts.begin(), rts.end());

  std::vector<std::string> exp_rts{ "oic.wk.d", "oic.d.test1" };
  sort(exp_rts.begin(), exp_rts.end());

  auto rts_equal = [](const std::vector<std::string> &lhs,
                      const std::vector<std::string> &rhs) {
    EXPECT_EQ(lhs.size(), rhs.size());
    for (size_t i = 0; i < lhs.size(); ++i) {
      EXPECT_EQ(lhs[i], rhs[i]);
    }
  };
  rts_equal(exp_rts, rts);

  std::vector<std::string> to_add_rts{
    "oic.d.test.dyn1",
    "oic.d.test.dyn2",
    "oic.d.test.dyn3",
  };
  for (const auto &add : to_add_rts) {
    oc_device_bind_resource_type(kDevice1ID, add.c_str());
    exp_rts.push_back(add);
  }
  sort(exp_rts.begin(), exp_rts.end());

  timeout = 1s;
  rts.clear();
  EXPECT_TRUE(oc_do_get_with_timeout("/oic/d", &ep, "if=oic.if.baseline",
                                     timeout.count(), get_handler, HIGH_QOS,
                                     &rts));
  oc::TestDevice::PoolEventsMsV1(timeout, true);
  sort(rts.begin(), rts.end());
  rts_equal(exp_rts, rts);
}

#endif /* OC_DYNAMIC_ALLOCATION */

#ifdef OC_HAS_FEATURE_DEVICE_ADD

class TestCoreResourceAddDevice : public testing::Test {
public:
  void SetUp() override { ASSERT_TRUE(oc::TestDevice::StartServer()); }

  void TearDown() override { oc::TestDevice::StopServer(); }

  static oc_add_new_device_t MakeDeviceConfig()
  {
    oc_add_new_device_t cfg{};
    cfg.name = kDeviceName.c_str();
    cfg.uri = kDeviceURI.c_str();
    cfg.rt = kDeviceType.c_str();
    cfg.spec_version = kOCFSpecVersion.c_str();
    cfg.data_model_version = kOCFDataModelVersion.c_str();
    return cfg;
  }

  static std::vector<oc_resource_t *> GetCoreResources()
  {
    std::vector<oc_resource_t *> resources{};
    for (size_t device = 0; device < oc_core_get_num_devices(); ++device) {
      for (int type = OCF_P; type <= OCF_D; ++type) {
        resources.push_back(oc_core_get_resource_by_index(type, device));
      }
    }
    return resources;
  }
};

TEST_F(TestCoreResourceAddDevice, AddDevice_F)
{
  size_t device_count = oc_core_get_num_devices();
  ASSERT_LT(0, device_count);
  // the index is used by a device
  EXPECT_EQ(nullptr, oc_core_add_new_device_at_index(MakeDeviceConfig(),
                                                     device_count - 1));
#ifndef OC_DYNAMIC_ALLOCATION
  EXPECT_EQ(nullptr, oc_core_add_new_device_at_index(MakeDeviceConfig(),
                                                     OC_MAX_NUM_DEVICES));
#endif /* !OC_DYNAMIC_ALLOCATION */
  // all required fields of the configuration must be set
  oc_add_new_device_t cfg = MakeDeviceConfig();
  cfg.name = nullptr;
  EXPECT_EQ(nullptr, oc_core_add_new_device_at_index(cfg, device_count));
  cfg = MakeDeviceConfig();
  cfg.data_model_version = nullptr;
  EXPECT_EQ(nullptr, oc_core_add_new_device_at_index(cfg, device_count));
  // the URI must fit the resource URI
  std::string uri(OC_MAX_STRING_LENGTH, 'a');
  cfg = MakeDeviceConfig();
  cfg.uri = uri.c_str();
  EXPECT_EQ(nullptr, oc_core_add_new_device_at_index(cfg, device_count));
  EXPECT_EQ(device_count, oc_core_get_num_devices());
}

// With static allocation the memory pools are sized for the devices configured
// at build time (the unit test configuration fits only one device), so the
// tests that add a device run only with dynamic allocation.
#ifdef OC_DYNAMIC_ALLOCATION

TEST_F(TestCoreResourceAddDevice, AddDevices)
{
  size_t device_count = oc_core_get_num_devices();
  oc_add_new_device_t cfg = MakeDeviceConfig();
  oc_uuid_t pi = oc_core_get_platform_info()->pi;
  for (size_t i = 0; i < 3; ++i) {
    size_t device = device_count + i;
    std::vector<oc_resource_t *> resources = GetCoreResources();
    std::vector<oc_device_info_t *> infos{};
    for (size_t d = 0; d < device; ++d) {
      infos.push_back(oc_core_get_device_info(d));
    }
    ASSERT_NE(nullptr, oc_core_add_new_device_at_index(cfg, device));
    ASSERT_EQ(device + 1, oc_core_get_num_devices());
    // the device information of the existing devices is not moved
    for (size_t d = 0; d < device; ++d) {
      EXPECT_EQ(infos[d], oc_core_get_device_info(d));
    }
    // the platform keeps its UUID
    EXPECT_TRUE(oc_uuid_is_equal(pi, oc_core_get_platform_info()->pi));
    std::vector<oc_resource_t *> after = GetCoreResources();
    ASSERT_LT(resources.size(), after.size());
    for (size_t j = 0; j < resources.size(); ++j) {
      EXPECT_EQ(resources[j], after[j]);
    }
    EXPECT_NE(nullptr, oc_core_get_resource_by_index(OCF_D, device));
#ifdef OC_SECURITY
    for (size_t d = 0; d <= device; ++d) {
      const oc_sec_acl_t *acl = oc_sec_get_acl(d);
      EXPECT_EQ(&acl->subjects_list, acl->subjects);
      const oc_sec_creds_t *cr = oc_sec_get_creds(d);
      EXPECT_EQ(&cr->creds_list, cr->creds);
    }
#endif /* OC_SECURITY */
  }
}

struct DeviceArrayItem
{
  const DeviceArrayItem *self;
  int value;
};

static void
deviceArrayItemMoved(void *item)
{
  auto *it = static_cast<DeviceArrayItem *>(item);
  it->self = it;
}

TEST(TestCoreDeviceArray, Grow)
{
  void *array = nullptr;
  constexpr size_t kCount = 64;
  for (size_t count = 1; count <= kCount; ++count) {
    array = oc_core_device_array_grow(array, sizeof(DeviceArrayItem), count,
                                      deviceArrayItemMoved);
    ASSERT_NE(nullptr, array);
    auto *items = static_cast<DeviceArrayItem *>(array);
    // the new item is zeroed
    EXPECT_EQ(nullptr, items[count - 1].self);
    EXPECT_EQ(0, items[count - 1].value);
    items[count - 1].self = &items[count - 1];
    items[count - 1].value = static_cast<int>(count);
    // the moved items are fixed by the callback and keep their values
    for (size_t i = 0; i < count; ++i) {
      EXPECT_EQ(&items[i], items[i].self);
      EXPECT_EQ(static_cast<int>(i + 1), items[i].value);
    }
  }
  free(array); // NOSONAR: allocated by realloc in oc_core_device_array_grow
}

TEST_F(TestCoreResourceAddDevice, AddDevice)
{
  size_t device = oc_core_get_num_devices();

  // the stack keeps pointers to the core resources (observers, timed
  // callbacks), so adding a device must not move them
  std::vector<oc_resource_t *> resources = GetCoreResources();
#ifdef OC_SOFTWARE_UPDATE
  oc_swupdate_action_schedule(kDevice1ID,
                              oc_clock_time() + 3600 * OC_CLOCK_SECOND);
  ASSERT_TRUE(oc_swupdate_action_is_scheduled(kDevice1ID));
#endif /* OC_SOFTWARE_UPDATE */
#ifdef OC_SECURITY
  size_t aces = oc_list_length(oc_sec_get_acl(kDevice1ID)->subjects);
  size_t creds = oc_list_length(oc_sec_get_creds(kDevice1ID)->creds);
#endif /* OC_SECURITY */

  oc_add_new_device_t cfg = MakeDeviceConfig();
  const oc_device_info_t *info = oc_core_add_new_device_at_index(cfg, device);
  ASSERT_NE(nullptr, info);
  ASSERT_EQ(device + 1, oc_core_get_num_devices());
  EXPECT_STREQ(kDeviceName.c_str(), oc_string(info->name));
  size_t index = SIZE_MAX;
  ASSERT_TRUE(oc_core_get_device_index(info->di, &index));
  EXPECT_EQ(device, index);

  std::vector<oc_resource_t *> after = GetCoreResources();
  ASSERT_LE(resources.size(), after.size());
  for (size_t i = 0; i < resources.size(); ++i) {
    EXPECT_EQ(resources[i], after[i]);
  }
  EXPECT_NE(nullptr, oc_core_get_resource_by_index(OCF_D, device));
  EXPECT_NE(nullptr, oc_core_get_resource_by_index(OCF_RES, device));

#ifdef OC_SOFTWARE_UPDATE
  EXPECT_TRUE(oc_swupdate_action_is_scheduled(kDevice1ID));
  EXPECT_FALSE(oc_swupdate_action_is_scheduled(device));
  EXPECT_NE(nullptr, oc_core_get_resource_by_index(OCF_SW_UPDATE, device));
  // the timed callbacks of the new device are independent of the others
  oc_swupdate_action_schedule(device, oc_clock_time() + 3600 * OC_CLOCK_SECOND);
  EXPECT_TRUE(oc_swupdate_action_is_scheduled(device));
  oc_swupdate_clear(oc_swupdate_get(device));
  EXPECT_FALSE(oc_swupdate_action_is_scheduled(device));
  EXPECT_TRUE(oc_swupdate_action_is_scheduled(kDevice1ID));
#endif /* OC_SOFTWARE_UPDATE */

#ifdef OC_SECURITY
  for (int type = OCF_SEC_DOXM; type <= OCF_SEC_SP; ++type) {
    EXPECT_NE(nullptr, oc_core_get_resource_by_index(type, device));
  }
  // lists of the existing devices must point into the grown arrays
  const oc_sec_acl_t *acl = oc_sec_get_acl(kDevice1ID);
  EXPECT_EQ(&acl->subjects_list, acl->subjects);
  EXPECT_EQ(aces, oc_list_length(acl->subjects));
  const oc_sec_creds_t *cr = oc_sec_get_creds(kDevice1ID);
  EXPECT_EQ(&cr->creds_list, cr->creds);
  EXPECT_EQ(creds, oc_list_length(cr->creds));

  EXPECT_FALSE(oc_sec_get_doxm(device)->owned);
  EXPECT_EQ(OC_DOS_RFOTM, oc_sec_get_pstat(device)->s);
#endif /* OC_SECURITY */

#ifndef _WIN32
  // the device is reachable after its connectivity is initialized
  // skipped on Windows: there the request is handled by device 0, the Windows
  // port does not handle devices whose connectivity is initialized at runtime
  ASSERT_EQ(0, oc_connectivity_init(device, cfg.ports));
  // the endpoints in the list are not bound to the device (ep->device is not
  // set), so oc::TestDevice::GetEndpoint cannot be used
  const oc_endpoint_t *ep_ptr = oc_connectivity_get_endpoints(device);
  unsigned flags = oc::TestDevice::defaultEndpointIncludeFlags();
  while (ep_ptr != nullptr &&
         ((ep_ptr->flags & flags) != flags || (ep_ptr->flags & SECURED) != 0)) {
    ep_ptr = ep_ptr->next;
  }
  ASSERT_NE(nullptr, ep_ptr);
  oc_endpoint_t ep = *ep_ptr;
  ep.next = nullptr;

  auto get_handler = [](oc_client_response_t *data) {
    oc::TestDevice::Terminate();
    ASSERT_EQ(OC_STATUS_OK, data->code);
    char *name = nullptr;
    size_t name_len = 0;
    ASSERT_TRUE(oc_rep_get_string(data->payload, "n", &name, &name_len));
    *static_cast<std::string *>(data->user_data) = std::string(name, name_len);
  };
  auto timeout = 1s;
  std::string name{};
  ASSERT_TRUE(oc_do_get_with_timeout("/oic/d", &ep, nullptr, timeout.count(),
                                     get_handler, HIGH_QOS, &name));
  oc::TestDevice::PoolEventsMsV1(timeout, true);
  EXPECT_EQ(kDeviceName, name);
#endif /* !_WIN32 */
}

TEST_F(TestCoreResourceAddDevice, RemoveDevice_F)
{
  size_t device_count = oc_core_get_num_devices();
  EXPECT_FALSE(oc_core_remove_device_at_index(device_count));

  size_t device = device_count;
  ASSERT_NE(nullptr,
            oc_core_add_new_device_at_index(MakeDeviceConfig(), device));
  ASSERT_TRUE(oc_core_remove_device_at_index(device));
  // already removed
  EXPECT_FALSE(oc_core_remove_device_at_index(device));
}

static void
dummyHandler(oc_request_t *request, oc_interface_mask_t, void *)
{
  oc_send_response(request, OC_STATUS_OK);
}

TEST_F(TestCoreResourceAddDevice, RemoveDevice)
{
  size_t device = oc_core_get_num_devices();
  oc_add_new_device_t cfg = MakeDeviceConfig();
  const oc_device_info_t *info = oc_core_add_new_device_at_index(cfg, device);
  ASSERT_NE(nullptr, info);
  oc_uuid_t di = info->di;
  EXPECT_FALSE(oc_core_device_is_removed(device));

  // application resource and collection of the device
  oc_resource_t *res = oc_new_resource("res", "/res", 1, device);
  ASSERT_NE(nullptr, res);
  oc_resource_bind_resource_type(res, "oic.r.test");
  oc_resource_set_request_handler(res, OC_GET, dummyHandler, nullptr);
  ASSERT_TRUE(oc_add_resource(res));
  // resource of another device is kept
  oc_resource_t *res1 = oc_new_resource("res", "/res", 1, kDevice1ID);
  ASSERT_NE(nullptr, res1);
  oc_resource_bind_resource_type(res1, "oic.r.test");
  oc_resource_set_request_handler(res1, OC_GET, dummyHandler, nullptr);
  ASSERT_TRUE(oc_add_resource(res1));
#ifdef OC_COLLECTIONS
  oc_resource_t *col = oc_new_collection("col", "/col", 1, device);
  ASSERT_NE(nullptr, col);
  oc_resource_bind_resource_type(col, "oic.wk.col");
  ASSERT_TRUE(oc_add_collection_v1(col));
  oc_link_t *link = oc_new_link(res);
  ASSERT_NE(nullptr, link);
  oc_collection_add_link(col, link);
#endif /* OC_COLLECTIONS */
#ifdef OC_SOFTWARE_UPDATE
  oc_swupdate_action_schedule(device, oc_clock_time() + 3600 * OC_CLOCK_SECOND);
  ASSERT_TRUE(oc_swupdate_action_is_scheduled(device));
#endif /* OC_SOFTWARE_UPDATE */

  ASSERT_TRUE(oc_core_remove_device_at_index(device));
  // the slot is kept
  EXPECT_EQ(device + 1, oc_core_get_num_devices());
  EXPECT_TRUE(oc_core_device_is_removed(device));
  EXPECT_FALSE(oc_core_get_device_index(di, nullptr));
  EXPECT_EQ(nullptr, oc_ri_get_app_resource_by_uri("/res", 4, device));
  EXPECT_EQ(res1, oc_ri_get_app_resource_by_uri("/res", 4, kDevice1ID));
#ifdef OC_COLLECTIONS
  EXPECT_EQ(nullptr, oc_get_collection_by_uri("/col", 4, device));
#endif /* OC_COLLECTIONS */
#ifdef OC_SOFTWARE_UPDATE
  EXPECT_FALSE(oc_swupdate_action_is_scheduled(device));
#endif /* OC_SOFTWARE_UPDATE */
  // the core resources of the removed device are not initialized
  EXPECT_EQ(nullptr, oc_core_get_resource_by_index(OCF_D, device));
#ifdef OC_SECURITY
  EXPECT_EQ(0, oc_list_length(oc_sec_get_acl(device)->subjects));
  EXPECT_EQ(0, oc_list_length(oc_sec_get_creds(device)->creds));
#endif /* OC_SECURITY */
  EXPECT_TRUE(oc_delete_resource(res1));
}

TEST_F(TestCoreResourceAddDevice, ReuseRemovedDevice)
{
  size_t device = oc_core_get_num_devices();
  oc_add_new_device_t cfg = MakeDeviceConfig();
  ASSERT_NE(nullptr, oc_core_add_new_device_at_index(cfg, device));
  ASSERT_NE(nullptr, oc_core_add_new_device_at_index(cfg, device + 1));
  ASSERT_TRUE(oc_core_remove_device_at_index(device));

  // the removed slot in the middle is reused, the next device is not changed
  oc_device_info_t *last = oc_core_get_device_info(device + 1);
  oc_uuid_t last_di = last->di;
  std::string name = "Reused";
  cfg.name = name.c_str();
  const oc_device_info_t *info = oc_core_add_new_device_at_index(cfg, device);
  ASSERT_NE(nullptr, info);
  EXPECT_EQ(device + 2, oc_core_get_num_devices());
  EXPECT_FALSE(oc_core_device_is_removed(device));
  EXPECT_STREQ(name.c_str(), oc_string(info->name));
  size_t index = SIZE_MAX;
  ASSERT_TRUE(oc_core_get_device_index(info->di, &index));
  EXPECT_EQ(device, index);
  EXPECT_EQ(last, oc_core_get_device_info(device + 1));
  EXPECT_TRUE(oc_uuid_is_equal(last_di, last->di));
  EXPECT_NE(nullptr, oc_core_get_resource_by_index(OCF_D, device));
#ifdef OC_SECURITY
  EXPECT_EQ(OC_DOS_RFOTM, oc_sec_get_pstat(device)->s);
  const oc_sec_acl_t *acl = oc_sec_get_acl(device);
  EXPECT_EQ(&acl->subjects_list, acl->subjects);
#endif /* OC_SECURITY */

  // the last slot is reused
  ASSERT_TRUE(oc_core_remove_device_at_index(device + 1));
  ASSERT_NE(nullptr, oc_core_add_new_device_at_index(cfg, device + 1));
  EXPECT_EQ(device + 2, oc_core_get_num_devices());
  EXPECT_FALSE(oc_core_device_is_removed(device + 1));
}

TEST_F(TestCoreResourceAddDevice, AddDeviceAfterPlaceholders)
{
  size_t device_count = oc_core_get_num_devices();
  size_t device = device_count + 3;
  oc_add_new_device_t cfg = MakeDeviceConfig();
  const oc_device_info_t *info = oc_core_add_new_device_at_index(cfg, device);
  ASSERT_NE(nullptr, info);
  EXPECT_EQ(device + 1, oc_core_get_num_devices());
  for (size_t i = device_count; i < device; ++i) {
    EXPECT_TRUE(oc_core_device_is_removed(i));
    // a placeholder cannot be removed
    EXPECT_FALSE(oc_core_remove_device_at_index(i));
  }
  EXPECT_FALSE(oc_core_device_is_removed(device));
  size_t index = SIZE_MAX;
  ASSERT_TRUE(oc_core_get_device_index(info->di, &index));
  EXPECT_EQ(device, index);

  // a placeholder can be used by a new device
  ASSERT_NE(nullptr, oc_core_add_new_device_at_index(cfg, device_count + 1));
  EXPECT_FALSE(oc_core_device_is_removed(device_count + 1));
  EXPECT_EQ(device + 1, oc_core_get_num_devices());
}

#endif /* OC_DYNAMIC_ALLOCATION */

#endif /* OC_HAS_FEATURE_DEVICE_ADD */
