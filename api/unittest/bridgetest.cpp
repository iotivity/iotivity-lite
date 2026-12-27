/******************************************************************
 *
 * Copyright 2023 ETRI Joo-Chul Kevin Lee (rune@etri.re.kr)
 * Copyright (c) 2026 plgd.dev s.r.o.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 ******************************************************************/

#include "util/oc_features.h"

#ifdef OC_HAS_FEATURE_BRIDGE

#include "api/oc_bridge_internal.h"
#include "api/oc_core_res_internal.h"
#include "api/oc_storage_internal.h"
#include "api/oc_vod_map_internal.h"
#include "oc_api.h"
#include "oc_bridge.h"
#include "oc_core_res.h"
#include "port/oc_connectivity.h"
#include "port/oc_storage.h"
#include "port/oc_storage_internal.h"
#include "tests/gtest/Device.h"
#include "tests/gtest/Endpoint.h"
#ifdef OC_CLOUD
#include "oc_client_state.h"
#include "oc_cloud.h"
#endif /* OC_CLOUD */
#ifdef OC_COLLECTIONS
#include "oc_collection.h"
#include "tests/gtest/Collection.h"
#endif /* OC_COLLECTIONS */
#include "tests/gtest/Storage.h"

#ifdef OC_SOFTWARE_UPDATE
#include "api/oc_swupdate_internal.h"
#include "oc_swupdate.h"
#endif /* OC_SOFTWARE_UPDATE */

#ifdef OC_SECURITY
#include "oc_store.h"
#include "security/oc_doxm_internal.h"
#include "security/oc_pstat_internal.h"
#endif /* OC_SECURITY */

#include <gtest/gtest.h>

#include <array>
#include <chrono>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

using namespace std::chrono_literals;

static constexpr size_t kBridgeDeviceID{ 0 };
static const std::string kBridgeName{ "Bridge" };
static const std::string kVODlistURI{ "/bridge/vodlist" };

struct VOD
{
  std::string id;
  std::string econame;
  std::string name;
};

static const VOD kVOD1{ "vod1", "Zigbee", "Light 1" };
static const VOD kVOD2{ "vod2", "BLE", "Light 2" };

#if defined(OC_STORAGE) && defined(OC_SECURITY)
// the size of the stored data, <= 0 if there are no data
static long
storedSize(const std::string &tag)
{
  return oc_storage_size(tag.c_str());
}
#endif /* OC_STORAGE && OC_SECURITY */

class TestBridge : public testing::Test {
public:
  static void SetUpTestCase()
  {
#ifdef OC_STORAGE
    ASSERT_EQ(0, oc::TestStorage.Config());
#endif /* OC_STORAGE */
  }

  static void TearDownTestCase()
  {
#ifdef OC_STORAGE
    ASSERT_EQ(0, oc::TestStorage.Clear());
#endif /* OC_STORAGE */
  }

  static int AddBridge()
  {
    return oc_bridge_add_bridge_device(kBridgeName.c_str(), "ocf.2.2.7",
                                       "ocf.res.1.3.0", nullptr, nullptr);
  }

  static void StartBridge()
  {
    oc::TestDevice::SetAddDevices(AddBridge);
    ASSERT_TRUE(oc::TestDevice::StartServer());
  }

  void SetUp() override { StartBridge(); }

  void TearDown() override
  {
    oc::TestDevice::StopServer();
#ifdef OC_STORAGE
    ASSERT_EQ(0, oc::TestStorage.Clear());
    ASSERT_EQ(0, oc::TestStorage.Config());
#endif /* OC_STORAGE */
  }

  static oc_add_new_device_t VODConfig(const char *uri, const char *name)
  {
    oc_add_new_device_t cfg{};
    cfg.uri = uri;
    cfg.rt = "oic.d.light";
    cfg.name = name;
    cfg.spec_version = "ocf.2.2.7";
    cfg.data_model_version = "ocf.res.1.3.0";
    return cfg;
  }

  static size_t AddVOD(const VOD &vod)
  {
    return oc_bridge_add_virtual_device(
      reinterpret_cast<const uint8_t *>(vod.id.c_str()), vod.id.length(),
      vod.econame.c_str(), VODConfig("/oic/d", vod.name.c_str()));
  }

  static size_t GetVODIndex(const VOD &vod)
  {
    return oc_bridge_get_virtual_device_index(
      reinterpret_cast<const uint8_t *>(vod.id.c_str()), vod.id.length(),
      vod.econame.c_str());
  }

  static bool IsConnected(size_t device)
  {
    return oc_connectivity_get_endpoints(device) != nullptr;
  }

  static size_t CountVods()
  {
    size_t count = 0;
    for (const oc_vods_t *vod = oc_bridge_get_vod_list(); vod != nullptr;
         vod = vod->next) {
      ++count;
    }
    return count;
  }

#ifdef OC_SECURITY
  // simulate the ownership change done by the onboarding tool
  static void SetOwned(size_t device, bool owned)
  {
    oc_sec_doxm_t *doxm = oc_sec_get_doxm(device);
    doxm->owned = owned;
    oc_sec_get_pstat(device)->s = owned ? OC_DOS_RFNOP : OC_DOS_RFOTM;
    oc_bridge_owned_changed(&doxm->deviceuuid, device, owned);
    // the connectivity is updated asynchronously
    oc::TestDevice::PoolEventsMsV1(50ms);
  }
#endif /* OC_SECURITY */
};

TEST_F(TestBridge, AddBridgeDevice)
{
  // only one bridge is supported
  EXPECT_NE(0, AddBridge());

  const oc_resource_t *res = oc_ri_get_app_resource_by_uri(
    kVODlistURI.c_str(), kVODlistURI.length(), kBridgeDeviceID);
  ASSERT_NE(nullptr, res);
  ASSERT_EQ(1, oc_string_array_get_allocated_size(res->types));
  EXPECT_STREQ("oic.r.vodlist", oc_string_array_get_item(res->types, 0));
  EXPECT_EQ(OC_IF_R | OC_IF_BASELINE, res->interfaces);
  EXPECT_EQ(OC_IF_R, res->default_interface);
  EXPECT_NE(0, res->properties & OC_DISCOVERABLE);
  EXPECT_NE(0, res->properties & OC_OBSERVABLE);
#ifdef OC_SECURITY
  // exposed only on secure endpoints
  EXPECT_NE(0, res->properties & OC_SECURE);
#endif /* OC_SECURITY */
  EXPECT_EQ(nullptr, oc_bridge_get_vod_list());
}

TEST_F(TestBridge, AddVirtualDevice_F)
{
  // invalid econame
  VOD vod = kVOD1;
  vod.econame = "matter";
  EXPECT_EQ(0, AddVOD(vod));
  EXPECT_FALSE(oc_bridge_is_valid_econame(nullptr));
  EXPECT_FALSE(oc_bridge_is_valid_econame("zigbee"));
  // invalid virtual device id
  EXPECT_EQ(0, oc_bridge_add_virtual_device(nullptr, 0, "BLE",
                                            VODConfig("/oic/d", "Light")));
  // not a VOD
  EXPECT_EQ(-1, oc_bridge_add_vod(kBridgeDeviceID));
  EXPECT_EQ(-1, oc_bridge_remove_virtual_device(kBridgeDeviceID));
  EXPECT_EQ(-1, oc_bridge_delete_virtual_device(kBridgeDeviceID));
  EXPECT_EQ(-1, oc_bridge_delete_virtual_device(42));
}

TEST_F(TestBridge, InitFailure)
{
  oc::TestDevice::StopServer();
  // the initialization fails after the bridge device was added
  oc::TestDevice::SetAddDevices([] {
    EXPECT_EQ(0, AddBridge());
    return -1;
  });
  EXPECT_FALSE(oc::TestDevice::StartServer());
  oc::TestDevice::StopServer();

  // the bridge was cleaned up, so it can be added again
  StartBridge();
  EXPECT_NE(nullptr, oc_ri_get_app_resource_by_uri(kVODlistURI.c_str(),
                                                   kVODlistURI.length(),
                                                   kBridgeDeviceID));
  EXPECT_NE(0, AddVOD(kVOD1));
}

TEST_F(TestBridge, AddVirtualDevice_KeepStoredMapping)
{
  // the stored mapping of a VOD (e.g. after a restart) is kept when the device
  // cannot be added
  size_t index = oc_vod_map_add_mapping_entry(
    reinterpret_cast<const uint8_t *>(kVOD1.id.c_str()), kVOD1.id.length(),
    kVOD1.econame.c_str());
  ASSERT_NE(0, index);
  EXPECT_EQ(0, oc_bridge_add_virtual_device(
                 reinterpret_cast<const uint8_t *>(kVOD1.id.c_str()),
                 kVOD1.id.length(), kVOD1.econame.c_str(),
                 VODConfig(nullptr, kVOD1.name.c_str())));
  EXPECT_EQ(index, oc_vod_map_get_vod_index(
                     reinterpret_cast<const uint8_t *>(kVOD1.id.c_str()),
                     kVOD1.id.length(), kVOD1.econame.c_str()));
  EXPECT_EQ(index, AddVOD(kVOD1));

  // a new mapping is removed when the device cannot be added
  EXPECT_EQ(0, oc_bridge_add_virtual_device(
                 reinterpret_cast<const uint8_t *>(kVOD2.id.c_str()),
                 kVOD2.id.length(), kVOD2.econame.c_str(),
                 VODConfig(nullptr, kVOD2.name.c_str())));
  EXPECT_EQ(0, oc_vod_map_get_vod_index(
                 reinterpret_cast<const uint8_t *>(kVOD2.id.c_str()),
                 kVOD2.id.length(), kVOD2.econame.c_str()));
}

TEST_F(TestBridge, AddVirtualDevice)
{
  size_t index1 = AddVOD(kVOD1);
  ASSERT_NE(0, index1);
  EXPECT_NE(kBridgeDeviceID, index1);
  EXPECT_EQ(index1, GetVODIndex(kVOD1));
  const oc_device_info_t *info = oc_core_get_device_info(index1);
  ASSERT_NE(nullptr, info);
  EXPECT_STREQ(kVOD1.name.c_str(), oc_string(info->name));
  const oc_resource_t *d = oc_core_get_resource_by_index(OCF_D, index1);
  ASSERT_NE(nullptr, d);
  bool virtual_rt = false;
  for (size_t i = 0; i < oc_string_array_get_allocated_size(d->types); ++i) {
    virtual_rt =
      virtual_rt ||
      std::string(oc_string_array_get_item(d->types, i)) == "oic.d.virtual";
  }
  EXPECT_TRUE(virtual_rt);

  const oc_virtual_device_t *vod = oc_bridge_get_vod_mapping_info(index1);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(index1, vod->index);
  EXPECT_STREQ(kVOD1.econame.c_str(), oc_string(vod->econame));
  EXPECT_TRUE(vod->is_vod_online);

  // the same bridged device gets the same index
  EXPECT_EQ(index1, AddVOD(kVOD1));
  size_t index2 = AddVOD(kVOD2);
  ASSERT_NE(0, index2);
  EXPECT_NE(index1, index2);
  EXPECT_EQ(index2, GetVODIndex(kVOD2));
}

#if defined(OC_CLIENT) && defined(OC_CLOUD)
TEST_F(TestBridge, AddVirtualDevice_CloudContext)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  // a VOD added after the start gets a cloud context
  const oc_cloud_context_t *ctx = oc_cloud_get_context(index);
  ASSERT_NE(nullptr, ctx);
  EXPECT_EQ(index, oc_cloud_get_device(ctx));

  // the context is removed with the deleted VOD (and deallocated
  // asynchronously)
  ASSERT_EQ(0, oc_bridge_delete_virtual_device(index));
  EXPECT_EQ(nullptr, oc_cloud_get_context(index));
  EXPECT_NE(nullptr, oc_cloud_get_context(kBridgeDeviceID));
  oc::TestDevice::PoolEventsMsV1(10ms);
}

static bool g_nestedRemoveResult = true;
static size_t g_nestedRemoveIndex = 0;

static void
removeDeviceResponseHandler(oc_client_response_t *)
{
  // the device of the callback is being removed
  g_nestedRemoveResult = oc_core_remove_device_at_index(g_nestedRemoveIndex);
}

TEST_F(TestBridge, DeleteVirtualDevice_RemovedByHandler)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  oc_endpoint_t ep{};
  ep.device = index;
  ep.flags = IPV6;
  oc_client_handler_t handler{};
  handler.response = removeDeviceResponseHandler;
  ASSERT_NE(nullptr, oc_ri_alloc_client_cb("/remove", &ep, OC_GET, nullptr,
                                           handler, LOW_QOS, nullptr));
  g_nestedRemoveIndex = index;
  g_nestedRemoveResult = true;
  ASSERT_EQ(0, oc_bridge_delete_virtual_device(index));
  // the removal in progress is not started again
  EXPECT_FALSE(g_nestedRemoveResult);
  EXPECT_TRUE(oc_core_device_is_removed(index));
  EXPECT_EQ(nullptr, oc_cloud_get_context(index));
  // no request of the removed device
  EXPECT_EQ(nullptr, oc_ri_alloc_client_cb("/removed", &ep, OC_GET, nullptr,
                                           handler, LOW_QOS, nullptr));
  oc::TestDevice::PoolEventsMsV1(10ms);
}

TEST_F(TestBridge, DeleteVirtualDevice_PreparedRequestCancelled)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  oc_endpoint_t ep = oc::endpoint::FromString("coap://[::1]:5683");
  ep.device = index;
  ASSERT_TRUE(oc_init_post(
    "/a", &ep, nullptr, [](oc_client_response_t *) {}, LOW_QOS, nullptr));
  ASSERT_EQ(0, oc_bridge_delete_virtual_device(index));
  // the payload is not encoded to the freed buffers of the request
  oc_rep_start_root_object();
  oc_rep_set_text_string(root, name, "payload of the cancelled request");
  oc_rep_end_root_object();
  // the request prepared for the removed device is not sent
  EXPECT_FALSE(oc_do_post());
}

TEST_F(TestBridge, AddVirtualDevice_CloudContextDeletedNotFreed)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  // the context of the deleted VOD is deallocated by the shutdown (the
  // asynchronous deallocation is not run)
  ASSERT_EQ(0, oc_bridge_delete_virtual_device(index));
  EXPECT_EQ(nullptr, oc_cloud_get_context(index));
}

#ifdef OC_STORAGE
TEST_F(TestBridge, AddVirtualDevice_CloudStoreOfVOD)
{
#ifdef OC_SECURITY
  // the cloud data of an owned device are kept at a restart
  SetOwned(kBridgeDeviceID, true);
  oc_sec_dump_doxm(kBridgeDeviceID);
  oc_sec_dump_pstat(kBridgeDeviceID);
#endif /* OC_SECURITY */
  oc_cloud_context_t *bridgeCtx = oc_cloud_get_context(kBridgeDeviceID);
  ASSERT_NE(nullptr, bridgeCtx);
  const std::string bridgeServer{ "coaps+tcp://bridge.cloud:5684" };
  ASSERT_EQ(0, oc_cloud_provision_conf_resource(
                 bridgeCtx, bridgeServer.c_str(), "access_token",
                 "00000000-0000-0000-0000-000000000001", "apn"));
  oc::TestDevice::PoolEventsMsV1(10ms);

  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  const oc_cloud_context_t *ctx = oc_cloud_get_context(index);
  ASSERT_NE(nullptr, ctx);
  oc::TestDevice::PoolEventsMsV1(10ms);

  // the VOD does not use (or reset) the stored cloud data of the bridge
  oc::TestDevice::StopServer();
  StartBridge();
  bridgeCtx = oc_cloud_get_context(kBridgeDeviceID);
  ASSERT_NE(nullptr, bridgeCtx);
  const oc_string_t *server = oc_cloud_get_server_uri(bridgeCtx);
  ASSERT_NE(nullptr, server);
  EXPECT_STREQ(bridgeServer.c_str(), oc_string(*server));
}
#endif /* OC_STORAGE */
#endif /* OC_CLIENT && OC_CLOUD */

#ifdef OC_SECURITY

TEST_F(TestBridge, UnownedBridge)
{
  // an unowned VOD is not accessible while the bridge is unowned
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  EXPECT_FALSE(IsConnected(index));
  EXPECT_FALSE(oc_bridge_get_vod_mapping_info(index)->is_vod_connected);

  // the bridge is owned, the unowned VOD is accessible
  SetOwned(kBridgeDeviceID, true);
  EXPECT_TRUE(IsConnected(index));
  // a VOD added while the bridge is owned is accessible
  size_t index2 = AddVOD(kVOD2);
  ASSERT_NE(0, index2);
  EXPECT_TRUE(IsConnected(index2));
  // the VOD is owned
  SetOwned(index2, true);
  EXPECT_TRUE(IsConnected(index2));

  // the bridge is unowned: the unowned VOD is disconnected, the owned VOD is
  // not changed
  SetOwned(kBridgeDeviceID, false);
  EXPECT_FALSE(IsConnected(index));
  EXPECT_EQ(OC_DOS_RFOTM, oc_sec_get_pstat(index)->s);
  EXPECT_TRUE(IsConnected(index2));
  EXPECT_TRUE(oc_is_owned_device(index2));
  EXPECT_EQ(1, CountVods());
}

TEST_F(TestBridge, UnownedBridge_OfflineVOD)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  size_t index2 = AddVOD(kVOD2);
  ASSERT_NE(0, index2);
  SetOwned(kBridgeDeviceID, true);
  SetOwned(index2, true);
  ASSERT_TRUE(IsConnected(index));

  // the VODs are offline when the bridge becomes unowned
  ASSERT_EQ(0, oc_bridge_remove_virtual_device(index));
  ASSERT_EQ(0, oc_bridge_remove_virtual_device(index2));
  oc_uuid_t uuid = oc_sec_get_doxm(index)->deviceuuid;
  oc_uuid_t uuid2 = oc_sec_get_doxm(index2)->deviceuuid;
  SetOwned(kBridgeDeviceID, false);
  // the unowned VOD is reset (a new temporary device UUID is generated)
  EXPECT_FALSE(oc_uuid_is_equal(uuid, oc_sec_get_doxm(index)->deviceuuid));
  // the owned VOD is not changed
  EXPECT_TRUE(oc_uuid_is_equal(uuid2, oc_sec_get_doxm(index2)->deviceuuid));
  EXPECT_TRUE(oc_is_owned_device(index2));

  // the VODs are online again, the unowned VOD is not reset again
  uuid = oc_sec_get_doxm(index)->deviceuuid;
  ASSERT_EQ(0, oc_bridge_add_vod(index));
  ASSERT_EQ(0, oc_bridge_add_vod(index2));
  SetOwned(index2, true);
  EXPECT_FALSE(IsConnected(index));
  EXPECT_TRUE(IsConnected(index2));
  EXPECT_TRUE(oc_uuid_is_equal(uuid, oc_sec_get_doxm(index)->deviceuuid));
}

TEST_F(TestBridge, OwnedVOD)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  EXPECT_EQ(nullptr, oc_bridge_get_vod_list());

  // the owned VOD is in the vods list
  SetOwned(index, true);
  EXPECT_TRUE(IsConnected(index));
  ASSERT_EQ(1, CountVods());
  const oc_vods_t *item = oc_bridge_get_vod_list();
  EXPECT_TRUE(oc_uuid_is_equal(oc_sec_get_doxm(index)->deviceuuid, item->di));
  EXPECT_STREQ(kVOD1.name.c_str(), oc_string(item->name));
  EXPECT_STREQ(kVOD1.econame.c_str(), oc_string(item->econame));
  EXPECT_EQ(item, oc_bridge_get_vod(item->di));
  EXPECT_EQ(oc_bridge_get_vod_mapping_info(index),
            oc_bridge_get_vod_mapping_info2(item));

  // the offline VOD stays in the vods list
  ASSERT_EQ(0, oc_bridge_remove_virtual_device(index));
  EXPECT_FALSE(IsConnected(index));
  EXPECT_FALSE(oc_bridge_get_vod_mapping_info(index)->is_vod_online);
  EXPECT_EQ(1, CountVods());
  ASSERT_EQ(0, oc_bridge_add_vod(index));
  EXPECT_TRUE(IsConnected(index));
  EXPECT_EQ(1, CountVods());

  // the unowned VOD is removed from the vods list
  SetOwned(index, false);
  EXPECT_EQ(0, CountVods());
  // the bridge is unowned, so the unowned VOD is not accessible
  EXPECT_FALSE(IsConnected(index));
}

TEST_F(TestBridge, DeleteVirtualDevice)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  SetOwned(index, true);
  oc_sec_dump_doxm(index);
  oc_sec_dump_pstat(index);
  ASSERT_EQ(1, CountVods());
#ifdef OC_STORAGE
  // the stored data of the VOD are bound to its storage id
  auto vodTag = [index](const char *name) {
    std::array<char, OC_STORAGE_SVR_TAG_MAX> tag{};
    EXPECT_LT(0, oc_storage_gen_svr_tag(name, index, tag.data(), tag.size()));
    return std::string(tag.data());
  };
  std::vector tags{ vodTag("doxm"), vodTag(OCF_SEC_PSTAT_STORE_NAME) };
#ifdef OC_PKI
  tags.push_back(vodTag("keypair"));
#endif /* OC_PKI */
  EXPECT_LT(0, storedSize(tags[0]));
#endif /* OC_STORAGE */

  ASSERT_EQ(0, oc_bridge_delete_virtual_device(index));
  EXPECT_EQ(0, CountVods());
#ifdef OC_STORAGE
  // the stored data of the deleted VOD are removed (the keypair is stored by
  // the reset of the VOD)
  for (const auto &tag : tags) {
    EXPECT_GE(0, storedSize(tag)) << tag;
  }
#endif /* OC_STORAGE */
  EXPECT_FALSE(IsConnected(index));
  EXPECT_TRUE(oc_core_device_is_removed(index));
  EXPECT_EQ(nullptr, oc_bridge_get_vod_mapping_info(index));
  EXPECT_EQ(0, GetVODIndex(kVOD1));

  // the index is not assigned to a new VOD until a restart
  size_t index2 = AddVOD(kVOD2);
  EXPECT_NE(0, index2);
  EXPECT_NE(index, index2);
  EXPECT_FALSE(oc_is_owned_device(index2));
  EXPECT_EQ(0, CountVods());
}

#ifdef OC_COLLECTIONS
TEST_F(TestBridge, DeleteVirtualDevice_RemovesLinksToCoreResources)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  // a collection of the bridge links a core resource of the VOD
  auto col = oc::NewCollection("col", "/col", kBridgeDeviceID);
  ASSERT_NE(nullptr, col);
  ASSERT_TRUE(oc_collection_add(col.get()));
  oc_resource_t *device_res = oc_core_get_resource_by_index(OCF_D, index);
  ASSERT_NE(nullptr, device_res);
  oc_link_t *link = oc_new_link(device_res);
  ASSERT_NE(nullptr, link);
  oc_collection_add_link(&col->res, link);
  ASSERT_NE(nullptr, oc_collection_get_links(&col->res));

  ASSERT_EQ(0, oc_bridge_delete_virtual_device(index));
  EXPECT_EQ(nullptr, oc_collection_get_links(&col->res));
}
#endif /* OC_COLLECTIONS */

#ifdef OC_SOFTWARE_UPDATE
TEST_F(TestBridge, DeleteVirtualDevice_SoftwareUpdateInProgress)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  // the application performs an update of the VOD
  oc_swupdate_get(index)->swupdatestate = OC_SWUPDATE_STATE_NSA;

  ASSERT_EQ(0, oc_bridge_delete_virtual_device(index));
  // a late notification for the deleted VOD is ignored
  oc_swupdate_notify_new_version_available(index, "2.0",
                                           OC_SWUPDATE_RESULT_CONN_FAIL);
  EXPECT_EQ(OC_SWUPDATE_STATE_IDLE, oc_swupdate_get(index)->swupdatestate);
  EXPECT_TRUE(oc_core_device_is_removed(index));

  // the index is not reused by a new VOD until a restart
  size_t index2 = AddVOD(kVOD2);
  ASSERT_NE(0, index2);
  EXPECT_NE(index, index2);
  EXPECT_EQ(OC_SWUPDATE_STATE_IDLE, oc_swupdate_get(index2)->swupdatestate);
}
#endif /* OC_SOFTWARE_UPDATE */

TEST_F(TestBridge, Restart_DeviceAtIndexOfVOD)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  SetOwned(index, true);
  oc_sec_dump_doxm(index);
  oc_sec_dump_pstat(index);
  oc_uuid_t di = oc_sec_get_doxm(index)->deviceuuid;
  ASSERT_EQ(1, CountVods());

  oc::TestDevice::StopServer();
  // the application adds a device after the bridge, it gets the index of the
  // VOD
  oc::TestDevice::SetAddDevices([] {
    if (AddBridge() != 0) {
      return -1;
    }
    return oc_add_device("/oic/d", "oic.d.light", "Light", "ocf.2.2.7",
                         "ocf.res.1.3.0", nullptr, nullptr);
  });
  ASSERT_TRUE(oc::TestDevice::StartServer());
  oc::TestDevice::SetAddDevices(AddBridge);

  // the device does not take over the ownership of the VOD
  EXPECT_FALSE(oc_is_owned_device(index));
  EXPECT_EQ(1, CountVods());

  // the VOD gets a new index and keeps its stored data
  size_t index2 = AddVOD(kVOD1);
  ASSERT_NE(0, index2);
  EXPECT_NE(index, index2);
  EXPECT_TRUE(oc_is_owned_device(index2));
  EXPECT_TRUE(oc_uuid_is_equal(di, oc_core_get_device_info(index2)->di));
  EXPECT_FALSE(oc_is_owned_device(index));
  EXPECT_EQ(1, CountVods());
}

TEST_F(TestBridge, Restart_MappingInfoOfVODNotAdded)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  SetOwned(index, true);
  oc_sec_dump_doxm(index);
  oc_sec_dump_pstat(index);

  oc::TestDevice::StopServer();
  StartBridge();

  // the owned VOD is listed, but it is not added after the restart
  const oc_vods_t *item = oc_bridge_get_vod_list();
  ASSERT_NE(nullptr, item);
  ASSERT_NE(0, item->sid);
  const oc_virtual_device_t *entry = oc_bridge_get_vod_mapping_info2(item);
  ASSERT_NE(nullptr, entry);
  EXPECT_EQ(item->sid, entry->sid);
  EXPECT_EQ(index, entry->index);
  EXPECT_FALSE(entry->is_vod_added);
}

TEST_F(TestBridge, AddVirtualDevice_StaleDataAtIndex)
{
  oc::TestDevice::StopServer();
  // an owned device follows the bridge
  oc::TestDevice::SetAddDevices([] {
    if (AddBridge() != 0) {
      return -1;
    }
    return oc_add_device("/oic/d", "oic.d.light", "Light", "ocf.2.2.7",
                         "ocf.res.1.3.0", nullptr, nullptr);
  });
  ASSERT_TRUE(oc::TestDevice::StartServer());
  oc::TestDevice::SetAddDevices(AddBridge);
  size_t light = kBridgeDeviceID + 1;
  oc_sec_get_doxm(light)->owned = true;
  oc_sec_dump_doxm(light);

  // the device is removed from the configuration
  oc::TestDevice::StopServer();
  StartBridge();

  // a new VOD at the index of the device does not take over its data
  size_t index = AddVOD(kVOD1);
  ASSERT_EQ(light, index);
  EXPECT_FALSE(oc_is_owned_device(index));
}

#ifdef OC_STORAGE
// rename the stored files with the suffix to the other suffix (the files of a
// device stored by a previous version are bound to its index)
static void
renameStored(std::string_view from_suffix, std::string_view to_suffix)
{
  for (const auto &entry :
       std::filesystem::directory_iterator(oc::TestStorage.Path())) {
    std::string name = entry.path().filename().string();
    if (!entry.is_regular_file() || name.size() <= from_suffix.size() ||
        name.compare(name.size() - from_suffix.size(), from_suffix.size(),
                     from_suffix) != 0) {
      continue;
    }
    std::string to = name.substr(0, name.size() - from_suffix.size());
    to.append(to_suffix);
    std::filesystem::rename(entry.path(), entry.path().parent_path() / to);
  }
}

static int
encodeLegacyVODMap(size_t, const void *)
{
  // the format of a previous version: no storage ids
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  oc_rep_object_array_begin_item(vods);
  oc_rep_set_byte_string(vods, vod_id,
                         reinterpret_cast<const uint8_t *>(kVOD1.id.c_str()),
                         kVOD1.id.length());
  oc_rep_set_text_string(vods, econame, kVOD1.econame.c_str());
  oc_rep_set_int(vods, index, 1);
  oc_rep_object_array_end_item(vods);
  oc_rep_close_array(root, vods);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

static int
encodeLegacyVODList(size_t, const void *data)
{
  // the format of a previous version: no storage ids; the entry of the VOD
  // and the entry of a VOD that became unowned (its device id changed)
  const auto *dis = static_cast<const std::array<oc_uuid_t, 2> *>(data);
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  for (const auto &di : *dis) {
    std::array<char, OC_UUID_LEN> di_str{};
    oc_uuid_to_str(&di, di_str.data(), di_str.size());
    oc_rep_object_array_begin_item(vods);
    oc_rep_set_text_string(vods, n, kVOD1.name.c_str());
    oc_rep_set_text_string(vods, di, di_str.data());
    oc_rep_set_text_string(vods, econame, kVOD1.econame.c_str());
    oc_rep_object_array_end_item(vods);
  }
  oc_rep_close_array(root, vods);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

TEST_F(TestBridge, Shutdown_ResetInRFOTMUsesOwnStorage)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  ASSERT_FALSE(oc_is_owned_device(kBridgeDeviceID));
  ASSERT_FALSE(oc_is_owned_device(index));
  uint32_t sid = oc_bridge_get_vod_mapping_info(index)->sid;

  // the devices in RFOTM are reset at shutdown, the data are written to the
  // tags of the bridge and the VOD
  const std::string vod_doxm = "doxm_v" + std::to_string(sid);
  ASSERT_EQ(0, oc_storage_write("doxm_b", (const uint8_t *)"", 0));
  ASSERT_EQ(0, oc_storage_write(vod_doxm.c_str(), (const uint8_t *)"", 0));
  oc::TestDevice::StopServer();
  EXPECT_LT(0, storedSize("doxm_b"));
  EXPECT_LT(0, storedSize(vod_doxm));
  EXPECT_GE(0, storedSize("doxm_" + std::to_string(kBridgeDeviceID)));
  EXPECT_GE(0, storedSize("doxm_" + std::to_string(index)));
  StartBridge();
}

TEST_F(TestBridge, Restart_LegacyStorage)
{
  SetOwned(kBridgeDeviceID, true);
  oc_sec_dump_doxm(kBridgeDeviceID);
  oc_sec_dump_pstat(kBridgeDeviceID);
  oc_uuid_t bridge_di = oc_sec_get_doxm(kBridgeDeviceID)->deviceuuid;
  size_t index = AddVOD(kVOD1);
  ASSERT_EQ(1, index);
  SetOwned(index, true);
  oc_sec_dump_doxm(index);
  oc_sec_dump_pstat(index);
  oc_uuid_t di = oc_sec_get_doxm(index)->deviceuuid;
  uint32_t sid = oc_bridge_get_vod_mapping_info(index)->sid;
  ASSERT_EQ(1, CountVods());

  oc::TestDevice::StopServer();
  // the data stored by a previous version are bound to the indexes, the VOD
  // mapping list has no storage ids
  const std::string bridge = "_" + std::to_string(kBridgeDeviceID);
  renameStored("_v" + std::to_string(sid), "_1");
  renameStored("_b", bridge);
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                                    encodeLegacyVODMap, nullptr));
  std::array<oc_uuid_t, 2> dis{ di, {} };
  // the stack is stopped, so the device id is not generated
  const std::string unowned_di = "12345678-1234-1234-1234-123456789012";
  ASSERT_LT(
    0, oc_str_to_uuid_v1(unowned_di.c_str(), unowned_di.length(), &dis[1]));
  ASSERT_LT(0,
            oc_storage_data_save(OC_BRIDGE_VODLIST_STORE_NAME, kBridgeDeviceID,
                                 encodeLegacyVODList, &dis));

  StartBridge();

  // the data are moved, the bridge and the VOD keep their ownership
  EXPECT_TRUE(oc_is_owned_device(kBridgeDeviceID));
  EXPECT_TRUE(
    oc_uuid_is_equal(bridge_di, oc_core_get_device_info(kBridgeDeviceID)->di));
  // the entries stored by the previous version have no storage id, they are
  // not listed until their owned VOD is added
  ASSERT_EQ(2, CountVods());
  for (const oc_vods_t *vod = oc_bridge_get_vod_list(); vod != nullptr;
       vod = vod->next) {
    EXPECT_EQ(0, vod->sid);
    EXPECT_FALSE(oc_bridge_vods_is_listed(vod));
  }
  EXPECT_EQ(index, AddVOD(kVOD1));
  const oc_vods_t *vod = oc_bridge_get_vod(di);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(oc_bridge_get_vod_mapping_info(index)->sid, vod->sid);
  EXPECT_TRUE(oc_bridge_vods_is_listed(vod));
  // the entry of the VOD that became unowned is not listed
  vod = oc_bridge_get_vod(dis[1]);
  ASSERT_NE(nullptr, vod);
  EXPECT_FALSE(oc_bridge_vods_is_listed(vod));
  EXPECT_TRUE(oc_is_owned_device(index));
  EXPECT_TRUE(oc_uuid_is_equal(di, oc_core_get_device_info(index)->di));
  EXPECT_NE(0, oc_bridge_get_vod_mapping_info(index)->sid);
  EXPECT_GE(0, storedSize("doxm_1"));
  EXPECT_GE(0, storedSize(std::string(OCF_SEC_PSTAT_STORE_NAME) + "_1"));
  EXPECT_GE(0, storedSize("doxm" + bridge));
  EXPECT_GE(0, storedSize(std::string(OC_VOD_MAP_STORE_NAME) + bridge));

  // the migration is not repeated, the data are kept
  oc::TestDevice::StopServer();
  StartBridge();
  EXPECT_TRUE(oc_is_owned_device(kBridgeDeviceID));
  EXPECT_TRUE(
    oc_uuid_is_equal(bridge_di, oc_core_get_device_info(kBridgeDeviceID)->di));
  EXPECT_EQ(index, AddVOD(kVOD1));
  EXPECT_TRUE(oc_is_owned_device(index));
  EXPECT_TRUE(oc_uuid_is_equal(di, oc_core_get_device_info(index)->di));
}

static int
encodeLegacyVODMapUnknownEconame(size_t, const void *)
{
  // an entry of a previous version with an econame unknown to this version
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  oc_rep_object_array_begin_item(vods);
  oc_rep_set_byte_string(vods, vod_id,
                         reinterpret_cast<const uint8_t *>(kVOD1.id.c_str()),
                         kVOD1.id.length());
  oc_rep_set_text_string(vods, econame, "Matter");
  oc_rep_set_int(vods, index, 1);
  oc_rep_object_array_end_item(vods);
  oc_rep_close_array(root, vods);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

TEST_F(TestBridge, Restart_LegacyUnknownEconame)
{
  oc::TestDevice::StopServer();
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                                    encodeLegacyVODMapUnknownEconame, nullptr));
  StartBridge();
  // the migrated VOD is added with its ecosystem name, a new VOD needs a valid
  // ecosystem name
  VOD vod{ kVOD1.id, "Matter", kVOD1.name };
  EXPECT_EQ(1, AddVOD(vod));
  EXPECT_NE(0, oc_bridge_get_vod_mapping_info(1)->sid);
  VOD other{ "vod2", "Matter", "Light 2" };
  EXPECT_EQ(0, AddVOD(other));

  // the VOD is added again after a restart
  oc::TestDevice::StopServer();
  StartBridge();
  EXPECT_EQ(1, AddVOD(vod));
}

static int
encodePlatformData(size_t, const void *)
{
  oc_rep_start_root_object();
  oc_rep_set_int(root, value, 1);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

TEST_F(TestBridge, PlatformDataStoredWithIndex)
{
  // the bridge is the device 0, the platform data are stored with the index 0
  // independently of the role of the device
  const std::string name = "platform_test";
  ASSERT_LT(0, oc_storage_platform_data_save(name.c_str(), encodePlatformData,
                                             nullptr));
  EXPECT_LT(0, storedSize(name + "_" + std::to_string(kBridgeDeviceID)));
  EXPECT_GE(0, storedSize(name + "_b"));

  oc::TestDevice::StopServer();
  StartBridge();
  EXPECT_LT(0, oc_storage_platform_data_load(
                 name.c_str(),
                 [](const oc_rep_t *, size_t device, void *) {
                   return device == 0 ? 0 : -1;
                 },
                 nullptr));
  ASSERT_TRUE(oc_storage_platform_data_clear(name.c_str()));
  EXPECT_GE(0, storedSize(name + "_" + std::to_string(kBridgeDeviceID)));
}

TEST_F(TestBridge, Restart_UnownedVODRemovedFromList)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  SetOwned(index, true);
  oc_sec_dump_doxm(index);
  oc_sec_dump_pstat(index);
  ASSERT_EQ(1, CountVods());
  uint32_t sid = oc_bridge_get_vod_mapping_info(index)->sid;
  EXPECT_EQ(sid, oc_bridge_get_vod_list()->sid);

  oc::TestDevice::StopServer();
  // the VOD became unowned, but the stored list of VODs was not updated
  const std::string suffix = "_v" + std::to_string(sid);
  ASSERT_EQ(
    0, oc_storage_write(("doxm" + suffix).c_str(), (const uint8_t *)"", 0));
  ASSERT_EQ(0, oc_storage_write(
                 (std::string(OCF_SEC_PSTAT_STORE_NAME) + suffix).c_str(),
                 (const uint8_t *)"", 0));
  StartBridge();
  // the VOD that is not added yet stays in the list
  EXPECT_EQ(1, CountVods());

  // the entry of the unowned VOD is removed when it is added
  ASSERT_EQ(index, AddVOD(kVOD1));
  EXPECT_FALSE(oc_is_owned_device(index));
  EXPECT_EQ(0, CountVods());

  oc::TestDevice::StopServer();
  StartBridge();
  EXPECT_EQ(0, CountVods());
}

TEST_F(TestBridge, Restart_LegacyStorageInterrupted)
{
  SetOwned(kBridgeDeviceID, true);
  oc_sec_dump_doxm(kBridgeDeviceID);
  oc_sec_dump_pstat(kBridgeDeviceID);
  oc_uuid_t bridge_di = oc_sec_get_doxm(kBridgeDeviceID)->deviceuuid;

  oc::TestDevice::StopServer();
  // an interrupted migration: the VOD mapping list is still stored at the
  // index, a copy is written partially
  const std::string bridge = "_" + std::to_string(kBridgeDeviceID);
  renameStored("_b", bridge);
  // CBOR encoded empty VOD mapping list: {"vods": []}
  const std::array<uint8_t, 7> map{ 0xa1, 0x64, 'v', 'o', 'd', 's', 0x80 };
  ASSERT_EQ(
    static_cast<long>(map.size()),
    oc_storage_write((std::string(OC_VOD_MAP_STORE_NAME) + bridge).c_str(),
                     map.data(), map.size()));
  const std::array<uint8_t, 3> partial{ 0xbf, 0x01, 0x02 };
  ASSERT_EQ(static_cast<long>(partial.size()),
            oc_storage_write("doxm_b", partial.data(), partial.size()));

  StartBridge();

  EXPECT_TRUE(oc_is_owned_device(kBridgeDeviceID));
  EXPECT_TRUE(
    oc_uuid_is_equal(bridge_di, oc_core_get_device_info(kBridgeDeviceID)->di));
  EXPECT_GE(0, storedSize(std::string(OC_VOD_MAP_STORE_NAME) + bridge));
  EXPECT_GE(0, storedSize("doxm" + bridge));
}

TEST_F(TestBridge, Restart_IndexDataWithoutVODMap)
{
  SetOwned(kBridgeDeviceID, true);
  oc_sec_dump_doxm(kBridgeDeviceID);
  oc_sec_dump_pstat(kBridgeDeviceID);
  oc_uuid_t bridge_di = oc_sec_get_doxm(kBridgeDeviceID)->deviceuuid;

  oc::TestDevice::StopServer();
  // data at the index of the bridge device without a VOD mapping list (e.g. of
  // a device stored before the bridging was enabled) are not taken by the
  // bridge device
  const std::string bridge = "_" + std::to_string(kBridgeDeviceID);
  std::filesystem::remove(oc::TestStorage.Path() + "/" + OC_VOD_MAP_STORE_NAME +
                          "_b");
  renameStored("_b", bridge);

  StartBridge();

  EXPECT_FALSE(oc_is_owned_device(kBridgeDeviceID));
  EXPECT_FALSE(
    oc_uuid_is_equal(bridge_di, oc_core_get_device_info(kBridgeDeviceID)->di));
  EXPECT_LT(0, storedSize("doxm" + bridge));
  EXPECT_LT(0, storedSize(std::string(OCF_SEC_PSTAT_STORE_NAME) + bridge));
}

TEST_F(TestBridge, AddVirtualDevice_LostVODMap)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  SetOwned(index, true);
  oc_sec_dump_doxm(index);

  // the stored VOD mapping list is lost, the storage ids start again
  oc::TestDevice::StopServer();
  std::filesystem::remove(oc::TestStorage.Path() + "/" + OC_VOD_MAP_STORE_NAME +
                          "_b");
  StartBridge();

  // a new VOD does not take over the stored data of the storage id
  size_t index2 = AddVOD(kVOD2);
  ASSERT_NE(0, index2);
  EXPECT_FALSE(oc_is_owned_device(index2));

  // and the cleared data are not loaded after a restart
  oc::TestDevice::StopServer();
  StartBridge();
  index2 = AddVOD(kVOD2);
  ASSERT_NE(0, index2);
  EXPECT_FALSE(oc_is_owned_device(index2));
}
#endif /* OC_STORAGE */

TEST_F(TestBridge, Restart)
{
  size_t index1 = AddVOD(kVOD1);
  ASSERT_NE(0, index1);
  size_t index2 = AddVOD(kVOD2);
  ASSERT_NE(0, index2);
  SetOwned(index2, true);
  oc_sec_dump_doxm(index2);
  oc_sec_dump_pstat(index2);
  oc_uuid_t di2 = oc_sec_get_doxm(index2)->deviceuuid;
  ASSERT_EQ(1, CountVods());

  oc::TestDevice::StopServer();
  StartBridge();

  // the vods list contains the owned VOD even before it is added
  ASSERT_EQ(1, CountVods());
  EXPECT_TRUE(oc_uuid_is_equal(di2, oc_bridge_get_vod_list()->di));
  EXPECT_EQ(0, GetVODIndex(kVOD2));

  // the bridged devices get the same indexes (in any order), the stored data
  // of the VODs are loaded
  EXPECT_EQ(index2, AddVOD(kVOD2));
  EXPECT_TRUE(oc_is_owned_device(index2));
  EXPECT_TRUE(oc_uuid_is_equal(di2, oc_core_get_device_info(index2)->di));
  EXPECT_TRUE(IsConnected(index2));
  EXPECT_EQ(1, CountVods());
  EXPECT_EQ(index1, AddVOD(kVOD1));
  EXPECT_FALSE(oc_is_owned_device(index1));
  EXPECT_FALSE(IsConnected(index1));
}

#else /* !OC_SECURITY */

TEST_F(TestBridge, VirtualDevices)
{
  size_t index = AddVOD(kVOD1);
  ASSERT_NE(0, index);
  EXPECT_TRUE(IsConnected(index));
  EXPECT_EQ(1, CountVods());

  ASSERT_EQ(0, oc_bridge_remove_virtual_device(index));
  EXPECT_FALSE(IsConnected(index));
  EXPECT_EQ(1, CountVods());
  ASSERT_EQ(0, oc_bridge_add_vod(index));
  EXPECT_TRUE(IsConnected(index));

  ASSERT_EQ(0, oc_bridge_delete_virtual_device(index));
  EXPECT_EQ(0, CountVods());
  EXPECT_TRUE(oc_core_device_is_removed(index));
}

#endif /* OC_SECURITY */

#endif /* OC_HAS_FEATURE_BRIDGE */
