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

#include "api/oc_core_res_internal.h"
#include "api/oc_storage_internal.h"
#include "api/oc_vod_map_internal.h"
#include "oc_core_res.h"
#include "port/oc_storage.h"
#include "port/oc_storage_internal.h"
#include "tests/gtest/Device.h"
#include "tests/gtest/Storage.h"

#include <gtest/gtest.h>

#include <array>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>

static constexpr size_t kBridgeDeviceID{ 0 };

class TestVodMap : public testing::Test {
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

  void SetUp() override
  {
    ASSERT_TRUE(oc::TestDevice::StartServer());
    oc_vod_map_init(kBridgeDeviceID);
  }

  void TearDown() override
  {
    oc_vod_map_free();
    oc::TestDevice::StopServer();
#ifdef OC_STORAGE
    ASSERT_EQ(0, oc::TestStorage.Clear());
    ASSERT_EQ(0, oc::TestStorage.Config());
#endif /* OC_STORAGE */
  }

  static size_t Add(const std::string &id, const std::string &econame)
  {
    return oc_vod_map_add_mapping_entry(
      reinterpret_cast<const uint8_t *>(id.c_str()), id.length(),
      econame.c_str());
  }

  static size_t Get(const std::string &id, const std::string &econame)
  {
    return oc_vod_map_get_vod_index(
      reinterpret_cast<const uint8_t *>(id.c_str()), id.length(),
      econame.c_str());
  }
};

TEST_F(TestVodMap, AddMappingEntry)
{
  size_t device_count = oc_core_get_num_devices();
  EXPECT_EQ(0, Get("vod1", "Zigbee"));
  // the first free index is after the existing devices
  size_t index1 = Add("vod1", "Zigbee");
  EXPECT_EQ(device_count, index1);
  EXPECT_EQ(index1, Get("vod1", "Zigbee"));
  // the same bridged device gets the same index
  EXPECT_EQ(index1, Add("vod1", "Zigbee"));
  // the econame is a part of the identifier
  size_t index2 = Add("vod1", "BLE");
  EXPECT_EQ(index1 + 1, index2);
  size_t index3 = Add("vod3", "BLE");
  EXPECT_EQ(index1 + 2, index3);

  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(index2);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(index2, vod->index);
  EXPECT_STREQ("BLE", oc_string(vod->econame));
  ASSERT_EQ(4, vod->v_id_size);
  EXPECT_EQ(0, memcmp("vod1", vod->v_id, vod->v_id_size));

  // the list is sorted by the index
  size_t prev = 0;
  for (const oc_virtual_device_t *v = oc_vod_map_get_mapping_list();
       v != nullptr; v = v->next) {
    EXPECT_LT(prev, v->index);
    prev = v->index;
  }

  // the index of a removed entry is reused
  oc_vod_map_remove_mapping_entry(index2);
  EXPECT_EQ(nullptr, oc_vod_map_get_mapping_entry(index2));
  EXPECT_EQ(0, Get("vod1", "BLE"));
  EXPECT_EQ(index2, Add("vod4", "BLE"));
  EXPECT_EQ(index3 + 1, Add("vod5", "BLE"));
}

TEST_F(TestVodMap, AddMappingEntry_F)
{
  EXPECT_EQ(0, oc_vod_map_add_mapping_entry(
                 reinterpret_cast<const uint8_t *>("vod"), 0, "BLE"));
}

#ifdef OC_DYNAMIC_ALLOCATION

TEST_F(TestVodMap, ReuseRemovedDevice)
{
  size_t device_count = oc_core_get_num_devices();
  oc_add_new_device_t cfg{};
  cfg.name = "Light";
  cfg.uri = "/oic/d";
  cfg.rt = "oic.d.light";
  cfg.spec_version = "ocf.2.2.7";
  cfg.data_model_version = "ocf.res.1.3.0";
  ASSERT_NE(nullptr, oc_core_add_new_device_at_index(cfg, device_count));
  ASSERT_NE(nullptr, oc_core_add_new_device_at_index(cfg, device_count + 1));
  ASSERT_TRUE(oc_core_remove_device_at_index(device_count));

  // the index of the removed device is free
  EXPECT_EQ(device_count, Add("vod1", "BLE"));
  // the next free index is after the devices
  EXPECT_EQ(device_count + 2, Add("vod2", "BLE"));
}

#endif /* OC_DYNAMIC_ALLOCATION */

#ifdef OC_STORAGE

TEST_F(TestVodMap, Load)
{
  size_t index1 = Add("vod1", "Zigbee");
  size_t index2 = Add("vod2", "BLE");
  size_t index3 = Add("vod3", "BLE");
  oc_vod_map_remove_mapping_entry(index2);

  oc_vod_map_free();
  EXPECT_EQ(nullptr, oc_vod_map_get_mapping_list());
  oc_vod_map_init(kBridgeDeviceID);
  EXPECT_EQ(index1, Get("vod1", "Zigbee"));
  EXPECT_EQ(0, Get("vod2", "BLE"));
  EXPECT_EQ(index3, Get("vod3", "BLE"));
  // the free index between the loaded entries is reused
  EXPECT_EQ(index2, Add("vod4", "BLE"));

  oc_vod_map_reset();
  EXPECT_EQ(nullptr, oc_vod_map_get_mapping_list());
  oc_vod_map_init(kBridgeDeviceID);
  EXPECT_EQ(nullptr, oc_vod_map_get_mapping_list());
}

static int
encodeInvalidEntries(size_t, const void *)
{
  struct Entry
  {
    const char *id;
    const char *econame;
    int64_t index;
    int64_t sid;
  };
  const std::vector<Entry> entries = {
    { "vod1", "Zigbee", 1, 1 },
    // invalid econame
    { "vod2", "ABC", 2, 2 },
    // the same VOD with another index
    { "vod1", "Zigbee", 3, 3 },
    // the index of another VOD
    { "vod4", "BLE", 1, 4 },
    // the index of the bridge
    { "vod5", "BLE", static_cast<int64_t>(kBridgeDeviceID), 5 },
    { "vod6", "BLE", 4, 7 },
    // the storage id of another VOD
    { "vod8", "BLE", 6, 1 },
    // invalid storage id
    { "vod9", "BLE", 7, 0 },
  };
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  for (const auto &entry : entries) {
    oc_rep_object_array_begin_item(vods);
    oc_rep_set_byte_string(vods, vod_id,
                           reinterpret_cast<const uint8_t *>(entry.id),
                           strlen(entry.id));
    oc_rep_set_text_string(vods, econame, entry.econame);
    oc_rep_set_int(vods, index, entry.index);
    oc_rep_set_int(vods, sid, entry.sid);
    oc_rep_object_array_end_item(vods);
  }
  // econame with an embedded NUL byte
  oc_rep_object_array_begin_item(vods);
  oc_rep_set_byte_string(vods, vod_id,
                         reinterpret_cast<const uint8_t *>("vod7"), 4);
  oc_rep_set_text_string_v1(vods, econame, "BLE\0X", 5);
  oc_rep_set_int(vods, index, 5);
  oc_rep_set_int(vods, sid, 8);
  oc_rep_object_array_end_item(vods);
  // missing storage id
  oc_rep_object_array_begin_item(vods);
  oc_rep_set_byte_string(vods, vod_id,
                         reinterpret_cast<const uint8_t *>("vod10"), 5);
  oc_rep_set_text_string(vods, econame, "BLE");
  oc_rep_set_int(vods, index, 8);
  oc_rep_object_array_end_item(vods);
  oc_rep_close_array(root, vods);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

TEST_F(TestVodMap, AddMappingEntry_StoreFailure)
{
  size_t index1 = Add("vod1", "BLE");
  ASSERT_NE(0, index1);
  // the list cannot be stored (it is larger than the storage buffer)
  std::string id(OC_MAX_APP_DATA_SIZE + 1, 'x');
  EXPECT_EQ(0, Add(id, "BLE"));
  EXPECT_EQ(0, Get(id, "BLE"));
  // the stored list is not changed
  oc_vod_map_free();
  oc_vod_map_init(kBridgeDeviceID);
  EXPECT_EQ(index1, Get("vod1", "BLE"));
  EXPECT_EQ(index1 + 1, Add("vod2", "BLE"));
}

TEST_F(TestVodMap, LoadInvalidEntries)
{
  oc_vod_map_free();
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                                    encodeInvalidEntries, nullptr));
  oc_vod_map_init(kBridgeDeviceID);

  // only the valid entries are loaded
  EXPECT_EQ(1, Get("vod1", "Zigbee"));
  EXPECT_EQ(0, Get("vod2", "ABC"));
  EXPECT_EQ(0, Get("vod4", "BLE"));
  EXPECT_EQ(0, Get("vod5", "BLE"));
  EXPECT_EQ(4, Get("vod6", "BLE"));
  EXPECT_EQ(0, Get("vod7", "BLE"));
  EXPECT_EQ(0, Get("vod8", "BLE"));
  EXPECT_EQ(0, Get("vod9", "BLE"));
  // an entry without a storage id is invalid
  EXPECT_EQ(0, Get("vod10", "BLE"));
  // the storage ids are not reused: the next one follows the highest loaded
  size_t index = Add("vod11", "BLE");
  ASSERT_NE(0, index);
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(index);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(8, vod->sid);
  size_t count = 0;
  for (const oc_virtual_device_t *v = oc_vod_map_get_mapping_list();
       v != nullptr; v = v->next) {
    ++count;
  }
  EXPECT_EQ(3, count);
}

static void
writeStored(const char *name, const std::vector<uint8_t> &data)
{
  std::array<char, OC_STORAGE_SVR_TAG_MAX> tag{};
  ASSERT_LT(
    0, oc_storage_gen_svr_tag(name, kBridgeDeviceID, tag.data(), tag.size()));
  ASSERT_EQ(static_cast<long>(data.size()),
            oc_storage_write(tag.data(), data.data(), data.size()));
}

static std::vector<uint8_t>
readStored(const char *name)
{
  std::array<char, OC_STORAGE_SVR_TAG_MAX> tag{};
  if (oc_storage_gen_svr_tag(name, kBridgeDeviceID, tag.data(), tag.size()) <
      0) {
    return {};
  }
  std::vector<uint8_t> data(1024);
  long ret = oc_storage_read(tag.data(), data.data(), data.size());
  data.resize(ret > 0 ? static_cast<size_t>(ret) : 0);
  return data;
}

static bool
hasStored(const char *name)
{
  return oc_storage_data_load(
           name, kBridgeDeviceID,
           [](const oc_rep_t *, size_t, void *) { // NOSONAR: C callback type
             return 0;
           },
           nullptr) > 0;
}

TEST_F(TestVodMap, AddMappingEntry_CopyErased)
{
  // the copy of the list stored before the list is erased after the list is
  // stored
  std::string id = "vod1";
  EXPECT_NE(0, Add(id, "BLE"));
  EXPECT_FALSE(hasStored(OC_VOD_MAP_COPY_STORE_NAME));
  EXPECT_TRUE(hasStored(OC_VOD_MAP_STORE_NAME));
}

#ifdef __linux__
static std::filesystem::path
storedPath(const char *name)
{
  std::array<char, OC_STORAGE_SVR_TAG_MAX> tag{};
  if (oc_storage_gen_svr_tag(name, kBridgeDeviceID, tag.data(), tag.size()) <
      0) {
    return {};
  }
  return std::filesystem::path(oc::TestStorage.Path()) / tag.data();
}

TEST_F(TestVodMap, AddMappingEntry_CopyKeptUntilStored)
{
  ASSERT_NE(0, Add("vod1", "BLE"));
  // the list cannot be stored (e.g. a failed storing truncated it): the stored
  // copy commits the change, it is the only complete list
  std::filesystem::path list = storedPath(OC_VOD_MAP_STORE_NAME);
  ASSERT_FALSE(list.empty());
  std::filesystem::remove(list);
  ASSERT_TRUE(std::filesystem::create_directory(list));
  size_t index2 = Add("vod2", "BLE");
  EXPECT_NE(0, index2);
  std::vector<uint8_t> copy = readStored(OC_VOD_MAP_COPY_STORE_NAME);
  ASSERT_FALSE(copy.empty());
  // a change that is stored neither as the list nor as the copy is reverted,
  // the copy is not replaced before the list is stored
  EXPECT_EQ(0, Add("vod3", "BLE"));
  EXPECT_EQ(0, Get("vod3", "BLE"));
  EXPECT_EQ(copy, readStored(OC_VOD_MAP_COPY_STORE_NAME));
  // the committed change is loaded from the copy at the next start
  oc_vod_map_free();
  std::filesystem::remove_all(list);
  ASSERT_TRUE(oc_vod_map_init(kBridgeDeviceID));
  EXPECT_EQ(index2, Get("vod2", "BLE"));
  EXPECT_FALSE(hasStored(OC_VOD_MAP_COPY_STORE_NAME));
  // the list is stored, the copy is erased
  size_t index3 = Add("vod3", "BLE");
  ASSERT_NE(0, index3);
  EXPECT_FALSE(hasStored(OC_VOD_MAP_COPY_STORE_NAME));
  oc_vod_map_free();
  ASSERT_TRUE(oc_vod_map_init(kBridgeDeviceID));
  EXPECT_NE(0, Get("vod1", "BLE"));
  EXPECT_EQ(index2, Get("vod2", "BLE"));
  EXPECT_EQ(index3, Get("vod3", "BLE"));
}
#endif /* __linux__ */

static int
encodeEntryAtIndex3(size_t, const void *)
{
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  oc_rep_object_array_begin_item(vods);
  std::string id = "vod1";
  oc_rep_set_byte_string(
    vods, vod_id, reinterpret_cast<const uint8_t *>(id.c_str()), id.length());
  oc_rep_set_text_string(vods, econame, "BLE");
  oc_rep_set_int(vods, index, 3);
  oc_rep_set_int(vods, sid, 5);
  oc_rep_object_array_end_item(vods);
  oc_rep_close_array(root, vods);
  oc_rep_set_int(root, nextsid, 6);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

TEST_F(TestVodMap, LoadEntryAtBridgeIndex)
{
  // the bridge device moved to the index of a VOD
  constexpr size_t kMovedBridgeDeviceID = 3;
  oc_vod_map_shutdown();
  ASSERT_TRUE(oc_vod_map_init(kMovedBridgeDeviceID));
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kMovedBridgeDeviceID,
                                    encodeEntryAtIndex3, nullptr));
  ASSERT_TRUE(oc_vod_map_init(kMovedBridgeDeviceID));

  // the VOD keeps its storage id and gets a new index
  size_t index = Get("vod1", "BLE");
  EXPECT_NE(0, index);
  EXPECT_NE(kMovedBridgeDeviceID, index);
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(index);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(5, vod->sid);
  EXPECT_EQ(nullptr, oc_vod_map_get_mapping_entry(kMovedBridgeDeviceID));
  EXPECT_EQ(6, oc_vod_map_next_storage_id());

  // the new index is stored
  ASSERT_TRUE(oc_vod_map_init(kMovedBridgeDeviceID));
  EXPECT_EQ(index, Get("vod1", "BLE"));
  vod = oc_vod_map_get_mapping_entry(index);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(5, vod->sid);
  oc_vod_map_shutdown();
}

TEST_F(TestVodMap, Init_UnreadableList)
{
  oc_vod_map_free();
  // the stored list cannot be parsed: it is not handled as an empty list
  writeStored(OC_VOD_MAP_STORE_NAME, { 0xbf });
  EXPECT_FALSE(oc_vod_map_init(kBridgeDeviceID));
  EXPECT_EQ(nullptr, oc_vod_map_get_mapping_list());
  // the stored list is kept unchanged
  EXPECT_EQ(std::vector<uint8_t>{ 0xbf }, readStored(OC_VOD_MAP_STORE_NAME));
}

TEST_F(TestVodMap, Init_EmptyList)
{
  oc_vod_map_free();
  // an empty store (e.g. erased) is an empty list
  writeStored(OC_VOD_MAP_STORE_NAME, {});
  writeStored(OC_VOD_MAP_COPY_STORE_NAME, {});
  EXPECT_TRUE(oc_vod_map_init(kBridgeDeviceID));
  EXPECT_EQ(nullptr, oc_vod_map_get_mapping_list());
}

TEST_F(TestVodMap, Init_CopyLoaded)
{
  size_t index1 = Add("vod1", "BLE");
  ASSERT_NE(0, index1);
  // the storing of the list was interrupted after its copy was stored: the
  // copy is the complete list
  std::vector<uint8_t> copy = readStored(OC_VOD_MAP_STORE_NAME);
  ASSERT_FALSE(copy.empty());
  writeStored(OC_VOD_MAP_COPY_STORE_NAME, copy);
  writeStored(OC_VOD_MAP_STORE_NAME, { 0xbf });
  oc_vod_map_free();
  ASSERT_TRUE(oc_vod_map_init(kBridgeDeviceID));
  EXPECT_EQ(index1, Get("vod1", "BLE"));
  // the copy is stored as the list (with a newer generation) and erased
  EXPECT_TRUE(hasStored(OC_VOD_MAP_STORE_NAME));
  EXPECT_NE(copy, readStored(OC_VOD_MAP_STORE_NAME));
  EXPECT_FALSE(hasStored(OC_VOD_MAP_COPY_STORE_NAME));
  oc_vod_map_free();
  ASSERT_TRUE(oc_vod_map_init(kBridgeDeviceID));
  EXPECT_EQ(index1, Get("vod1", "BLE"));
}

TEST_F(TestVodMap, Init_CopyUndecodedErased)
{
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                                    encodeEntryAtIndex3, nullptr));
  // an interrupted storing of the copy, the stored list is not changed
  writeStored(OC_VOD_MAP_COPY_STORE_NAME, { 0xbf });
  oc_vod_map_free();
  ASSERT_TRUE(oc_vod_map_init(kBridgeDeviceID));
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(3);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(5, vod->sid);
  EXPECT_TRUE(readStored(OC_VOD_MAP_COPY_STORE_NAME).empty());
  EXPECT_TRUE(hasStored(OC_VOD_MAP_STORE_NAME));
}

TEST_F(TestVodMap, Init_StaleCopyIgnored)
{
  size_t index1 = Add("vod1", "BLE");
  ASSERT_NE(0, index1);
  std::vector<uint8_t> stale = readStored(OC_VOD_MAP_STORE_NAME);
  ASSERT_FALSE(stale.empty());
  size_t index2 = Add("vod2", "BLE");
  ASSERT_NE(0, index2);
  // the storing of a newer list was interrupted before the copy of an earlier
  // list was erased (e.g. the copy was kept by a failed storing)
  writeStored(OC_VOD_MAP_COPY_STORE_NAME, stale);
  oc_vod_map_free();
  ASSERT_TRUE(oc_vod_map_init(kBridgeDeviceID));
  EXPECT_EQ(index1, Get("vod1", "BLE"));
  EXPECT_EQ(index2, Get("vod2", "BLE"));
  EXPECT_TRUE(readStored(OC_VOD_MAP_COPY_STORE_NAME).empty());
}

#ifdef __linux__
TEST_F(TestVodMap, Init_CopyReadError)
{
  size_t index1 = Add("vod1", "BLE");
  ASSERT_NE(0, index1);
  // the copy cannot be read now: it can be the only complete list, it is kept
  std::filesystem::path copy = storedPath(OC_VOD_MAP_COPY_STORE_NAME);
  ASSERT_FALSE(copy.empty());
  std::filesystem::remove(copy);
  ASSERT_TRUE(std::filesystem::create_directory(copy));
  oc_vod_map_free();
  EXPECT_FALSE(oc_vod_map_init(kBridgeDeviceID));
  EXPECT_TRUE(std::filesystem::is_directory(copy));
  std::filesystem::remove_all(copy);
  ASSERT_TRUE(oc_vod_map_init(kBridgeDeviceID));
  EXPECT_EQ(index1, Get("vod1", "BLE"));
}
#endif /* __linux__ */

TEST_F(TestVodMap, StorageIdsAreNotReused)
{
  size_t index1 = Add("vod1", "BLE");
  ASSERT_NE(0, index1);
  uint32_t sid1 = oc_vod_map_get_mapping_entry(index1)->sid;
  ASSERT_TRUE(oc_vod_map_remove_mapping_entry(index1));
  // the index is reused, the storage id is not, also after a restart
  oc_vod_map_free();
  oc_vod_map_init(kBridgeDeviceID);
  size_t index2 = Add("vod2", "BLE");
  EXPECT_EQ(index1, index2);
  EXPECT_LT(sid1, oc_vod_map_get_mapping_entry(index2)->sid);
}

TEST_F(TestVodMap, StorageSuffix)
{
  std::array<char, OC_STORAGE_SVR_TAG_MAX> tag{};
  ASSERT_LT(
    0, oc_storage_gen_svr_tag("doxm", kBridgeDeviceID, tag.data(), tag.size()));
  EXPECT_STREQ("doxm_b", tag.data());

  size_t index = Add("vod1", "BLE");
  ASSERT_NE(0, index);
  oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(index);
  // the index is used until the VOD is added
  ASSERT_LT(0, oc_storage_gen_svr_tag("doxm", index, tag.data(), tag.size()));
  EXPECT_EQ("doxm_" + std::to_string(index), std::string(tag.data()));
  vod->is_vod_added = true;
  ASSERT_LT(0, oc_storage_gen_svr_tag("doxm", index, tag.data(), tag.size()));
  EXPECT_EQ("doxm_v" + std::to_string(vod->sid), std::string(tag.data()));
  vod->is_vod_added = false;
}

#endif /* OC_STORAGE */

#endif /* OC_HAS_FEATURE_BRIDGE */
