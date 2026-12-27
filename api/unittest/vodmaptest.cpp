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
  // steps and indexes recorded by the migration callbacks (C function pointers
  // without a user data)
  static inline std::vector<oc_vod_map_migrate_step_t> migrateSteps{};
  static inline std::vector<size_t> commitIndexes{};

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
  // an entry without a storage id is a legacy one, it gets an id later
  EXPECT_EQ(8, Get("vod10", "BLE"));
  const oc_virtual_device_t *legacy = oc_vod_map_get_mapping_entry(8);
  ASSERT_NE(nullptr, legacy);
  EXPECT_EQ(0, legacy->sid);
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
  EXPECT_EQ(4, count);
  // the legacy entry is stored without a storage id, it is loaded again
  oc_vod_map_free();
  oc_vod_map_init(kBridgeDeviceID);
  EXPECT_EQ(8, Get("vod10", "BLE"));
  legacy = oc_vod_map_get_mapping_entry(8);
  ASSERT_NE(nullptr, legacy);
  EXPECT_EQ(0, legacy->sid);
  // the legacy entry keeps no storage id if its data cannot be moved
  EXPECT_FALSE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t step) {
      return step != OC_VOD_MAP_MIGRATE_COPY;
    }));
  EXPECT_EQ(0, legacy->sid);
  // the legacy entry gets a storage id that has not been used yet
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t) {
      return true;
    }));
  EXPECT_EQ(9, legacy->sid);
}

static int
encodeLegacyEntry(size_t, const void *data)
{
  // the format of a previous version: no storage ids
  const auto *id = static_cast<const std::string *>(data);
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  oc_rep_object_array_begin_item(vods);
  oc_rep_set_byte_string(
    vods, vod_id, reinterpret_cast<const uint8_t *>(id->c_str()), id->length());
  oc_rep_set_text_string(vods, econame, "BLE");
  oc_rep_set_int(vods, index, 1);
  oc_rep_object_array_end_item(vods);
  oc_rep_close_array(root, vods);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

static int
encodeLegacyEntryWithNextSid(size_t, const void *data)
{
  // the list before the migration as it is stored by the migration
  const auto *id = static_cast<const std::string *>(data);
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  oc_rep_object_array_begin_item(vods);
  oc_rep_set_byte_string(
    vods, vod_id, reinterpret_cast<const uint8_t *>(id->c_str()), id->length());
  oc_rep_set_text_string(vods, econame, "BLE");
  oc_rep_set_int(vods, index, 1);
  oc_rep_object_array_end_item(vods);
  oc_rep_close_array(root, vods);
  oc_rep_set_int(root, nextsid, 1);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

TEST_F(TestVodMap, MigrateLegacyEntries_StoreFailure)
{
  oc_vod_map_free();
  // the largest legacy list that can be stored before the migration, the list
  // with the storage id cannot be stored
  std::string id;
  for (size_t len = OC_MAX_APP_DATA_SIZE; len > 0; --len) {
    id.assign(len, 'x');
    if (oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                             encodeLegacyEntryWithNextSid, &id) > 0) {
      break;
    }
  }
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                                    encodeLegacyEntry, &id));
  oc_vod_map_init(kBridgeDeviceID);
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(1);
  ASSERT_NE(nullptr, vod);
  ASSERT_EQ(0, vod->sid);

  TestVodMap::migrateSteps.clear();
  EXPECT_FALSE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t step) {
      TestVodMap::migrateSteps.push_back(step);
      return true;
    }));
  // the copies are erased and the entry keeps no storage id
  std::vector expected{ OC_VOD_MAP_MIGRATE_COPY, OC_VOD_MAP_MIGRATE_ROLLBACK };
  EXPECT_EQ(expected, TestVodMap::migrateSteps);
  EXPECT_EQ(0, vod->sid);

  // the stored list is not changed, the migration is retried after a restart
  oc_vod_map_free();
  oc_vod_map_init(kBridgeDeviceID);
  vod = oc_vod_map_get_mapping_entry(1);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(0, vod->sid);
}

TEST_F(TestVodMap, MigrateLegacyEntries_EraseFailure)
{
  oc_vod_map_free();
  std::string id = "vod1";
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                                    encodeLegacyEntry, &id));
  oc_vod_map_init(kBridgeDeviceID);

  // the data at the index cannot be erased, the migration is not finished
  TestVodMap::migrateSteps.clear();
  EXPECT_FALSE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t step) {
      TestVodMap::migrateSteps.push_back(step);
      return step != OC_VOD_MAP_MIGRATE_COMMIT;
    }));
  std::vector expected{ OC_VOD_MAP_MIGRATE_COPY, OC_VOD_MAP_MIGRATE_COMMIT };
  EXPECT_EQ(expected, TestVodMap::migrateSteps);
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(1);
  ASSERT_NE(nullptr, vod);
  uint32_t sid = vod->sid;
  EXPECT_NE(0, sid);

  // the data are erased at the next start, the storage id is kept
  oc_vod_map_free();
  oc_vod_map_init(kBridgeDeviceID);
  TestVodMap::migrateSteps.clear();
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t step) {
      TestVodMap::migrateSteps.push_back(step);
      return true;
    }));
  expected = { OC_VOD_MAP_MIGRATE_COMMIT };
  EXPECT_EQ(expected, TestVodMap::migrateSteps);
  vod = oc_vod_map_get_mapping_entry(1);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(sid, vod->sid);
  EXPECT_FALSE(vod->erase_index_data);

  // and not again
  oc_vod_map_free();
  oc_vod_map_init(kBridgeDeviceID);
  TestVodMap::migrateSteps.clear();
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t step) {
      TestVodMap::migrateSteps.push_back(step);
      return true;
    }));
  EXPECT_TRUE(TestVodMap::migrateSteps.empty());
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

TEST_F(TestVodMap, MigrateLegacyEntries_Interrupted)
{
  oc_vod_map_free();
  // the storing of the migrated list was interrupted: the list before the
  // migration is stored, the stored list is incomplete
  std::string id = "vod1";
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_MIGRATION_STORE_NAME,
                                    kBridgeDeviceID, encodeLegacyEntry, &id));
  writeStored(OC_VOD_MAP_STORE_NAME, { 0xbf });
  oc_vod_map_init(kBridgeDeviceID);
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(1);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(0, vod->sid);

  // the migration is repeated, the list before the migration is erased
  TestVodMap::migrateSteps.clear();
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t step) {
      TestVodMap::migrateSteps.push_back(step);
      return true;
    }));
  std::vector expected{ OC_VOD_MAP_MIGRATE_COPY, OC_VOD_MAP_MIGRATE_COMMIT };
  EXPECT_EQ(expected, TestVodMap::migrateSteps);
  EXPECT_FALSE(hasStored(OC_VOD_MAP_MIGRATION_STORE_NAME));
  uint32_t sid = vod->sid;
  EXPECT_NE(0, sid);

  oc_vod_map_free();
  oc_vod_map_init(kBridgeDeviceID);
  vod = oc_vod_map_get_mapping_entry(1);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(sid, vod->sid);
}

static int
encodeLegacyEntryWithMarker(size_t, const void *data)
{
  // the list before the migration with a field that is not written by the
  // migration
  const auto *id = static_cast<const std::string *>(data);
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  oc_rep_object_array_begin_item(vods);
  oc_rep_set_byte_string(
    vods, vod_id, reinterpret_cast<const uint8_t *>(id->c_str()), id->length());
  oc_rep_set_text_string(vods, econame, "BLE");
  oc_rep_set_int(vods, index, 1);
  oc_rep_object_array_end_item(vods);
  oc_rep_close_array(root, vods);
  // larger than the fields written by the migration (nextsid), smaller than
  // the fields of a migrated entry
  oc_rep_set_text_string(root, marker, "12345678");
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

TEST_F(TestVodMap, MigrateLegacyEntries_LoadedCheckpointNotStoredAgain)
{
  oc_vod_map_free();
  // the largest list before the migration that can be stored, the migrated list
  // cannot be stored
  std::string id;
  for (size_t len = OC_MAX_APP_DATA_SIZE; len > 0; --len) {
    id.assign(len, 'x');
    if (oc_storage_data_save(OC_VOD_MAP_MIGRATION_STORE_NAME, kBridgeDeviceID,
                             encodeLegacyEntryWithMarker, &id) > 0) {
      break;
    }
  }
  writeStored(OC_VOD_MAP_STORE_NAME, { 0xbf });
  oc_vod_map_init(kBridgeDeviceID);
  ASSERT_NE(nullptr, oc_vod_map_get_mapping_entry(1));

  // the loaded list before the migration is not stored again, it is kept as it
  // was loaded when the migrated list cannot be stored
  EXPECT_FALSE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t) {
      return true;
    }));
  bool marker = false;
  EXPECT_LT(0, oc_storage_data_load(
                 OC_VOD_MAP_MIGRATION_STORE_NAME, kBridgeDeviceID,
                 [](const oc_rep_t *rep, size_t, void *data) {
                   char *str = nullptr;
                   size_t len = 0;
                   *static_cast<bool *>(data) =
                     oc_rep_get_string(rep, "marker", &str, &len);
                   return 0;
                 },
                 &marker));
  EXPECT_TRUE(marker);

  // the migration is repeated from it after a restart
  oc_vod_map_free();
  oc_vod_map_init(kBridgeDeviceID);
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(1);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(0, vod->sid);
}

TEST_F(TestVodMap, MigrateLegacyEntries_LoadIncomplete)
{
  oc_vod_map_free();
  std::string id = "vod1";
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                                    encodeLegacyEntry, &id));
  oc_vod_map_init(kBridgeDeviceID);
  // another stored entry was not loaded: nothing is migrated or stored
  oc_vod_map_set_load_incomplete();
  TestVodMap::migrateSteps.clear();
  EXPECT_FALSE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t step) {
      TestVodMap::migrateSteps.push_back(step);
      return true;
    }));
  EXPECT_TRUE(TestVodMap::migrateSteps.empty());
  EXPECT_FALSE(hasStored(OC_VOD_MAP_MIGRATION_STORE_NAME));

  // the migration is done at the next start
  oc_vod_map_free();
  oc_vod_map_init(kBridgeDeviceID);
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t) {
      return true;
    }));
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(1);
  ASSERT_NE(nullptr, vod);
  EXPECT_NE(0, vod->sid);
}

TEST_F(TestVodMap, MigrateLegacyEntries_StoreBeforeMigrationInterrupted)
{
  oc_vod_map_free();
  std::string id = "vod1";
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                                    encodeLegacyEntry, &id));
  // the storing of the list before the migration was interrupted, the stored
  // list is used
  writeStored(OC_VOD_MAP_MIGRATION_STORE_NAME, { 0xbf });
  oc_vod_map_init(kBridgeDeviceID);
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(1);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(0, vod->sid);
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t) {
      return true;
    }));
  EXPECT_NE(0, vod->sid);
  EXPECT_FALSE(hasStored(OC_VOD_MAP_MIGRATION_STORE_NAME));
}

static int
encodeSkippedLegacyEntry(size_t, const void *)
{
  // a legacy entry that is skipped when it is loaded (at the index 0)
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  oc_rep_object_array_begin_item(vods);
  oc_rep_set_byte_string(vods, vod_id, reinterpret_cast<const uint8_t *>("v"),
                         1);
  oc_rep_set_text_string(vods, econame, "BLE");
  oc_rep_set_int(vods, index, 0);
  oc_rep_object_array_end_item(vods);
  oc_rep_close_array(root, vods);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

TEST_F(TestVodMap, MigrateLegacyEntries_InterruptedWithoutLegacyEntries)
{
  oc_vod_map_free();
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_MIGRATION_STORE_NAME,
                                    kBridgeDeviceID, encodeSkippedLegacyEntry,
                                    nullptr));
  std::string id = "vod1";
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                                    encodeLegacyEntry, &id));
  // the list before the migration is loaded, no legacy entry is left
  oc_vod_map_init(kBridgeDeviceID);
  EXPECT_EQ(nullptr, oc_vod_map_get_mapping_entry(1));
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t) {
      return true;
    }));
  // the list before the migration is erased and it is not loaded again
  EXPECT_FALSE(hasStored(OC_VOD_MAP_MIGRATION_STORE_NAME));
  oc_vod_map_free();
  oc_vod_map_init(kBridgeDeviceID);
  EXPECT_EQ(nullptr, oc_vod_map_get_mapping_entry(1));
}

static int encodeEntryAtIndex3(size_t, const void *data);

TEST_F(TestVodMap, MigrateLegacyEntries_UnreadableList)
{
  oc_vod_map_free();
  // the stored list cannot be parsed: it is not handled as an empty list
  writeStored(OC_VOD_MAP_STORE_NAME, { 0xbf });
  oc_vod_map_init(kBridgeDeviceID);
  EXPECT_EQ(nullptr, oc_vod_map_get_mapping_entry(1));
  TestVodMap::migrateSteps.clear();
  EXPECT_FALSE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t step) {
      TestVodMap::migrateSteps.push_back(step);
      return true;
    }));
  EXPECT_TRUE(TestVodMap::migrateSteps.empty());
  // the stored list is kept unchanged
  EXPECT_EQ(std::vector<uint8_t>{ 0xbf }, readStored(OC_VOD_MAP_STORE_NAME));
  EXPECT_FALSE(hasStored(OC_VOD_MAP_MIGRATION_STORE_NAME));
}

TEST_F(TestVodMap, MigrateLegacyEntries_EmptyList)
{
  oc_vod_map_free();
  // an empty store (e.g. erased) is an empty list
  writeStored(OC_VOD_MAP_STORE_NAME, {});
  writeStored(OC_VOD_MAP_MIGRATION_STORE_NAME, {});
  oc_vod_map_init(kBridgeDeviceID);
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t) {
      return true;
    }));
  EXPECT_EQ(nullptr, oc_vod_map_get_mapping_entry(1));
}

TEST_F(TestVodMap, MigrateLegacyEntries_UndecodedListBeforeMigrationKept)
{
  oc_vod_map_free();
  // the list before the migration cannot be loaded and the stored list is
  // empty (its storing could have been interrupted): the list before the
  // migration is the only complete list, it is kept
  writeStored(OC_VOD_MAP_MIGRATION_STORE_NAME, { 0xbf });
  writeStored(OC_VOD_MAP_STORE_NAME, {});
  oc_vod_map_init(kBridgeDeviceID);
  TestVodMap::migrateSteps.clear();
  EXPECT_FALSE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t step) {
      TestVodMap::migrateSteps.push_back(step);
      return true;
    }));
  EXPECT_TRUE(TestVodMap::migrateSteps.empty());
  std::array<char, OC_STORAGE_SVR_TAG_MAX> tag{};
  ASSERT_LT(0, oc_storage_gen_svr_tag(OC_VOD_MAP_MIGRATION_STORE_NAME,
                                      kBridgeDeviceID, tag.data(), tag.size()));
  EXPECT_EQ(1, oc_storage_size(tag.data()));
  EXPECT_EQ(std::vector<uint8_t>{ 0xbf },
            readStored(OC_VOD_MAP_MIGRATION_STORE_NAME));
}

TEST_F(TestVodMap, MigrateLegacyEntries_UndecodedListBeforeMigrationErased)
{
  oc_vod_map_free();
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                                    encodeEntryAtIndex3, nullptr));
  // an interrupted storing of the list before the migration, no legacy entry
  // is in the stored list
  writeStored(OC_VOD_MAP_MIGRATION_STORE_NAME, { 0xbf });
  oc_vod_map_init(kBridgeDeviceID);
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(3);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(5, vod->sid);
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t) {
      return true;
    }));
  EXPECT_FALSE(hasStored(OC_VOD_MAP_MIGRATION_STORE_NAME));
  EXPECT_TRUE(hasStored(OC_VOD_MAP_STORE_NAME));
}

static int
encodeInvalidLegacyEntry(size_t, const void *)
{
  // entries of a previous version, the second one is not loaded (its index is
  // used); an econame unknown to this version is loaded
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  for (const char *id : { "v1", "v2" }) {
    oc_rep_object_array_begin_item(vods);
    oc_rep_set_byte_string(vods, vod_id, reinterpret_cast<const uint8_t *>(id),
                           strlen(id));
    oc_rep_set_text_string(vods, econame, "Matter");
    oc_rep_set_int(vods, index, 2);
    oc_rep_object_array_end_item(vods);
  }
  oc_rep_close_array(root, vods);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

TEST_F(TestVodMap, MigrateLegacyEntries_InvalidLegacyEntry)
{
  oc_vod_map_free();
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                                    encodeInvalidLegacyEntry, nullptr));
  oc_vod_map_init(kBridgeDeviceID);
  ASSERT_NE(nullptr, oc_vod_map_get_mapping_entry(2));
  // the data of the entry stay at its index: the migration fails without
  // changes, so another device does not get them
  TestVodMap::migrateSteps.clear();
  EXPECT_FALSE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t step) {
      TestVodMap::migrateSteps.push_back(step);
      return true;
    }));
  EXPECT_TRUE(TestVodMap::migrateSteps.empty());
  EXPECT_FALSE(hasStored(OC_VOD_MAP_MIGRATION_STORE_NAME));
}

TEST_F(TestVodMap, MigrateLegacyEntries_StoreAfterMigrationInterrupted)
{
  oc_vod_map_free();
  // the storing of the list after the migration (the data at the indexes are
  // erased) was interrupted: the list stored before it is loaded
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_MIGRATION_STORE_NAME,
                                    kBridgeDeviceID, encodeEntryAtIndex3,
                                    nullptr));
  writeStored(OC_VOD_MAP_STORE_NAME, {});
  oc_vod_map_init(kBridgeDeviceID);
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(3);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(5, vod->sid);
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t) {
      return true;
    }));
  EXPECT_FALSE(hasStored(OC_VOD_MAP_MIGRATION_STORE_NAME));
  // the list is stored
  oc_vod_map_free();
  oc_vod_map_init(kBridgeDeviceID);
  vod = oc_vod_map_get_mapping_entry(3);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(5, vod->sid);
}

TEST_F(TestVodMap, MigrateLegacyEntries_FirstStoreInterrupted)
{
  oc_vod_map_free();
  // the first storing of the list was interrupted (the copy of the list is not
  // complete, the list was not stored): nothing is lost
  writeStored(OC_VOD_MAP_MIGRATION_STORE_NAME, { 0xbf });
  oc_vod_map_init(kBridgeDeviceID);
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t) {
      return true;
    }));
  EXPECT_FALSE(hasStored(OC_VOD_MAP_MIGRATION_STORE_NAME));
}

TEST_F(TestVodMap, AddMappingEntry_CopyErased)
{
  // the copy of the list stored before the list is erased after the list is
  // stored
  std::string id = "vod1";
  EXPECT_NE(0, Add(id, "BLE"));
  EXPECT_FALSE(hasStored(OC_VOD_MAP_MIGRATION_STORE_NAME));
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
  // the list cannot be stored (e.g. a failed storing truncated it): the copy
  // is the only complete list
  std::filesystem::path list = storedPath(OC_VOD_MAP_STORE_NAME);
  ASSERT_FALSE(list.empty());
  std::filesystem::remove(list);
  ASSERT_TRUE(std::filesystem::create_directory(list));
  EXPECT_EQ(0, Add("vod2", "BLE"));
  std::vector<uint8_t> copy = readStored(OC_VOD_MAP_MIGRATION_STORE_NAME);
  ASSERT_FALSE(copy.empty());
  // a retry does not replace the copy before the list is stored
  EXPECT_EQ(0, Add("vod3", "BLE"));
  EXPECT_EQ(copy, readStored(OC_VOD_MAP_MIGRATION_STORE_NAME));
  // the list is stored, the copy is erased
  std::filesystem::remove_all(list);
  size_t index3 = Add("vod3", "BLE");
  ASSERT_NE(0, index3);
  EXPECT_FALSE(hasStored(OC_VOD_MAP_MIGRATION_STORE_NAME));
  oc_vod_map_free();
  oc_vod_map_init(kBridgeDeviceID);
  EXPECT_NE(0, Get("vod1", "BLE"));
  EXPECT_EQ(0, Get("vod2", "BLE"));
  EXPECT_EQ(index3, Get("vod3", "BLE"));
}
#endif /* __linux__ */

static int
encodeLegacyEntryUnknownEconame(size_t, const void *)
{
  // an entry of a previous version with an econame unknown to this version
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  oc_rep_object_array_begin_item(vods);
  oc_rep_set_byte_string(vods, vod_id, reinterpret_cast<const uint8_t *>("v1"),
                         2);
  oc_rep_set_text_string(vods, econame, "Matter");
  oc_rep_set_int(vods, index, 2);
  oc_rep_object_array_end_item(vods);
  oc_rep_close_array(root, vods);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

TEST_F(TestVodMap, MigrateLegacyEntries_UnknownEconameKept)
{
  oc_vod_map_free();
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                                    encodeLegacyEntryUnknownEconame, nullptr));
  oc_vod_map_init(kBridgeDeviceID);
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t) {
      return true;
    }));
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(2);
  ASSERT_NE(nullptr, vod);
  uint32_t sid = vod->sid;
  EXPECT_NE(0, sid);
  // the migrated entry is loaded after a restart
  oc_vod_map_free();
  oc_vod_map_init(kBridgeDeviceID);
  vod = oc_vod_map_get_mapping_entry(2);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(sid, vod->sid);
  EXPECT_STREQ("Matter", oc_string(vod->econame));
}

TEST_F(TestVodMap, ReassignIndex_NotMigrated)
{
  oc_vod_map_free();
  std::string id = "vod1";
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kBridgeDeviceID,
                                    encodeLegacyEntry, &id));
  oc_vod_map_init(kBridgeDeviceID);
  // the stored data of the VOD are still at its index
  EXPECT_EQ(0, oc_vod_map_reassign_index(1));
  ASSERT_NE(nullptr, oc_vod_map_get_mapping_entry(1));

  // the data at the index are copied but not erased
  EXPECT_FALSE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t step) {
      return step != OC_VOD_MAP_MIGRATE_COMMIT;
    }));
  EXPECT_EQ(0, oc_vod_map_reassign_index(1));

  // migrated
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *, oc_vod_map_migrate_step_t) {
      return true;
    }));
  EXPECT_NE(0, oc_vod_map_reassign_index(1));
}

static int
encodeEntryAtIndex3(size_t, const void *data)
{
  bool erase_index_data = data != nullptr;
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  oc_rep_object_array_begin_item(vods);
  std::string id = "vod1";
  oc_rep_set_byte_string(
    vods, vod_id, reinterpret_cast<const uint8_t *>(id.c_str()), id.length());
  oc_rep_set_text_string(vods, econame, "BLE");
  oc_rep_set_int(vods, index, 3);
  oc_rep_set_int(vods, sid, 5);
  if (erase_index_data) {
    oc_rep_set_boolean(vods, eraseidx, true);
  }
  oc_rep_object_array_end_item(vods);
  oc_rep_close_array(root, vods);
  oc_rep_set_int(root, nextsid, 6);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

static void
checkEntryAtBridgeIndex(bool erase_index_data)
{
  // the bridge device moved to the index of a VOD
  constexpr size_t kMovedBridgeDeviceID = 3;
  oc_vod_map_shutdown();
  oc_vod_map_init(kMovedBridgeDeviceID);
  static int marker = 0;
  ASSERT_LT(0, oc_storage_data_save(OC_VOD_MAP_STORE_NAME, kMovedBridgeDeviceID,
                                    encodeEntryAtIndex3,
                                    erase_index_data ? &marker : nullptr));
  oc_vod_map_init(kMovedBridgeDeviceID);
  TestVodMap::commitIndexes.clear();
  EXPECT_TRUE(oc_vod_map_migrate_legacy_entries(
    [](const oc_virtual_device_t *vod, oc_vod_map_migrate_step_t step) {
      if (step == OC_VOD_MAP_MIGRATE_COMMIT) {
        TestVodMap::commitIndexes.push_back(vod->index);
      }
      return true;
    }));
  // the data stored by a previous version are erased at the original index
  if (erase_index_data) {
    EXPECT_EQ(std::vector<size_t>{ kMovedBridgeDeviceID },
              TestVodMap::commitIndexes);
  } else {
    EXPECT_TRUE(TestVodMap::commitIndexes.empty());
  }

  // the VOD keeps its storage id and gets a new index
  size_t index = TestVodMap::Get("vod1", "BLE");
  EXPECT_NE(0, index);
  EXPECT_NE(kMovedBridgeDeviceID, index);
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(index);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(5, vod->sid);
  EXPECT_FALSE(vod->erase_index_data);
  EXPECT_EQ(nullptr, oc_vod_map_get_mapping_entry(kMovedBridgeDeviceID));
  EXPECT_EQ(6, oc_vod_map_next_storage_id());

  // the new index is stored
  oc_vod_map_init(kMovedBridgeDeviceID);
  EXPECT_EQ(index, TestVodMap::Get("vod1", "BLE"));
  vod = oc_vod_map_get_mapping_entry(index);
  ASSERT_NE(nullptr, vod);
  EXPECT_EQ(5, vod->sid);
  oc_vod_map_shutdown();
}

TEST_F(TestVodMap, LoadEntryAtBridgeIndex)
{
  checkEntryAtBridgeIndex(false);
}

TEST_F(TestVodMap, LoadEntryAtBridgeIndex_EraseIndexData)
{
  checkEntryAtBridgeIndex(true);
}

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
