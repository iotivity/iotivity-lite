/******************************************************************
 *
 * Copyright 2020 Intel Corporation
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
#include "oc_bridge.h"
#include "oc_core_res.h"
#include "oc_rep.h"
#include "port/oc_log_internal.h"
#include "port/oc_storage.h"
#include "port/oc_storage_internal.h"
#include "util/oc_list.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

OC_LIST(g_vod_mapping_list);
static size_t g_bridge_device = 0;
static bool g_bridge_device_set = false;
/* The next storage id of a VOD; storage ids are never reused, so a new VOD
 * cannot load the stored data of a deleted VOD. */
static uint32_t g_next_sid = 1;
// the list stored before an unfinished migration was loaded
static bool g_migration_loaded = false;
// a valid stored entry or the stored list was not loaded (it cannot be
// allocated, read or parsed)
static bool g_load_incomplete = false;
// the list stored before an unfinished migration exists, but it was not loaded
static bool g_migration_undecoded = false;
// the storing of the list failed after its copy was stored: the copy is the
// only complete list until the list is stored
static bool g_journal_pending = false;
/* The list in memory is not stored (e.g. a change was reverted after the list
 * was stored, but the stored list cannot be confirmed). */
static bool g_list_dirty = false;

/* Indexes that are not assigned to a new VOD until the stack is restarted. */
typedef struct vod_map_retired_t
{
  struct vod_map_retired_t *next;
  size_t index;
} vod_map_retired_t;

OC_LIST(g_vod_map_retired);

static bool
vod_map_index_is_retired(size_t index)
{
  for (const vod_map_retired_t *r =
         (vod_map_retired_t *)oc_list_head(g_vod_map_retired);
       r != NULL; r = r->next) {
    if (r->index == index) {
      return true;
    }
  }
  return false;
}

bool
oc_vod_map_retire_index(size_t index)
{
  if (vod_map_index_is_retired(index)) {
    return true;
  }
  vod_map_retired_t *r = (vod_map_retired_t *)calloc(1, sizeof(*r));
  if (r == NULL) {
    OC_ERR("oc_vod_map: cannot allocate retired index");
    return false;
  }
  r->index = index;
  oc_list_add(g_vod_map_retired, r);
  return true;
}

static void
vod_map_retired_free(void)
{
  vod_map_retired_t *r = (vod_map_retired_t *)oc_list_pop(g_vod_map_retired);
  while (r != NULL) {
    free(r);
    r = (vod_map_retired_t *)oc_list_pop(g_vod_map_retired);
  }
}

static void
vod_map_free_entry(oc_virtual_device_t *vod)
{
  free(vod->v_id);
  oc_free_string(&vod->econame);
  free(vod);
}

static oc_virtual_device_t *
vod_map_new_entry(const uint8_t *vod_id, size_t vod_id_size,
                  const char *econame, size_t econame_len, size_t index,
                  uint32_t sid)
{
  oc_virtual_device_t *vod =
    (oc_virtual_device_t *)calloc(1, sizeof(oc_virtual_device_t));
  if (vod == NULL) {
    OC_ERR("oc_vod_map: cannot allocate entry");
    return NULL;
  }
  vod->v_id = (uint8_t *)malloc(vod_id_size);
  if (vod->v_id == NULL) {
    OC_ERR("oc_vod_map: cannot allocate entry");
    free(vod);
    return NULL;
  }
  memcpy(vod->v_id, vod_id, vod_id_size);
  vod->v_id_size = vod_id_size;
  // the allocation is checked before the copy
  oc_alloc_string(&vod->econame, econame_len + 1);
  if (oc_string(vod->econame) == NULL) {
    OC_ERR("oc_vod_map: cannot allocate entry");
    free(vod->v_id);
    free(vod);
    return NULL;
  }
  memcpy(oc_string(vod->econame), econame, econame_len);
  oc_string(vod->econame)[econame_len] = '\0';
  vod->index = index;
  vod->sid = sid;
  return vod;
}

/* Insert the entry so that the list is sorted by the index. */
static void
vod_map_insert_entry(oc_virtual_device_t *vod)
{
  oc_virtual_device_t *prev = NULL;
  oc_virtual_device_t *v =
    (oc_virtual_device_t *)oc_list_head(g_vod_mapping_list);
  while (v != NULL && v->index < vod->index) {
    prev = v;
    v = v->next;
  }
  oc_list_insert(g_vod_mapping_list, prev, vod);
}

static void
vod_map_encode_entry(CborEncoder *array, const oc_virtual_device_t *v)
{
  oc_rep_begin_object(array, vods);
  oc_rep_set_byte_string(vods, vod_id, v->v_id, v->v_id_size);
  oc_rep_set_text_string_v1(vods, econame, oc_string(v->econame),
                            oc_string_len(v->econame));
  oc_rep_set_int(vods, index, (int64_t)v->index);
  // an entry without a storage id is migrated at the next start
  if (v->sid != 0) {
    oc_rep_set_int(vods, sid, (int64_t)v->sid);
    if (v->erase_index_data) {
      oc_rep_set_boolean(vods, eraseidx, true);
    }
    // the ecosystem name of an entry stored by a previous version is not
    // checked, it stays accepted after the migration
    if (!oc_bridge_is_valid_econame(oc_string(v->econame))) {
      oc_rep_set_boolean(vods, ecolegacy, true);
    }
  }
  oc_rep_end_object(array, vods);
}

static int
vod_map_encode(size_t device, const void *data)
{
  (void)device;
  (void)data;
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  for (const oc_virtual_device_t *v =
         (oc_virtual_device_t *)oc_list_head(g_vod_mapping_list);
       v != NULL; v = v->next) {
    vod_map_encode_entry(&vods_array, v);
  }
  oc_rep_close_array(root, vods);
  oc_rep_set_int(root, nextsid, (int64_t)g_next_sid);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

static bool
vod_map_dump_to(const char *name)
{
  if (oc_storage_data_save(name, g_bridge_device, vod_map_encode, NULL) <= 0) {
    OC_ERR("oc_vod_map: cannot store the VOD mapping list to %s", name);
    return false;
  }
  return true;
}

static bool
vod_map_dump(void)
{
  return vod_map_dump_to(OC_VOD_MAP_STORE_NAME);
}

/* Store the list as the list before the migration first, so if the storing of
 * the list is interrupted, the complete list is loaded at the next start (e.g.
 * the data at the indexes are erased, the list cannot be migrated again). Not
 * used while the list before the migration is needed by the migration. */
static bool
vod_map_dump_journaled(void)
{
  // the copy stored by a failed call is the only complete list, it is not
  // replaced until the list is stored
  if (!g_journal_pending && !vod_map_dump_to(OC_VOD_MAP_MIGRATION_STORE_NAME)) {
    // the stored list is not changed, the copy can be truncated by the failed
    // storing (it would block the next start)
    if (!oc_storage_data_clear(OC_VOD_MAP_MIGRATION_STORE_NAME,
                               g_bridge_device)) {
      OC_ERR("oc_vod_map: cannot erase the copy of the VOD mapping list");
    }
    return false;
  }
  if (!vod_map_dump()) {
    // the list can be truncated by the failed storing, the copy is the only
    // complete list (a change that the caller reverts is loaded at the next
    // start, unless the list is stored again before)
    g_journal_pending = true;
    return false;
  }
  bool pending = g_journal_pending;
  g_journal_pending = false;
  g_list_dirty = false;
  if (!oc_storage_data_clear(OC_VOD_MAP_MIGRATION_STORE_NAME,
                             g_bridge_device)) {
    OC_ERR("oc_vod_map: cannot erase the VOD mapping list before the "
           "migration");
    // the copy of an earlier list would be loaded at the next start instead
    // of the stored list
    if (pending) {
      vod_map_dump_to(OC_VOD_MAP_MIGRATION_STORE_NAME);
    }
    // the copy can be truncated by the failed clearing, it is stored again
    // before the list; the list (e.g. restored by the caller) is stored again
    // by oc_vod_map_store_pending
    g_list_dirty = true;
    return false;
  }
  return true;
}

static bool
vod_map_index_is_used(size_t index)
{
  for (const oc_virtual_device_t *v =
         (oc_virtual_device_t *)oc_list_head(g_vod_mapping_list);
       v != NULL; v = v->next) {
    if (v->index == index) {
      return true;
    }
  }
  return false;
}

static bool
vod_map_sid_is_used(uint32_t sid)
{
  for (const oc_virtual_device_t *v =
         (oc_virtual_device_t *)oc_list_head(g_vod_mapping_list);
       v != NULL; v = v->next) {
    if (v->sid == sid) {
      return true;
    }
  }
  return false;
}

static bool
vod_map_decode_entry_fields(const oc_rep_t *rep, bool legacy)
{
  int64_t bridge_index = 0;
  int64_t stored_sid = 0;
  if (oc_rep_get_int(rep, "index", &bridge_index) && bridge_index >= 0 &&
      (uint64_t)bridge_index == (uint64_t)g_bridge_device &&
      !oc_rep_get_int(rep, "sid", &stored_sid)) {
    // an entry stored by a previous version at the index of the bridge device:
    // the data at the index are the data of the bridge device now (they are
    // not the data of the entry)
    OC_ERR("oc_vod_map: decode 'index' failed");
    return true;
  }
  char *vod_id = NULL;
  size_t vod_id_size = 0;
  if (!oc_rep_get_byte_string(rep, "vod_id", &vod_id, &vod_id_size) ||
      vod_id_size == 0) {
    OC_ERR("oc_vod_map: decode 'vod_id' failed");
    return false;
  }
  char *econame = NULL;
  size_t econame_len = 0;
  bool econame_legacy = false;
  if (!oc_rep_get_string(rep, "econame", &econame, &econame_len) ||
      econame_len == 0 || econame_len != strlen(econame) ||
      // a previous version did not check the econame (also of an entry
      // migrated from it)
      (!legacy &&
       !(oc_rep_get_bool(rep, "ecolegacy", &econame_legacy) &&
         econame_legacy) &&
       !oc_bridge_is_valid_econame(econame))) {
    OC_ERR("oc_vod_map: decode 'econame' failed");
    return false;
  }
  if (oc_vod_map_get_vod_index((const uint8_t *)vod_id, vod_id_size, econame) !=
      0) {
    OC_ERR("oc_vod_map: duplicate VOD");
    return false;
  }
  int64_t index = 0;
  if (!oc_rep_get_int(rep, "index", &index) || index <= 0 ||
      (uint64_t)index >= (uint64_t)UINT32_MAX ||
      vod_map_index_is_used((size_t)index)) {
    OC_ERR("oc_vod_map: decode 'index' failed");
    return false;
  }
  // an entry stored by a previous version has no storage id, it gets one by
  // oc_vod_map_migrate_legacy_entries
  int64_t sid = 0;
  if (oc_rep_get_int(rep, "sid", &sid) &&
      (sid <= 0 || sid >= (int64_t)UINT32_MAX ||
       vod_map_sid_is_used((uint32_t)sid))) {
    OC_ERR("oc_vod_map: decode 'sid' failed");
    return false;
  }
  // an entry at the index of the bridge device (the bridge device moved to the
  // index of the VOD) keeps its storage id and so its stored data, it gets a
  // new index by oc_vod_map_migrate_legacy_entries (after the data stored by a
  // previous version with the index are erased)
  oc_virtual_device_t *vod =
    vod_map_new_entry((const uint8_t *)vod_id, vod_id_size, econame,
                      econame_len, (size_t)index, (uint32_t)sid);
  if (vod == NULL) {
    // the data of the entry are not migrated and the list is not stored
    // without it (oc_vod_map_migrate_legacy_entries fails)
    g_load_incomplete = true;
    return false;
  }
  bool erase_index_data = false;
  vod->erase_index_data = sid != 0 &&
                          oc_rep_get_bool(rep, "eraseidx", &erase_index_data) &&
                          erase_index_data;
  vod_map_insert_entry(vod);
  if ((uint32_t)sid >= g_next_sid) {
    g_next_sid = (uint32_t)sid + 1;
  }
  return true;
}

static bool
vod_map_decode_entry(const oc_rep_t *rep)
{
  // the data of an entry stored by a previous version (without a storage id)
  // are stored with its index, an entry that is not loaded would leave them to
  // another device at the index
  int64_t stored_sid = 0;
  bool legacy = !oc_rep_get_int(rep, "sid", &stored_sid);
  if (!vod_map_decode_entry_fields(rep, legacy) && legacy) {
    g_load_incomplete = true;
    return false;
  }
  return true;
}

static int
vod_map_decode(const oc_rep_t *rep, size_t device, void *data)
{
  (void)device;
  if (data != NULL) {
    *(bool *)data = true;
  }
  int64_t next_sid = 0;
  if (oc_rep_get_int(rep, "nextsid", &next_sid) && next_sid > 0 &&
      next_sid < (int64_t)UINT32_MAX && (uint32_t)next_sid > g_next_sid) {
    g_next_sid = (uint32_t)next_sid;
  }
  oc_rep_t *vods = NULL;
  if (!oc_rep_get_object_array(rep, "vods", &vods)) {
    // an empty list is not encoded as an array of objects
    OC_DBG("oc_vod_map: no VOD mapping entries");
    return 0;
  }
  for (; vods != NULL; vods = vods->next) {
    // skip invalid entries, the other bridged devices keep their indexes
    vod_map_decode_entry(vods->value.object);
  }
  return 0;
}

/* Returns true if the store has data or if it cannot be determined (e.g. a
 * read error), false if the store does not exist or it is empty. */
static bool
vod_map_store_has_data(const char *name)
{
  char tag[OC_STORAGE_SVR_TAG_MAX];
  if (oc_storage_gen_svr_tag(name, g_bridge_device, tag, sizeof(tag)) < 0) {
    return true;
  }
  long size = oc_storage_size(tag);
  if (size == 0 || size == -ENOENT) {
    return false;
  }
  if (size > 0) {
    return true;
  }
  // the size is not available on all ports
  uint8_t byte;
  long ret = oc_storage_read(tag, &byte, sizeof(byte));
  return ret != 0 && ret != -ENOENT;
}

/* Returns true if the store exists (also if it is empty) or if it cannot be
 * determined. */
static bool
vod_map_store_exists(const char *name)
{
  char tag[OC_STORAGE_SVR_TAG_MAX];
  if (oc_storage_gen_svr_tag(name, g_bridge_device, tag, sizeof(tag)) < 0) {
    return true;
  }
  long size = oc_storage_size(tag);
  if (size >= 0) {
    return true;
  }
  if (size == -ENOENT) {
    return false;
  }
  uint8_t byte;
  return oc_storage_read(tag, &byte, sizeof(byte)) != -ENOENT;
}

/* The list before the migration (or the copy of the list) is stored only if
 * the stored list exists, the stored list is emptied (truncated) by an
 * interrupted storing. An empty stored list with a list before the migration
 * that was not loaded (e.g. a read error) can be the result of an interrupted
 * storing of the list: the list before the migration is the only complete list
 * and it is kept. A missing stored list with a list before the migration that
 * was not stored completely is the result of an interrupted first storing of
 * the list (nothing is lost). */
static void
vod_map_check_undecoded_migration(void)
{
  if (g_migration_undecoded && vod_map_store_exists(OC_VOD_MAP_STORE_NAME)) {
    OC_ERR("oc_vod_map: cannot load the VOD mapping list stored before the "
           "migration (" OC_VOD_MAP_MIGRATION_STORE_NAME ")");
    g_load_incomplete = true;
  }
}

void
oc_vod_map_init(size_t bridge_device)
{
  g_list_dirty = false;
  oc_vod_map_free();
  g_bridge_device = bridge_device;
  g_bridge_device_set = true;
  g_next_sid = 1;
  g_load_incomplete = false;
  g_journal_pending = false;
  // the list stored before an unfinished migration
  bool decoded = false;
  g_migration_loaded =
    oc_storage_data_load(OC_VOD_MAP_MIGRATION_STORE_NAME, bridge_device,
                         vod_map_decode, &decoded) > 0 &&
    decoded;
  if (g_migration_loaded) {
    OC_DBG("oc_vod_map: the migration of the VOD mapping list is repeated");
    return;
  }
  // the list stored before the migration is incomplete (the storing was
  // interrupted) or it cannot be read, the stored list is used; the list
  // before the migration is erased when the stored list is complete
  g_migration_undecoded =
    vod_map_store_has_data(OC_VOD_MAP_MIGRATION_STORE_NAME);
  oc_vod_map_free();
  g_next_sid = 1;
  g_load_incomplete = false;
  decoded = false;
  if (oc_storage_data_load(OC_VOD_MAP_STORE_NAME, bridge_device, vod_map_decode,
                           &decoded) > 0 &&
      decoded) {
    return;
  }
  // a stored list that cannot be read or parsed is not an empty list: the
  // stored identities of the VODs would be lost
  if (vod_map_store_has_data(OC_VOD_MAP_STORE_NAME)) {
    OC_ERR("oc_vod_map: cannot load the stored VOD mapping list");
    g_load_incomplete = true;
    return;
  }
  OC_DBG("oc_vod_map: no stored VOD mapping list");
  vod_map_check_undecoded_migration();
}

void
oc_vod_map_free(void)
{
  vod_map_retired_free();
  oc_virtual_device_t *v =
    (oc_virtual_device_t *)oc_list_pop(g_vod_mapping_list);
  while (v != NULL) {
    vod_map_free_entry(v);
    v = (oc_virtual_device_t *)oc_list_pop(g_vod_mapping_list);
  }
}

void
oc_vod_map_reset(void)
{
  oc_vod_map_free();
  vod_map_dump_journaled();
}

size_t
oc_vod_map_get_vod_index(const uint8_t *vod_id, size_t vod_id_size,
                         const char *econame)
{
  size_t econame_len = strlen(econame);
  for (const oc_virtual_device_t *v =
         (oc_virtual_device_t *)oc_list_head(g_vod_mapping_list);
       v != NULL; v = v->next) {
    if (v->v_id_size == vod_id_size &&
        memcmp(vod_id, v->v_id, vod_id_size) == 0 &&
        oc_string_len(v->econame) == econame_len &&
        memcmp(econame, oc_string(v->econame), econame_len) == 0) {
      return v->index;
    }
  }
  return 0;
}

/* The lowest index that is used neither by a device nor by a VOD mapping
 * entry (the VODs that were not added yet keep their indexes). */
static size_t
vod_map_find_free_index(void)
{
  size_t device_count = oc_core_get_num_devices();
  size_t index = 1;
  for (; index < device_count; ++index) {
    if (index != g_bridge_device && oc_core_device_is_removed(index) &&
        !vod_map_index_is_used(index) && !vod_map_index_is_retired(index)) {
      return index;
    }
  }
  // the bridge device is not added yet when the list is migrated
  while (index == g_bridge_device || vod_map_index_is_used(index) ||
         vod_map_index_is_retired(index)) {
    ++index;
  }
  return index;
}

uint32_t
oc_vod_map_next_storage_id(void)
{
  return g_next_sid != UINT32_MAX ? g_next_sid : 0;
}

size_t
oc_vod_map_add_mapping_entry(const uint8_t *vod_id, size_t vod_id_size,
                             const char *econame)
{
  if (vod_id_size == 0) {
    OC_ERR("oc_vod_map: invalid VOD id");
    return 0;
  }
  size_t index = oc_vod_map_get_vod_index(vod_id, vod_id_size, econame);
  if (index != 0) {
    return index;
  }

  if (g_next_sid == UINT32_MAX) {
    OC_ERR("oc_vod_map: no free storage id");
    return 0;
  }
  oc_virtual_device_t *vod =
    vod_map_new_entry(vod_id, vod_id_size, econame, strlen(econame),
                      vod_map_find_free_index(), g_next_sid);
  if (vod == NULL) {
    return 0;
  }
  ++g_next_sid;
  vod_map_insert_entry(vod);
  if (!vod_map_dump_journaled()) {
    // an index that is not stored could be assigned to another VOD after a
    // restart
    oc_list_remove(g_vod_mapping_list, vod);
    vod_map_free_entry(vod);
    return 0;
  }
  return vod->index;
}

bool
oc_vod_map_remove_mapping_entry(size_t device_index)
{
  oc_virtual_device_t *v = oc_vod_map_get_mapping_entry(device_index);
  if (v == NULL) {
    return true;
  }
  oc_list_remove(g_vod_mapping_list, v);
  if (!vod_map_dump_journaled()) {
    // the stored list still contains the entry, keep it so the removal can be
    // retried
    vod_map_insert_entry(v);
    return false;
  }
  vod_map_free_entry(v);
  return true;
}

oc_virtual_device_t *
oc_vod_map_get_mapping_entry(size_t device_index)
{
  for (oc_virtual_device_t *v =
         (oc_virtual_device_t *)oc_list_head(g_vod_mapping_list);
       v != NULL; v = v->next) {
    if (v->index == device_index) {
      return v;
    }
  }
  return NULL;
}

oc_virtual_device_t *
oc_vod_map_get_mapping_entry_by_sid(uint32_t sid)
{
  if (sid == 0) {
    return NULL;
  }
  for (oc_virtual_device_t *v =
         (oc_virtual_device_t *)oc_list_head(g_vod_mapping_list);
       v != NULL; v = v->next) {
    if (v->sid == sid) {
      return v;
    }
  }
  return NULL;
}

bool
oc_vod_map_store_pending(void)
{
  // a failed storing of the list left the copy as the only complete list, or
  // the list in memory is not confirmed as stored
  return (!g_journal_pending && !g_list_dirty) || vod_map_dump_journaled();
}

oc_virtual_device_t *
oc_vod_map_get_mapping_list(void)
{
  return (oc_virtual_device_t *)oc_list_head(g_vod_mapping_list);
}

size_t
oc_vod_map_reassign_index(size_t device_index)
{
  oc_virtual_device_t *v = oc_vod_map_get_mapping_entry(device_index);
  if (v == NULL) {
    return 0;
  }
  if (v->sid == 0 || v->erase_index_data) {
    // the stored data of the VOD are still bound to the index
    OC_ERR("oc_vod_map: stored data of VOD(%zu) are not migrated",
           device_index);
    return 0;
  }
  oc_list_remove(g_vod_mapping_list, v);
  size_t new_index = vod_map_find_free_index();
  v->index = new_index;
  vod_map_insert_entry(v);
  if (!vod_map_dump_journaled()) {
    oc_list_remove(g_vod_mapping_list, v);
    v->index = device_index;
    vod_map_insert_entry(v);
    return 0;
  }
  return new_index;
}

void
oc_vod_map_shutdown(void)
{
  g_list_dirty = false;
  oc_vod_map_free();
  g_bridge_device = 0;
  g_bridge_device_set = false;
  g_migration_loaded = false;
  g_migration_undecoded = false;
  g_journal_pending = false;
  g_load_incomplete = false;
  g_next_sid = 1;
}

int
oc_vod_map_storage_suffix(size_t device, char *buffer, size_t buffer_size)
{
  if (!g_bridge_device_set) {
    return 0;
  }
  if (device == g_bridge_device) {
    return snprintf(buffer, buffer_size, "_b");
  }
  const oc_virtual_device_t *v = oc_vod_map_get_mapping_entry(device);
  if (v == NULL || !v->is_vod_added || v->sid == 0) {
    return 0;
  }
  return snprintf(buffer, buffer_size, "_v%u", (unsigned)v->sid);
}

static void
vod_map_migrate_rollback(oc_vod_map_migrate_fn_t migrate, uint32_t first_sid)
{
  for (oc_virtual_device_t *v =
         (oc_virtual_device_t *)oc_list_head(g_vod_mapping_list);
       v != NULL; v = v->next) {
    // the storage ids assigned by the migration
    if (v->sid < first_sid) {
      continue;
    }
    if (migrate != NULL) {
      migrate(v, OC_VOD_MAP_MIGRATE_ROLLBACK);
    }
    v->sid = 0;
    v->erase_index_data = false;
  }
}

/* Erase the data at the indexes of the migrated entries (also of the entries
 * migrated by an interrupted start). */
static bool
vod_map_migrate_commit(oc_vod_map_migrate_fn_t migrate)
{
  bool changed = false;
  bool ok = true;
  for (oc_virtual_device_t *v =
         (oc_virtual_device_t *)oc_list_head(g_vod_mapping_list);
       v != NULL; v = v->next) {
    if (!v->erase_index_data) {
      continue;
    }
    if (migrate != NULL && !migrate(v, OC_VOD_MAP_MIGRATE_COMMIT)) {
      OC_ERR("oc_vod_map: cannot erase the stored data of VOD(%zu)", v->index);
      ok = false;
      continue;
    }
    v->erase_index_data = false;
    changed = true;
  }
  // the data are erased again at the next start if the list is not stored
  if (changed && !vod_map_dump_journaled()) {
    ok = false;
  }
  return ok;
}

/* Assign new indexes to the entries at the index of the bridge device whose
 * data stored with the index are erased. */
static bool
vod_map_move_from_bridge_index(void)
{
  oc_virtual_device_t *v = oc_vod_map_get_mapping_entry(g_bridge_device);
  if (v == NULL || v->erase_index_data) {
    return true;
  }
  oc_list_remove(g_vod_mapping_list, v);
  v->index = vod_map_find_free_index();
  vod_map_insert_entry(v);
  OC_DBG("oc_vod_map: VOD at the index of the bridge device moved to "
         "index(%zu)",
         v->index);
  // if the list is not stored, the index is assigned again at the next start,
  // the VOD keeps its storage id
  return vod_map_dump_journaled();
}

bool
oc_vod_map_migrate_legacy_entries(oc_vod_map_migrate_fn_t migrate)
{
  if (g_load_incomplete) {
    // an entry that was not loaded would neither be migrated nor stored
    OC_ERR("oc_vod_map: the VOD mapping list is not loaded completely");
    return false;
  }
  // the storage ids loaded with the list are lower
  uint32_t first_sid = g_next_sid;
  bool legacy = false;
  for (const oc_virtual_device_t *v =
         (oc_virtual_device_t *)oc_list_head(g_vod_mapping_list);
       v != NULL; v = v->next) {
    legacy = legacy || v->sid == 0;
  }
  // the list before the migration is kept until the migrated list is stored:
  // if the storing is interrupted, the stored list can be incomplete; a loaded
  // list before the migration is not stored again, an interrupted write would
  // leave no complete list
  if (legacy && !g_migration_loaded &&
      !vod_map_dump_to(OC_VOD_MAP_MIGRATION_STORE_NAME)) {
    return false;
  }
  bool changed = false;
  bool ok = true;
  for (oc_virtual_device_t *v =
         (oc_virtual_device_t *)oc_list_head(g_vod_mapping_list);
       v != NULL; v = v->next) {
    if (v->sid != 0) {
      continue;
    }
    if (g_next_sid == UINT32_MAX) {
      OC_ERR("oc_vod_map: no free storage id");
      ok = false;
      break;
    }
    v->sid = g_next_sid;
    if (migrate != NULL && !migrate(v, OC_VOD_MAP_MIGRATE_COPY)) {
      // the data are kept at the index, the migration is retried at the next
      // start
      OC_ERR("oc_vod_map: cannot migrate the stored data of VOD(%zu)",
             v->index);
      v->sid = 0;
      ok = false;
      continue;
    }
    v->erase_index_data = true;
    ++g_next_sid;
    changed = true;
  }
  // the list loaded from the list before the migration replaces the stored
  // list (also if no entry was migrated, e.g. an invalid entry was skipped)
  if ((changed || g_migration_loaded) && !vod_map_dump()) {
    vod_map_migrate_rollback(migrate, first_sid);
    g_next_sid = first_sid;
    return false;
  }
  // the data at the indexes are erased only if the list before the migration
  // is erased, otherwise it would be loaded at the next start
  if ((legacy || g_migration_loaded || g_migration_undecoded) &&
      !oc_storage_data_clear(OC_VOD_MAP_MIGRATION_STORE_NAME,
                             g_bridge_device)) {
    OC_ERR("oc_vod_map: cannot erase the VOD mapping list before the "
           "migration");
    return false;
  }
  g_migration_loaded = false;
  g_migration_undecoded = false;
  if (!vod_map_migrate_commit(migrate)) {
    return false;
  }
  return vod_map_move_from_bridge_index() && ok;
}

#ifdef OC_TEST

void
oc_vod_map_set_load_incomplete(void)
{
  g_load_incomplete = true;
}

#endif /* OC_TEST */

#endif /* OC_HAS_FEATURE_BRIDGE */
