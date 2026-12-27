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
#include "api/oc_rep_decode_internal.h"
#include "api/oc_rep_internal.h"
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
/* The generation of the stored list: it is increased by every storing, so a
 * copy of an earlier list does not replace a newer stored list. */
static int64_t g_generation = 0;
// a valid stored entry or the stored list was not loaded (it cannot be
// allocated, read or parsed)
static bool g_load_incomplete = false;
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
  oc_rep_set_int(vods, sid, (int64_t)v->sid);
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
  oc_rep_set_int(root, gen, g_generation);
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

/* Store the copy of the list first, so if the storing of the list is
 * interrupted, the complete list is loaded at the next start. */
static bool
vod_map_dump_journaled(void)
{
  // a newer list than the copy kept by a failed storing (the copy is not
  // loaded instead of it)
  if (g_generation < INT64_MAX) {
    ++g_generation;
  }
  // the copy stored by a failed call is the only complete list, it is not
  // replaced until the list is stored
  if (!g_journal_pending && !vod_map_dump_to(OC_VOD_MAP_COPY_STORE_NAME)) {
    // the stored list is not changed, the copy can be truncated by the failed
    // storing (it would block the next start)
    if (!oc_storage_data_clear(OC_VOD_MAP_COPY_STORE_NAME, g_bridge_device)) {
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
  if (!oc_storage_data_clear(OC_VOD_MAP_COPY_STORE_NAME, g_bridge_device)) {
    OC_ERR("oc_vod_map: cannot erase the copy of the VOD mapping list");
    // the copy of an earlier list would be loaded at the next start instead
    // of the stored list
    if (pending) {
      vod_map_dump_to(OC_VOD_MAP_COPY_STORE_NAME);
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
vod_map_decode_entry(const oc_rep_t *rep)
{
  char *vod_id = NULL;
  size_t vod_id_size = 0;
  if (!oc_rep_get_byte_string(rep, "vod_id", &vod_id, &vod_id_size) ||
      vod_id_size == 0) {
    OC_ERR("oc_vod_map: decode 'vod_id' failed");
    return false;
  }
  char *econame = NULL;
  size_t econame_len = 0;
  if (!oc_rep_get_string(rep, "econame", &econame, &econame_len) ||
      econame_len == 0 || econame_len != strlen(econame) ||
      !oc_bridge_is_valid_econame(econame)) {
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
  int64_t sid = 0;
  if (!oc_rep_get_int(rep, "sid", &sid) || sid <= 0 ||
      sid >= (int64_t)UINT32_MAX || vod_map_sid_is_used((uint32_t)sid)) {
    OC_ERR("oc_vod_map: decode 'sid' failed");
    return false;
  }
  // an entry at the index of the bridge device (the bridge device moved to the
  // index of the VOD) keeps its storage id and so its stored data, it gets a
  // new index by oc_vod_map_init
  oc_virtual_device_t *vod =
    vod_map_new_entry((const uint8_t *)vod_id, vod_id_size, econame,
                      econame_len, (size_t)index, (uint32_t)sid);
  if (vod == NULL) {
    // the list is not stored without the entry (oc_vod_map_init fails)
    g_load_incomplete = true;
    return false;
  }
  vod_map_insert_entry(vod);
  if ((uint32_t)sid >= g_next_sid) {
    g_next_sid = (uint32_t)sid + 1;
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

static size_t vod_map_find_free_index(void);

/* Assign a new index to the entry at the index of the bridge device (the
 * bridge device moved to the index of the VOD), the VOD keeps its storage id.
 */
static bool
vod_map_move_from_bridge_index(void)
{
  oc_virtual_device_t *v = oc_vod_map_get_mapping_entry(g_bridge_device);
  if (v == NULL) {
    return true;
  }
  oc_list_remove(g_vod_mapping_list, v);
  v->index = vod_map_find_free_index();
  vod_map_insert_entry(v);
  OC_DBG("oc_vod_map: VOD at the index of the bridge device moved to "
         "index(%zu)",
         v->index);
  // if the list is not stored, the index is assigned again at the next start
  return vod_map_dump_journaled();
}

static void
vod_map_load_reset(void)
{
  oc_vod_map_free();
  g_next_sid = 1;
  g_generation = 0;
  g_load_incomplete = false;
}

/* Load the list from the store. Returns true if the store was decoded. */
static bool
vod_map_load(const char *name)
{
  bool decoded = false;
  return oc_storage_data_load(name, g_bridge_device, vod_map_decode, &decoded) >
           0 &&
         decoded;
}

typedef enum {
  VOD_MAP_STORE_ABSENT,  // no data (also an empty store)
  VOD_MAP_STORE_VALID,   // the data are parsed
  VOD_MAP_STORE_CORRUPT, // the data are read, but they cannot be parsed
  VOD_MAP_STORE_ERROR,   // the data cannot be read or parsed now (e.g. an
                         // allocation failure)
} vod_map_store_state_t;

/* Check the stored data and read the generation of the stored list. The data
 * are parsed here (not by oc_storage_data_load), so a parse error caused by an
 * allocation failure is not taken as corrupt data. */
static vod_map_store_state_t
vod_map_probe(const char *name, int64_t *generation)
{
  *generation = -1;
  char tag[OC_STORAGE_SVR_TAG_MAX];
  if (oc_storage_gen_svr_tag(name, g_bridge_device, tag, sizeof(tag)) < 0) {
    return VOD_MAP_STORE_ERROR;
  }
  oc_storage_buffer_t buf = oc_storage_get_buffer(OC_MAX_APP_DATA_SIZE);
  if (buf.buffer == NULL) {
    return VOD_MAP_STORE_ERROR;
  }
  long ret = oc_storage_read(tag, buf.buffer, buf.size);
  if (ret <= 0) {
    oc_storage_free_buffer(buf);
    return vod_map_store_has_data(name) ? VOD_MAP_STORE_ERROR
                                        : VOD_MAP_STORE_ABSENT;
  }
  OC_MEMB_LOCAL(rep_objects, oc_rep_t, OC_MAX_NUM_REP_OBJECTS);
  oc_memb_t *prev_rep_objects = oc_rep_reset_pool(&rep_objects);
  oc_rep_parse_result_t result;
  memset(&result, 0, sizeof(result));
  int err = oc_rep_parse_payload(buf.buffer, (size_t)ret, &result);
  vod_map_store_state_t state = VOD_MAP_STORE_CORRUPT;
  if (err == CborErrorOutOfMemory) {
    state = VOD_MAP_STORE_ERROR;
  } else if (err == CborNoError && result.type == OC_REP_PARSE_RESULT_REP &&
             result.rep != NULL) {
    state = VOD_MAP_STORE_VALID;
    // a list without a generation is older than any list with one
    *generation = 0;
    oc_rep_get_int(result.rep, "gen", generation);
  }
  // the parser frees the parsed data on an error
  if (err == CborNoError && result.type == OC_REP_PARSE_RESULT_REP) {
    oc_free_rep(result.rep);
  }
  oc_rep_set_pool(prev_rep_objects);
  oc_storage_free_buffer(buf);
  return state;
}

bool
oc_vod_map_init(size_t bridge_device)
{
  g_list_dirty = false;
  g_journal_pending = false;
  g_bridge_device = bridge_device;
  g_bridge_device_set = true;
  vod_map_load_reset();
  int64_t copy_generation = -1;
  vod_map_store_state_t copy =
    vod_map_probe(OC_VOD_MAP_COPY_STORE_NAME, &copy_generation);
  int64_t list_generation = -1;
  vod_map_store_state_t list =
    vod_map_probe(OC_VOD_MAP_STORE_NAME, &list_generation);
  // data that cannot be read now can be the only complete list
  if (copy == VOD_MAP_STORE_ERROR || list == VOD_MAP_STORE_ERROR) {
    OC_ERR("oc_vod_map: cannot read the stored VOD mapping list");
    g_load_incomplete = true;
    return false;
  }
  // the copy is stored before the list: a copy newer than the stored list is
  // the complete list (the storing of the list was interrupted or it failed)
  if (copy == VOD_MAP_STORE_VALID &&
      (list != VOD_MAP_STORE_VALID || copy_generation > list_generation)) {
    if (!vod_map_load(OC_VOD_MAP_COPY_STORE_NAME) || g_load_incomplete) {
      g_load_incomplete = true;
      return false;
    }
    OC_DBG("oc_vod_map: the copy of the VOD mapping list is loaded");
    g_generation = copy_generation;
    // the copy is kept until the list is stored
    g_journal_pending = true;
    return vod_map_dump_journaled() && vod_map_move_from_bridge_index();
  }
  // a stored list that cannot be parsed is not an empty list: the stored
  // identities of the VODs would be lost
  if (list == VOD_MAP_STORE_CORRUPT ||
      (list == VOD_MAP_STORE_VALID &&
       (!vod_map_load(OC_VOD_MAP_STORE_NAME) || g_load_incomplete))) {
    OC_ERR("oc_vod_map: cannot load the stored VOD mapping list");
    g_load_incomplete = true;
    return false;
  }
  if (list == VOD_MAP_STORE_VALID) {
    g_generation = list_generation;
  }
  // a copy that was not stored completely or a copy of an earlier list (the
  // storing of a newer list was interrupted before the copy was erased)
  if (copy != VOD_MAP_STORE_ABSENT &&
      !oc_storage_data_clear(OC_VOD_MAP_COPY_STORE_NAME, bridge_device)) {
    // it is not loaded instead of the stored list at the next start
    OC_ERR("oc_vod_map: cannot erase the copy of the VOD mapping list");
  }
  return vod_map_move_from_bridge_index();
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
  // the bridge device is not added yet when the list is loaded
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
  g_journal_pending = false;
  g_load_incomplete = false;
  g_next_sid = 1;
  g_generation = 0;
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
  if (v == NULL || !v->is_vod_added) {
    return 0;
  }
  return snprintf(buffer, buffer_size, "_v%u", (unsigned)v->sid);
}

#endif /* OC_HAS_FEATURE_BRIDGE */
