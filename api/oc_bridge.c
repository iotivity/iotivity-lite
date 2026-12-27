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

#include "api/oc_bridge_internal.h"
#include "api/oc_core_res_internal.h"
#include "api/oc_introspection_internal.h"
#include "api/oc_server_api_internal.h"
#include "api/oc_storage_internal.h"
#include "api/oc_vod_map_internal.h"
#include "oc_api.h"
#include "oc_bridge.h"
#include "oc_core_res.h"
#include "port/oc_connectivity.h"
#include "port/oc_storage.h"
#include "port/oc_storage_internal.h"
#include "port/oc_log_internal.h"
#include "util/oc_list.h"
#include "util/oc_macros_internal.h"

#ifdef OC_CLOUD
#include "api/cloud/oc_cloud_store_internal.h"
#endif /* OC_CLOUD */

#ifdef OC_HAS_FEATURE_ETAG
#include "api/oc_etag_internal.h"
#endif /* OC_HAS_FEATURE_ETAG */

#ifdef OC_SOFTWARE_UPDATE
#include "api/oc_swupdate_internal.h"
#endif /* OC_SOFTWARE_UPDATE */

#ifdef OC_SECURITY
#include "security/oc_acl_internal.h"
#include "security/oc_ael_internal.h"
#include "security/oc_cred_internal.h"
#include "security/oc_doxm_internal.h"
#include "security/oc_pstat_internal.h"
#include "security/oc_sdi_internal.h"
#include "security/oc_sp_internal.h"
#include "security/oc_u_ids_internal.h"
#endif /* OC_SECURITY */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool bridge_storage_migrate_bridge_device(size_t bridge_device);
static bool bridge_storage_migrate_vod(const oc_virtual_device_t *vod,
                                       oc_vod_map_migrate_step_t step);

#define OC_BRIDGE_VODLIST_URI "/bridge/vodlist"
#define OC_BRIDGE_VODLIST_RT "oic.r.vodlist"
#define OC_BRIDGE_VIRTUAL_DEVICE_RT "oic.d.virtual"

/* The vods property of oic.r.vodlist: the owned VODs */
OC_LIST(g_vods);
static oc_resource_t *g_vodlist_res = NULL;
// the list of VODs was changed but it was not stored, it is stored again when
// a VOD is added
static bool g_vods_store_pending = false;
static size_t g_bridge_device = 0;
#ifdef OC_SECURITY
/* The bridge became unowned: the unowned VODs must be reset. */
static bool g_reset_unowned_vods = false;
#endif /* OC_SECURITY */

/* Allowed values of the econame property (OCF Bridging Framework) */
static const char *g_econames[] = {
  "BLE", "oneM2M", "UPlus", "Zigbee", "Z-Wave", "EnOcean", "AllJoyn", "LWM2M",
};

bool
oc_bridge_is_valid_econame(const char *econame)
{
  if (econame == NULL) {
    return false;
  }
  for (size_t i = 0; i < OC_ARRAY_SIZE(g_econames); ++i) {
    if (strcmp(econame, g_econames[i]) == 0) {
      return true;
    }
  }
  return false;
}

static bool
bridge_is_initialized(void)
{
  return g_vodlist_res != NULL;
}

/* A VOD is a device added by oc_bridge_add_virtual_device. */
static bool
bridge_is_virtual_device(size_t device_index)
{
  if (!bridge_is_initialized() || device_index == g_bridge_device ||
      !oc_core_device_is_valid(device_index) ||
      oc_core_device_is_removed(device_index)) {
    return false;
  }
  const oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(device_index);
  return vod != NULL && vod->is_vod_added;
}

static bool
bridge_device_is_owned(size_t device_index)
{
#ifdef OC_SECURITY
  return oc_is_owned_device(device_index);
#else  /* !OC_SECURITY */
  (void)device_index;
  return true;
#endif /* OC_SECURITY */
}

/* oic.r.vodlist */

static void
vods_free_item(oc_vods_t *vod)
{
  oc_free_string(&vod->name);
  oc_free_string(&vod->econame);
  free(vod);
}

static void
vods_free(void)
{
  oc_vods_t *vod = (oc_vods_t *)oc_list_pop(g_vods);
  while (vod != NULL) {
    vods_free_item(vod);
    vod = (oc_vods_t *)oc_list_pop(g_vods);
  }
}

static oc_vods_t *
vods_find(const oc_uuid_t *di)
{
  for (oc_vods_t *vod = (oc_vods_t *)oc_list_head(g_vods); vod != NULL;
       vod = vod->next) {
    if (oc_uuid_is_equal(vod->di, *di)) {
      return vod;
    }
  }
  return NULL;
}

static oc_vods_t *
vods_find_by_sid(uint32_t sid)
{
  if (sid == 0) {
    return NULL;
  }
  for (oc_vods_t *vod = (oc_vods_t *)oc_list_head(g_vods); vod != NULL;
       vod = vod->next) {
    if (vod->sid == sid) {
      return vod;
    }
  }
  return NULL;
}

/* Encode an item of the list of VODs, with the storage id for the store. */
static void
vods_encode_item(CborEncoder *array, const oc_vods_t *vod, bool with_sid)
{
  oc_rep_begin_object(array, vods);
  oc_rep_set_text_string_v1(vods, n, oc_string(vod->name),
                            oc_string_len(vod->name));
  char di[OC_UUID_LEN];
  int di_len = oc_uuid_to_str_v1(&vod->di, di, sizeof(di));
  oc_rep_set_text_string_v1(vods, di, di, di_len > 0 ? (size_t)di_len : 0);
  oc_rep_set_text_string_v1(vods, econame, oc_string(vod->econame),
                            oc_string_len(vod->econame));
  if (with_sid && vod->sid != 0) {
    oc_rep_set_int(vods, sid, vod->sid);
  }
  oc_rep_end_object(array, vods);
}

static int
vods_encode(size_t device, const void *data)
{
  (void)device;
  (void)data;
  oc_rep_start_root_object();
  oc_rep_open_array(root, vods);
  for (const oc_vods_t *vod = (oc_vods_t *)oc_list_head(g_vods); vod != NULL;
       vod = vod->next) {
    vods_encode_item(&vods_array, vod, true);
  }
  oc_rep_close_array(root, vods);
  oc_rep_end_root_object();
  return oc_rep_get_cbor_errno();
}

static bool
vods_dump(void)
{
  if (oc_storage_data_save(OC_BRIDGE_VODLIST_STORE_NAME, g_bridge_device,
                           vods_encode, NULL) <= 0) {
    OC_ERR("oc_bridge: cannot store the list of VODs");
    g_vods_store_pending = true;
    return false;
  }
  g_vods_store_pending = false;
  return true;
}

/* A change of the list of VODs that was not stored (e.g. a removed entry) is
 * stored when a VOD is added, so it is not lost at a restart. */
static void
vods_store_pending(void)
{
  if (g_vods_store_pending) {
    vods_dump();
  }
}

static oc_vods_t *
vods_add(const char *name, size_t name_len, const oc_uuid_t *di,
         const char *econame, size_t econame_len, uint32_t sid)
{
  oc_vods_t *vod = (oc_vods_t *)calloc(1, sizeof(oc_vods_t));
  if (vod == NULL) {
    OC_ERR("oc_bridge: cannot allocate VOD list item");
    return NULL;
  }
  oc_new_string(&vod->name, name, name_len);
  vod->di = *di;
  oc_new_string(&vod->econame, econame, econame_len);
  vod->sid = sid;
  oc_list_add(g_vods, vod);
  return vod;
}

static bool
vods_decode_item(const oc_rep_t *rep)
{
  char *name = NULL;
  size_t name_len = 0;
  char *di_str = NULL;
  size_t di_len = 0;
  char *econame = NULL;
  size_t econame_len = 0;
  if (!oc_rep_get_string(rep, "n", &name, &name_len) ||
      !oc_rep_get_string(rep, "di", &di_str, &di_len) ||
      !oc_rep_get_string(rep, "econame", &econame, &econame_len)) {
    OC_ERR("oc_bridge: invalid stored VOD list item");
    return false;
  }
  oc_uuid_t di;
  if (oc_str_to_uuid_v1(di_str, di_len, &di) < 0 || vods_find(&di) != NULL) {
    OC_ERR("oc_bridge: invalid stored VOD list item");
    return false;
  }
  // the storage id is not stored by a previous version
  int64_t sid = 0;
  if (oc_rep_get_int(rep, "sid", &sid) &&
      (sid <= 0 || sid > UINT32_MAX ||
       vods_find_by_sid((uint32_t)sid) != NULL)) {
    sid = 0;
  }
  return vods_add(name, name_len, &di, econame, econame_len, (uint32_t)sid) !=
         NULL;
}

static int
vods_decode(const oc_rep_t *rep, size_t device, void *data)
{
  (void)device;
  (void)data;
  oc_rep_t *vods = NULL;
  if (!oc_rep_get_object_array(rep, "vods", &vods)) {
    // an empty array is encoded as an empty array
    return 0;
  }
  for (; vods != NULL; vods = vods->next) {
    vods_decode_item(vods->value.object);
  }
  return 0;
}

static void
vods_changed(void)
{
  vods_dump();
  if (g_vodlist_res != NULL) {
    oc_notify_resource_changed(g_vodlist_res);
  }
}

/* An entry is added when a VOD becomes owned, the name and the econame of an
 * existing entry are updated. */
static void
vods_set_owned_vod(size_t device_index, const oc_uuid_t *di)
{
  const oc_device_info_t *info = oc_core_get_device_info(device_index);
  const oc_virtual_device_t *vod_map =
    oc_vod_map_get_mapping_entry(device_index);
  if (info == NULL || vod_map == NULL) {
    return;
  }
  // an entry of the VOD with another device id (it became unowned while the
  // bridge was stopped) is replaced
  oc_vods_t *stale = vods_find_by_sid(vod_map->sid);
  if (stale != NULL && !oc_uuid_is_equal(stale->di, *di)) {
    oc_list_remove(g_vods, stale);
    vods_free_item(stale);
  } else {
    stale = NULL;
  }
  oc_vods_t *vod = vods_find(di);
  if (vod != NULL) {
    if (stale == NULL && vod->sid == vod_map->sid &&
        oc_string_is_equal(&vod->name, &info->name) &&
        oc_string_is_equal(&vod->econame, &vod_map->econame)) {
      return;
    }
    oc_set_string(&vod->name, oc_string(info->name), oc_string_len(info->name));
    oc_set_string(&vod->econame, oc_string(vod_map->econame),
                  oc_string_len(vod_map->econame));
    vod->sid = vod_map->sid;
  } else if (vods_add(oc_string(info->name), oc_string_len(info->name), di,
                      oc_string(vod_map->econame),
                      oc_string_len(vod_map->econame), vod_map->sid) == NULL) {
    if (stale != NULL) {
      vods_changed();
    }
    return;
  }
  OC_DBG("oc_bridge: VOD(%zu) added to the list of VODs", device_index);
  vods_changed();
}

/* An entry is removed when a VOD becomes unowned (or it is deleted). */
static void
vods_remove_vod(const oc_uuid_t *di)
{
  oc_vods_t *vod = vods_find(di);
  if (vod == NULL) {
    return;
  }
  oc_list_remove(g_vods, vod);
  vods_free_item(vod);
  OC_DBG("oc_bridge: VOD removed from the list of VODs");
  vods_changed();
}

#ifdef OC_SECURITY
/* The entry of an unowned VOD is removed when it is added: the VOD became
 * unowned while the stored list was not updated (e.g. the storage of the list
 * failed). */
static void
vods_remove_unowned_vod(const oc_virtual_device_t *vod_map)
{
  oc_vods_t *vod = vods_find_by_sid(vod_map->sid);
  if (vod == NULL) {
    return;
  }
  oc_list_remove(g_vods, vod);
  vods_free_item(vod);
  OC_DBG("oc_bridge: unowned VOD removed from the list of VODs");
  vods_changed();
}
#endif /* OC_SECURITY */

bool
oc_bridge_vods_is_listed(const oc_vods_t *vod)
{
  // an entry stored by a previous version (without a storage id) is listed
  // when its owned VOD is added; the entry of a VOD that became unowned (its
  // device id changed) cannot be matched, it is not listed
  return vod->sid != 0;
}

/* Encode the items of the list of VODs listed by oic.r.vodlist. */
static void
vods_encode_listed(CborEncoder *array)
{
  for (const oc_vods_t *vod = (oc_vods_t *)oc_list_head(g_vods); vod != NULL;
       vod = vod->next) {
    if (oc_bridge_vods_is_listed(vod)) {
      vods_encode_item(array, vod, false);
    }
  }
}

static void
vodlist_get(oc_request_t *request, oc_interface_mask_t iface_mask,
            void *user_data)
{
  (void)user_data;
  oc_rep_start_root_object();
  switch (iface_mask) {
  case OC_IF_BASELINE:
    oc_process_baseline_interface(request->resource);
    OC_FALLTHROUGH;
  case OC_IF_R: {
    oc_rep_open_array(root, vods);
    vods_encode_listed(&vods_array);
    oc_rep_close_array(root, vods);
  } break;
  default:
    break;
  }
  oc_rep_end_root_object();
  if (oc_rep_get_cbor_errno() != CborNoError) {
    oc_send_response_with_callback(request, OC_STATUS_INTERNAL_SERVER_ERROR,
                                   true);
    return;
  }
  oc_send_response_with_callback(request, OC_STATUS_OK, true);
}

/* connectivity of the VODs */

/* The connectivity of a VOD is up if the bridged device is online and either
 * the VOD or the bridge is owned (Security Specification, clause 15.1: an
 * unowned VOD does not accept any requests while the bridge is unowned). */
static bool
bridge_vod_should_be_connected(const oc_virtual_device_t *vod)
{
  return vod->is_vod_online && bridge_is_virtual_device(vod->index) &&
         (bridge_device_is_owned(g_bridge_device) ||
          bridge_device_is_owned(vod->index));
}

static bool
bridge_vod_connect(oc_virtual_device_t *vod)
{
  if (vod->is_vod_connected) {
    return true;
  }
  oc_connectivity_ports_t ports;
  memset(&ports, 0, sizeof(ports));
  if (oc_connectivity_init(vod->index, ports) < 0) {
    OC_ERR("oc_bridge: cannot initialize connectivity of VOD(%zu)", vod->index);
    return false;
  }
  vod->is_vod_connected = true;
  OC_DBG("oc_bridge: connectivity of VOD(%zu) initialized", vod->index);
  return true;
}

static void
bridge_vod_disconnect(oc_virtual_device_t *vod)
{
  if (!vod->is_vod_connected) {
    return;
  }
  oc_connectivity_shutdown(vod->index);
  vod->is_vod_connected = false;
  OC_DBG("oc_bridge: connectivity of VOD(%zu) shut down", vod->index);
}

/* Returns false if the connectivity of the VOD cannot be initialized (a VOD
 * that should be disconnected is not a failure). */
static bool
bridge_vod_update_connectivity(oc_virtual_device_t *vod)
{
  if (bridge_vod_should_be_connected(vod)) {
    return bridge_vod_connect(vod);
  }
  bridge_vod_disconnect(vod);
  return true;
}

static oc_event_callback_retval_t
bridge_update_connectivity_async(void *data)
{
  (void)data;
#ifdef OC_SECURITY
  bool reset_unowned =
    g_reset_unowned_vods && !bridge_device_is_owned(g_bridge_device);
  g_reset_unowned_vods = false;
#endif /* OC_SECURITY */
  for (oc_virtual_device_t *vod = oc_vod_map_get_mapping_list(); vod != NULL;
       vod = vod->next) {
#ifdef OC_SECURITY
    if (reset_unowned && bridge_is_virtual_device(vod->index) &&
        !bridge_device_is_owned(vod->index)) {
      // the bridge became unowned: the unowned VOD (online or not) will be
      // accessible again in RFOTM as if it had just transitioned from RESET to
      // RFOTM
      oc_reset_device(vod->index);
    }
#endif /* OC_SECURITY */
    bridge_vod_update_connectivity(vod);
  }
  return OC_EVENT_DONE;
}

#ifdef OC_SECURITY

/* The ownership callbacks are invoked while the request of the device is
 * handled, so the connectivity is updated later. */
static void
bridge_schedule_update_connectivity(void)
{
  oc_reset_delayed_callback(NULL, bridge_update_connectivity_async, 0);
}

static void
bridge_owned_changed(const oc_uuid_t *device_uuid, size_t device_index,
                     bool owned, void *user_data)
{
  (void)user_data;
  if (!bridge_is_initialized()) {
    return;
  }
  if (device_index == g_bridge_device) {
    OC_DBG("oc_bridge: bridge %s", owned ? "owned" : "unowned");
    if (!owned) {
      g_reset_unowned_vods = true;
    }
    bridge_schedule_update_connectivity();
    return;
  }
  const oc_virtual_device_t *vod_map =
    oc_vod_map_get_mapping_entry(device_index);
  if (vod_map == NULL || !vod_map->is_vod_added) {
    // not a VOD (e.g. another device at the index of a VOD that is not added)
    return;
  }
  OC_DBG("oc_bridge: VOD(%zu) %s", device_index, owned ? "owned" : "unowned");
  if (owned) {
    vods_set_owned_vod(device_index, device_uuid);
  } else {
    vods_remove_vod(device_uuid);
  }
  bridge_schedule_update_connectivity();
}

#endif /* OC_SECURITY */

#ifdef OC_TEST

void
oc_bridge_owned_changed(const oc_uuid_t *device_uuid, size_t device_index,
                        bool owned)
{
#ifdef OC_SECURITY
  bridge_owned_changed(device_uuid, device_index, owned, NULL);
#else  /* !OC_SECURITY */
  (void)device_uuid;
  (void)device_index;
  (void)owned;
#endif /* OC_SECURITY */
}

#endif /* OC_TEST */

/* public API */

int
oc_bridge_add_bridge_device(const char *name, const char *spec_version,
                            const char *data_model_version,
                            oc_add_device_cb_t add_device_cb, void *data)
{
  if (bridge_is_initialized()) {
    OC_ERR("oc_bridge: bridge device already added");
    return -1;
  }
  // data stored by a previous version with the index are moved to the tags of
  // the bridge device (added as the next device), the bridge cannot work with
  // partially moved data
  size_t bridge_device = oc_core_get_num_devices();
  if (!bridge_storage_migrate_bridge_device(bridge_device)) {
    OC_ERR("oc_bridge: cannot move stored data of the bridge device(%zu)",
           bridge_device);
    return -1;
  }
  // the VOD map identifies the bridge device and the VODs for the storage
  // tags, so it is loaded first; the data of the VODs stored by a previous
  // version with the indexes are moved, the stack cannot start while they are
  // still at the indexes (another device at the index would load them)
  oc_vod_map_init(bridge_device);
  if (!oc_vod_map_migrate_legacy_entries(bridge_storage_migrate_vod)) {
    OC_ERR("oc_bridge: cannot move stored data of the VODs");
    oc_vod_map_shutdown();
    return -1;
  }
  int ret = oc_add_device("/oic/d", "oic.d.bridge", name, spec_version,
                          data_model_version, add_device_cb, data);
  if (ret != 0) {
    oc_vod_map_shutdown();
    return ret;
  }
  if (bridge_device != oc_core_get_num_devices() - 1) {
    OC_ERR("oc_bridge: unexpected index of the bridge device");
    return -1;
  }

#ifdef OC_SECURITY
  // required to update the vods list and the connectivity of the VODs
  if (oc_add_ownership_status_cb_v1(bridge_owned_changed, NULL) != 0) {
    OC_ERR("oc_bridge: cannot add ownership status callback");
    return -1;
  }
  g_reset_unowned_vods = false;
#endif /* OC_SECURITY */

  oc_resource_t *res =
    oc_new_resource(name, OC_BRIDGE_VODLIST_URI, 1, bridge_device);
  if (res == NULL) {
    OC_ERR("oc_bridge: cannot allocate %s resource", OC_BRIDGE_VODLIST_RT);
    goto error;
  }
  oc_resource_bind_resource_type(res, OC_BRIDGE_VODLIST_RT);
  oc_resource_bind_resource_interface(res, OC_IF_R);
  oc_resource_set_default_interface(res, OC_IF_R);
  oc_resource_set_discoverable(res, true);
  // the vods list is changed only by the ownership changes of the VODs
  oc_resource_set_observable(res, true);
  oc_resource_set_request_handler(res, OC_GET, vodlist_get, NULL);
  // the resource is secure (OC_SECURE is set by oc_new_resource): it is
  // exposed only on the secure endpoints of the bridge
  if (!oc_add_resource(res)) {
    OC_ERR("oc_bridge: cannot add %s resource", OC_BRIDGE_VODLIST_RT);
    oc_delete_resource(res);
    goto error;
  }
  g_vodlist_res = res;
  g_bridge_device = bridge_device;

  vods_free();
  if (oc_storage_data_load(OC_BRIDGE_VODLIST_STORE_NAME, bridge_device,
                           vods_decode, NULL) <= 0) {
    OC_DBG("oc_bridge: no stored list of VODs");
  }
  return 0;

error:
#ifdef OC_SECURITY
  oc_remove_ownership_status_cb(bridge_owned_changed, NULL);
#endif /* OC_SECURITY */
  return -1;
}

void
oc_bridge_shutdown(void)
{
  if (!bridge_is_initialized()) {
    return;
  }
#ifdef OC_SECURITY
  oc_remove_ownership_status_cb(bridge_owned_changed, NULL);
#endif /* OC_SECURITY */
  oc_remove_delayed_callback(NULL, bridge_update_connectivity_async);
#ifdef OC_SECURITY
  g_reset_unowned_vods = false;
#endif /* OC_SECURITY */
  vods_free();
  g_vods_store_pending = false;
  // the VOD mapping list is kept until oc_bridge_free_storage_map, the storage
  // tags of the bridge and the VODs depend on it
  // the resource is deleted with the other application resources
  g_vodlist_res = NULL;
  g_bridge_device = 0;
}

void
oc_bridge_free_storage_map(void)
{
  oc_vod_map_shutdown();
}

static bool bridge_vod_clear_storage(size_t device_index);
static bool bridge_storage_erase_index_data(size_t device_index);
static bool bridge_storage_clear_sid(uint32_t sid);

static size_t
bridge_add_existing_virtual_device(size_t index)
{
  if (oc_bridge_add_vod(index) != 0) {
    return 0;
  }
  return index;
}

size_t
oc_bridge_add_virtual_device(const uint8_t *virtual_device_id,
                             size_t virtual_device_id_size, const char *econame,
                             oc_add_new_device_t cfg)
{
  if (!bridge_is_initialized()) {
    OC_ERR("oc_bridge: bridge device not added");
    return 0;
  }
  if (virtual_device_id == NULL || virtual_device_id_size == 0 ||
      econame == NULL) {
    OC_ERR("oc_bridge: invalid virtual device id or econame");
    return 0;
  }
  // a VOD migrated from a previous version keeps its ecosystem name (a previous
  // version did not check it), a new VOD needs a valid one
  if (!oc_bridge_is_valid_econame(econame) &&
      oc_vod_map_get_vod_index(virtual_device_id, virtual_device_id_size,
                               econame) == 0) {
    OC_ERR("oc_bridge: invalid econame");
    return 0;
  }

  size_t index = oc_vod_map_get_vod_index(virtual_device_id,
                                          virtual_device_id_size, econame);
  if (index != 0 && oc_core_device_is_valid(index) &&
      !oc_core_device_is_removed(index)) {
    if (bridge_is_virtual_device(index)) {
      // the VOD exists, only bring it online
      return bridge_add_existing_virtual_device(index);
    }
    // the stored index is used by another device (e.g. the configuration of
    // the application changed), assign a new index; the stored data of the VOD
    // are bound to its storage id, so the VOD keeps them
    OC_ERR("oc_bridge: index(%zu) of the VOD is used by another device", index);
    if (oc_vod_map_reassign_index(index) == 0) {
      return 0;
    }
  }

  // a stored mapping (e.g. after a restart) is kept if the device cannot be
  // added, so the VOD keeps its index (and its stored data) for a retry
  bool new_mapping = oc_vod_map_get_vod_index(
                       virtual_device_id, virtual_device_id_size, econame) == 0;
  // storage ids are not reused, but the stored data of a new VOD are cleared in
  // case the storage of the mapping list was lost; they are cleared before the
  // mapping is stored, so a stored mapping never refers to stale data
  if (new_mapping && !bridge_storage_clear_sid(oc_vod_map_next_storage_id())) {
    OC_ERR("oc_bridge: cannot clear the stored data of a new VOD");
    return 0;
  }
  index = oc_vod_map_add_mapping_entry(virtual_device_id,
                                       virtual_device_id_size, econame);
  if (index == 0) {
    return 0;
  }
  oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(index);
  // from now on the stored data of the device are the stored data of the VOD
  // (bound to its storage id)
  vod->is_vod_added = true;

  // the stored data of the VOD are loaded and the ownership callback is
  // invoked for an owned VOD
  const oc_device_info_t *device = oc_core_add_new_device_at_index(cfg, index);
  if (device == NULL) {
    OC_ERR("oc_bridge: cannot add VOD(%zu)", index);
    vod->is_vod_added = false;
    if (new_mapping) {
      oc_vod_map_remove_mapping_entry(index);
    }
    return 0;
  }
  oc_device_bind_resource_type(index, OC_BRIDGE_VIRTUAL_DEVICE_RT);

  vod->is_vod_online = true;
  vod->is_vod_connected = false;
#ifdef OC_SECURITY
  if (!oc_is_owned_device(index)) {
    vods_remove_unowned_vod(vod);
  }
  // the entry of an owned VOD (also an entry stored by a previous version
  // without a storage id) is updated by the ownership callback invoked when
  // the stored data of the VOD are loaded
#else  /* !OC_SECURITY */
  vods_set_owned_vod(index, &device->di);
#endif /* OC_SECURITY */
  vods_store_pending();
  if (!bridge_vod_update_connectivity(vod)) {
    // the VOD is added, but it is not reachable: the caller can retry by
    // oc_bridge_add_virtual_device or oc_bridge_add_vod
    return 0;
  }
  return index;
}

int
oc_bridge_add_vod(size_t device_index)
{
  if (!bridge_is_virtual_device(device_index)) {
    OC_ERR("oc_bridge: device(%zu) is not a VOD", device_index);
    return -1;
  }
  // the mapping list of an interrupted change (e.g. a failed removal of the
  // VOD) is stored first, so the stored list contains the entry of the VOD
  if (!oc_vod_map_store_pending()) {
    OC_ERR("oc_bridge: cannot store the VOD mapping list");
    return -1;
  }
  oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(device_index);
  vod->is_vod_online = true;
  vods_store_pending();
  return bridge_vod_update_connectivity(vod) ? 0 : -1;
}

int
oc_bridge_remove_virtual_device(size_t device_index)
{
  if (!bridge_is_virtual_device(device_index)) {
    OC_ERR("oc_bridge: device(%zu) is not a VOD", device_index);
    return -1;
  }
  // the VOD stays in the vods list (Security Specification, clause 15.1: the
  // list contains the owned VODs regardless of whether they are online)
  oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(device_index);
  vod->is_vod_online = false;
  bridge_vod_disconnect(vod);
  return 0;
}

/* Stores with the data of a device (the bridge device or a VOD). */
static const char *const g_bridge_device_stores[] = {
#ifdef OC_SECURITY
  "doxm",
  OCF_SEC_U_IDS_STORE_NAME,
  OCF_SEC_PSTAT_STORE_NAME,
  OCF_SEC_CRED_STORE_NAME,
  OCF_SEC_ACL_STORE_NAME,
  OCF_SEC_SP_STORE_NAME,
  OCF_SEC_AEL_STORE_NAME,
  OCF_SEC_SDI_STORE_NAME,
#ifdef OC_PKI
  "keypair",
#endif /* OC_PKI */
#endif /* OC_SECURITY */
#ifdef OC_SOFTWARE_UPDATE
  OCF_SW_UPDATE_STORE_NAME,
#endif /* OC_SOFTWARE_UPDATE */
#ifdef OC_HAS_FEATURE_ETAG
  OC_ETAG_STORE_NAME,
#endif /* OC_HAS_FEATURE_ETAG */
#ifdef OC_CLOUD
  OC_CLOUD_STORE_NAME,
#endif /* OC_CLOUD */
  OC_INTROSPECTION_WK_STORE_NAME,
};

static bool
bridge_vod_clear_storage(size_t device_index)
{
  bool ok = true;
  for (size_t i = 0; i < OC_ARRAY_SIZE(g_bridge_device_stores); ++i) {
    if (!oc_storage_data_clear(g_bridge_device_stores[i], device_index)) {
      OC_ERR("oc_bridge: cannot clear %s of VOD(%zu)",
             g_bridge_device_stores[i], device_index);
      ok = false;
    }
  }
  return ok;
}

/* Storage tag with the given suffix, the name is truncated in the same way as
 * by oc_storage_gen_svr_tag. */
static bool
bridge_storage_tag(const char *name, const char *suffix, char *tag,
                   size_t tag_size)
{
  size_t suffix_len = strlen(suffix);
  if (tag_size > OC_STORAGE_SVR_TAG_MAX) {
    tag_size = OC_STORAGE_SVR_TAG_MAX;
  }
  if (tag_size < suffix_len + 2) {
    return false;
  }
  int ret = snprintf(tag, tag_size, "%.*s%s", (int)(tag_size - suffix_len - 1),
                     name, suffix);
  return ret > 0 && (size_t)ret < tag_size;
}

/* Read the stored data. Returns the size of the data (0 if there are no data)
 * and the allocated buffer with the data, or -1 on error. */
static long
bridge_storage_load(const char *tag, uint8_t **data)
{
  *data = NULL;
  long size = oc_storage_size(tag);
  if (size == -ENOENT || size == 0) {
    return 0;
  }
  // the size is not available on all ports, the data are read up to the
  // maximal size then (with an extra byte to detect larger data)
  size_t buf_size = size > 0 ? (size_t)size : (size_t)OC_MAX_APP_DATA_SIZE + 1;
  uint8_t *buf = (uint8_t *)malloc(buf_size);
  if (buf == NULL) {
    OC_ERR("oc_bridge: cannot allocate buffer to read stored data %s", tag);
    return -1;
  }
  long ret = oc_storage_read(tag, buf, buf_size);
  if (ret == -ENOENT || ret == 0) {
    free(buf);
    return 0;
  }
  // with an unknown size, data that fill the buffer are larger than the
  // maximal size (truncated)
  if (ret < 0 || (size > 0 && ret != size) ||
      (size < 0 && (size_t)ret >= buf_size)) {
    OC_ERR("oc_bridge: cannot read stored data %s", tag);
    free(buf);
    return -1;
  }
  *data = buf;
  return ret;
}

static bool
bridge_storage_has_data(const char *tag)
{
  uint8_t *data = NULL;
  long size = bridge_storage_load(tag, &data);
  free(data);
  // data that cannot be read are considered to exist
  return size != 0;
}

static bool
bridge_storage_erase_tag(const char *tag)
{
  return oc_storage_write(tag, (const uint8_t *)"", 0) >= 0;
}

/* Copy the stored data from the index-based tag to the target tag. Data at the
 * target tag are written by an interrupted migration (the data at the index
 * are erased only after the migration is stored), they are overwritten. If
 * there are no data at the index, the data at the target tag are erased if
 * clear_target is set (a copy of another device made by an interrupted
 * migration), otherwise they are kept (moved before). */
static bool
bridge_storage_copy(const char *from, const char *to, bool clear_target)
{
  uint8_t *data = NULL;
  long size = bridge_storage_load(from, &data);
  if (size == 0) {
    return !clear_target || !bridge_storage_has_data(to) ||
           bridge_storage_erase_tag(to);
  }
  bool ok = size > 0 && oc_storage_write(to, data, (size_t)size) == size;
  free(data);
  if (!ok) {
    OC_ERR("oc_bridge: cannot copy stored data %s to %s", from, to);
  }
  return ok;
}

typedef enum {
  BRIDGE_STORAGE_ERASE_SOURCES, // the data are moved, erase them at the index
  BRIDGE_STORAGE_ERASE_COPIES,  // the move failed, erase the copies
} bridge_storage_erase_t;

/* Erase the data at the index or the copies of the data that are still stored
 * at the index. Returns false if some data cannot be erased. */
static bool
bridge_storage_erase(size_t device, const char *suffix,
                     const char *const *names, size_t names_count,
                     bridge_storage_erase_t what)
{
  char index_suffix[32];
  snprintf(index_suffix, sizeof(index_suffix), "_%zu", device);
  bool ok = true;
  for (size_t i = 0; i < names_count; ++i) {
    char from[OC_STORAGE_SVR_TAG_MAX];
    char to[OC_STORAGE_SVR_TAG_MAX];
    if (!bridge_storage_tag(names[i], index_suffix, from, sizeof(from)) ||
        !bridge_storage_tag(names[i], suffix, to, sizeof(to))) {
      ok = false;
      continue;
    }
    if (!bridge_storage_has_data(from)) {
      continue;
    }
    if (what == BRIDGE_STORAGE_ERASE_SOURCES && !bridge_storage_has_data(to)) {
      // not copied (the data at the index could not be read), they are kept
      OC_ERR("oc_bridge: stored data %s are not copied to %s", from, to);
      ok = false;
      continue;
    }
    if (!bridge_storage_erase_tag(what == BRIDGE_STORAGE_ERASE_SOURCES ? from
                                                                       : to)) {
      OC_ERR("oc_bridge: cannot erase stored data");
      ok = false;
    }
  }
  return ok;
}

/* Copy the stored data from the index-based tags of a device stored by a
 * previous version to the given suffix. The data at the index are kept, so the
 * migration can be repeated; on failure the copies are erased. */
static bool
bridge_storage_copy_all(size_t device, const char *suffix,
                        const char *const *names, size_t names_count,
                        bool clear_target)
{
  char index_suffix[32];
  snprintf(index_suffix, sizeof(index_suffix), "_%zu", device);
  for (size_t i = 0; i < names_count; ++i) {
    char from[OC_STORAGE_SVR_TAG_MAX];
    char to[OC_STORAGE_SVR_TAG_MAX];
    if (!bridge_storage_tag(names[i], index_suffix, from, sizeof(from)) ||
        !bridge_storage_tag(names[i], suffix, to, sizeof(to)) ||
        !bridge_storage_copy(from, to, clear_target)) {
      bridge_storage_erase(device, suffix, names, names_count,
                           BRIDGE_STORAGE_ERASE_COPIES);
      return false;
    }
  }
  return true;
}

/* The bridge device stored its data with its index in a previous version. They
 * are moved only if the VOD mapping list is stored at the index: without it the
 * data at the index can belong to another device (e.g. the bridging was enabled
 * for an existing device), they are not taken by the bridge device. The VOD
 * mapping list at the index also marks an unfinished migration: it is copied
 * and erased last, so an interrupted migration is repeated at the next start.
 * Returns false if the data cannot be moved. */
static bool
bridge_storage_migrate_bridge_device(size_t bridge_device)
{
  // the platform data are always stored with the index 0, they are not moved
  const char *stores[OC_ARRAY_SIZE(g_bridge_device_stores) + 2];
  size_t count = 0;
  for (size_t i = 0; i < OC_ARRAY_SIZE(g_bridge_device_stores); ++i) {
    stores[count++] = g_bridge_device_stores[i];
  }
  stores[count++] = OC_BRIDGE_VODLIST_STORE_NAME;
  stores[count++] = OC_VOD_MAP_STORE_NAME;

  char index_suffix[32];
  snprintf(index_suffix, sizeof(index_suffix), "_%zu", bridge_device);
  char old_map[OC_STORAGE_SVR_TAG_MAX];
  if (!bridge_storage_tag(OC_VOD_MAP_STORE_NAME, index_suffix, old_map,
                          sizeof(old_map))) {
    return false;
  }
  if (!bridge_storage_has_data(old_map)) {
    return true;
  }
  OC_DBG("oc_bridge: moving stored data of the bridge device(%zu)",
         bridge_device);
  // the data at the index are erased by an interrupted migration, the copies
  // are kept
  if (!bridge_storage_copy_all(bridge_device, "_b", stores, count, false)) {
    return false;
  }
  // the VOD mapping list (the last one) is erased only if the other data are
  // erased, otherwise the migration is repeated at the next start
  return bridge_storage_erase(bridge_device, "_b", stores, count - 1,
                              BRIDGE_STORAGE_ERASE_SOURCES) &&
         bridge_storage_erase(bridge_device, "_b", &stores[count - 1], 1,
                              BRIDGE_STORAGE_ERASE_SOURCES);
}

/* Clear the stored data of the storage id of a VOD. */
static bool
bridge_storage_clear_sid(uint32_t sid)
{
  if (sid == 0) {
    OC_ERR("oc_bridge: no free storage id");
    return false;
  }
  char suffix[32];
  snprintf(suffix, sizeof(suffix), "_v%u", (unsigned)sid);
  bool ok = true;
  for (size_t i = 0; i < OC_ARRAY_SIZE(g_bridge_device_stores); ++i) {
    char tag[OC_STORAGE_SVR_TAG_MAX];
    if (!bridge_storage_tag(g_bridge_device_stores[i], suffix, tag,
                            sizeof(tag)) ||
        (bridge_storage_has_data(tag) && !bridge_storage_erase_tag(tag))) {
      ok = false;
    }
  }
  return ok;
}

/* Erase the data stored with the index of the VOD by a previous version. */
static bool
bridge_storage_erase_index_data(size_t device_index)
{
  char index_suffix[32];
  snprintf(index_suffix, sizeof(index_suffix), "_%zu", device_index);
  bool ok = true;
  for (size_t i = 0; i < OC_ARRAY_SIZE(g_bridge_device_stores); ++i) {
    char tag[OC_STORAGE_SVR_TAG_MAX];
    if (!bridge_storage_tag(g_bridge_device_stores[i], index_suffix, tag,
                            sizeof(tag)) ||
        (bridge_storage_has_data(tag) && !bridge_storage_erase_tag(tag))) {
      ok = false;
    }
  }
  return ok;
}

static bool
bridge_storage_migrate_vod(const oc_virtual_device_t *vod,
                           oc_vod_map_migrate_step_t step)
{
  char suffix[32];
  snprintf(suffix, sizeof(suffix), "_v%u", (unsigned)vod->sid);
  switch (step) {
  case OC_VOD_MAP_MIGRATE_COPY:
    OC_DBG("oc_bridge: moving stored data of VOD(%zu)", vod->index);
    // the data at the index are erased only after the storage id is stored,
    // a copy without the data at the index belongs to another VOD (made by an
    // interrupted migration with other storage ids)
    return bridge_storage_copy_all(vod->index, suffix, g_bridge_device_stores,
                                   OC_ARRAY_SIZE(g_bridge_device_stores), true);
  case OC_VOD_MAP_MIGRATE_COMMIT:
    return bridge_storage_erase(vod->index, suffix, g_bridge_device_stores,
                                OC_ARRAY_SIZE(g_bridge_device_stores),
                                BRIDGE_STORAGE_ERASE_SOURCES);
  case OC_VOD_MAP_MIGRATE_ROLLBACK:
    bridge_storage_erase(vod->index, suffix, g_bridge_device_stores,
                         OC_ARRAY_SIZE(g_bridge_device_stores),
                         BRIDGE_STORAGE_ERASE_COPIES);
    return true;
  }
  return false;
}

int
oc_bridge_delete_virtual_device(size_t device_index)
{
  if (!bridge_is_virtual_device(device_index)) {
    OC_ERR("oc_bridge: device(%zu) is not a VOD", device_index);
    return -1;
  }
  const oc_uuid_t *di_ptr = oc_core_get_device_id(device_index);
  if (di_ptr == NULL) {
    OC_ERR("oc_bridge: device(%zu) has no device id", device_index);
    return -1;
  }
  oc_uuid_t di = *di_ptr;
  // the index is not assigned to a new VOD until the stack is restarted: the
  // application can still have work for the deleted VOD (e.g. a software
  // update) and other devices can still refer to it (e.g. collection links);
  // it is retired first, so a failed deletion keeps it retired for a retry
  if (!oc_vod_map_retire_index(device_index)) {
    return -1;
  }
  oc_virtual_device_t *vod = oc_vod_map_get_mapping_entry(device_index);
  vod->is_vod_online = false;
  bridge_vod_disconnect(vod);

#ifdef OC_SECURITY
  // reset the security data, the VOD becomes unowned (and it is removed from
  // the vods list by the ownership callback)
  oc_reset_device(device_index);
#endif /* OC_SECURITY */
  vods_remove_vod(&di);
  // the stored list of VODs must not contain the deleted VOD (it is stored
  // again by a retry)
  if (!vods_dump()) {
    return -1;
  }
  // a new device at the same index must not inherit the stored data, the
  // device and its index are kept until the stored data are cleared, so the
  // deletion can be retried
  if (!bridge_vod_clear_storage(device_index)) {
    return -1;
  }
  // the data stored with the index by a previous version are not erased yet
  if (vod->erase_index_data && !bridge_storage_erase_index_data(device_index)) {
    return -1;
  }
  // the stored mapping is removed before the device, so a failure keeps the
  // VOD and the deletion can be retried
  if (!oc_vod_map_remove_mapping_entry(device_index)) {
    OC_ERR("oc_bridge: cannot remove the mapping of VOD(%zu)", device_index);
    return -1;
  }
  oc_core_remove_device_at_index(device_index);
  return 0;
}

size_t
oc_bridge_get_virtual_device_index(const uint8_t *virtual_device_id,
                                   size_t virtual_device_id_size,
                                   const char *econame)
{
  if (virtual_device_id == NULL || econame == NULL) {
    return 0;
  }
  size_t index = oc_vod_map_get_vod_index(virtual_device_id,
                                          virtual_device_id_size, econame);
  if (index == 0 || !bridge_is_virtual_device(index)) {
    return 0;
  }
  return index;
}

oc_virtual_device_t *
oc_bridge_get_vod_mapping_info(size_t virtual_device_index)
{
  return oc_vod_map_get_mapping_entry(virtual_device_index);
}

oc_virtual_device_t *
oc_bridge_get_vod_mapping_info2(const oc_vods_t *vod)
{
  if (vod == NULL) {
    return NULL;
  }
  // the storage id identifies the entry also when the VOD is not added
  oc_virtual_device_t *entry = oc_vod_map_get_mapping_entry_by_sid(vod->sid);
  if (entry != NULL) {
    return entry;
  }
  size_t device_index;
  if (!oc_core_get_device_index(vod->di, &device_index)) {
    return NULL;
  }
  return oc_vod_map_get_mapping_entry(device_index);
}

oc_vods_t *
oc_bridge_get_vod(oc_uuid_t di)
{
  return vods_find(&di);
}

oc_vods_t *
oc_bridge_get_vod_list(void)
{
  return (oc_vods_t *)oc_list_head(g_vods);
}

void
oc_bridge_print_device_list(void)
{
  for (size_t i = 0; i < oc_core_get_num_devices(); ++i) {
    if (oc_core_device_is_removed(i)) {
      OC_PRINTF("[ Device Index : %zu ] removed\n", i);
      continue;
    }
    const oc_device_info_t *info = oc_core_get_device_info(i);
    char di[OC_UUID_LEN];
    oc_uuid_to_str(&info->di, di, OC_UUID_LEN);
    char piid[OC_UUID_LEN];
    oc_uuid_to_str(&info->piid, piid, OC_UUID_LEN);
    OC_PRINTF("[ Device Index : %zu ]\n  |_ Device ID: %s\n  |_ PIID: %s\n  "
              "|_ Name: %s\n  |_ ICV: %s\n  |_ DMV: %s\n",
              i, di, piid, oc_string(info->name), oc_string(info->icv),
              oc_string(info->dmv));
  }
}

#endif /* OC_HAS_FEATURE_BRIDGE */
