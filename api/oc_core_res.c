/****************************************************************************
 *
 * Copyright (c) 2016 Intel Corporation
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

#include "api/client/oc_client_cb_internal.h"
#include "api/oc_client_api_internal.h"
#include "api/oc_con_resource_internal.h"
#include "api/oc_event_callback_internal.h"
#include "api/oc_platform_internal.h"
#include "messaging/coap/oc_coap.h"
#include "messaging/coap/transactions_internal.h"
#include "oc_api.h"
#include "oc_core_res.h"
#include "oc_core_res_internal.h"
#include "oc_csr.h"
#include "oc_discovery_internal.h"
#include "oc_endpoint.h"
#include "oc_introspection_internal.h"
#include "oc_rep.h"
#include "oc_resource_internal.h"
#include "oc_ri_internal.h"
#include "oc_main_internal.h"
#include "oc_server_api_internal.h"
#include "oc_swupdate_internal.h"
#include "port/oc_assert.h"
#include "util/oc_atomic.h"
#include "util/oc_compiler.h"
#include "util/oc_features.h"
#include "util/oc_macros_internal.h"
#include "util/oc_secure_string_internal.h"

#ifdef OC_SERVER
#include "messaging/coap/observe_internal.h"
#endif /* OC_SERVER */

#if defined(OC_COLLECTIONS) && defined(OC_SERVER)
#include "api/oc_collection_internal.h"
#endif /* OC_COLLECTIONS && OC_SERVER */

#if defined(OC_HAS_FEATURE_DEVICE_ADD) && defined(OC_SECURITY)
#include "security/oc_svr_internal.h"
#endif /* OC_HAS_FEATURE_DEVICE_ADD && OC_SECURITY */

#ifdef OC_CLOUD
#include "api/cloud/oc_cloud_resource_internal.h"
#endif /* OC_CLOUD */

#if defined(OC_HAS_FEATURE_DEVICE_ADD) && defined(OC_CLIENT) &&                \
  defined(OC_SERVER) && defined(OC_CLOUD)
#include "api/cloud/oc_cloud_internal.h"
#define OC_CORE_DEVICE_CLOUD
#endif /* OC_HAS_FEATURE_DEVICE_ADD && OC_CLIENT && OC_SERVER && OC_CLOUD */

#ifdef OC_MNT
#include "api/oc_mnt_internal.h"
#endif /* OC_MNT */

#ifdef OC_SECURITY
#include "security/oc_acl_internal.h"
#include "security/oc_doxm_internal.h"
#include "security/oc_pstat_internal.h"
#include "security/oc_roles_internal.h"
#include "security/oc_sdi_internal.h"
#include "security/oc_sp_internal.h"
#include "security/oc_tls_internal.h"
#endif /* OC_SECURITY */

#ifdef OC_HAS_FEATURE_ETAG
#include "api/oc_etag_internal.h"
#endif

#ifdef OC_HAS_FEATURE_PLGD_TIME
#include "api/plgd/plgd_time_internal.h"
#endif /* OC_HAS_FEATURE_PLGD_TIME */

#ifdef OC_HAS_FEATURE_PUSH
#include "api/oc_push_internal.h"
#endif /* OC_HAS_FEATURE_PUSH */

#include <assert.h>
#include <stdarg.h>
#include <stdint.h>

#ifdef OC_DYNAMIC_ALLOCATION
#include <stdlib.h>
/* The platform resources and the resources of each device are allocated
 * separately, so adding a device never moves the resources of the other
 * devices (observers and timed callbacks keep pointers to them). */
static oc_resource_t *g_core_platform_resources = NULL;
static oc_resource_t **g_core_device_resources = NULL;
static oc_device_info_t **g_oc_device_info = NULL;
#else  /* OC_DYNAMIC_ALLOCATION */
static oc_resource_t g_core_resources[OC_NUM_CORE_PLATFORM_RESOURCES +
                                      (OC_NUM_CORE_LOGICAL_DEVICE_RESOURCES *
                                       OC_MAX_NUM_DEVICES)] = { 0 };
static oc_device_info_t g_oc_device_info[OC_MAX_NUM_DEVICES] = { 0 };
#endif /* !OC_DYNAMIC_ALLOCATION */

#ifdef OC_HAS_FEATURE_DEVICE_ADD
/* Devices removed by oc_core_remove_device_at_index and placeholder devices
 * created by oc_core_add_new_device_at_index keep their slot (the index of a
 * device never changes), the slot is only marked as removed. */
#ifdef OC_DYNAMIC_ALLOCATION
static bool *g_device_removed = NULL;
static size_t g_device_removed_size = 0;
#else  /* !OC_DYNAMIC_ALLOCATION */
static bool g_device_removed[OC_MAX_NUM_DEVICES] = { false };
#endif /* OC_DYNAMIC_ALLOCATION */
#endif /* OC_HAS_FEATURE_DEVICE_ADD */

static int g_res_latency = 0;
static OC_ATOMIC_UINT32_T g_device_count = 0;

/* Returns the platform resources, indexed by their oc_core_resource_t type. */
static oc_resource_t *
core_platform_resources(void)
{
#ifdef OC_DYNAMIC_ALLOCATION
  return g_core_platform_resources;
#else  /* !OC_DYNAMIC_ALLOCATION */
  return g_core_resources;
#endif /* OC_DYNAMIC_ALLOCATION */
}

/* Returns the device information of the device. With dynamic allocation each
 * record is allocated separately, so adding a device never moves the records
 * (and the UUIDs) of the other devices. */
static oc_device_info_t *
core_device_info(size_t device)
{
#ifdef OC_DYNAMIC_ALLOCATION
  return g_oc_device_info[device];
#else  /* !OC_DYNAMIC_ALLOCATION */
  return &g_oc_device_info[device];
#endif /* OC_DYNAMIC_ALLOCATION */
}

/* Returns the logical device resources of the device: the resource of type
 * `type` is at index `type - OCF_CON`. */
static oc_resource_t *
core_device_resources(size_t device)
{
#ifdef OC_DYNAMIC_ALLOCATION
  if (g_core_device_resources == NULL) {
    return NULL;
  }
  return g_core_device_resources[device];
#else  /* !OC_DYNAMIC_ALLOCATION */
  return &g_core_resources[OC_NUM_CORE_PLATFORM_RESOURCES +
                           (OC_NUM_CORE_LOGICAL_DEVICE_RESOURCES * device)];
#endif /* OC_DYNAMIC_ALLOCATION */
}

/* Returns true if the resource is the resource of the given type of the
 * device. */
static bool
core_is_device_resource(const oc_resource_t *resource, size_t device, int type)
{
  const oc_resource_t *resources = core_device_resources(device);
  return resources != NULL && resource == &resources[type - OCF_CON];
}

bool
oc_is_device_resource_uri(oc_string_view_t uri)
{
  return oc_resource_match_uri(OC_STRING_VIEW(OCF_D_URI), uri);
}

void
oc_core_init(void)
{
  oc_core_shutdown();

#ifdef OC_DYNAMIC_ALLOCATION
  g_core_platform_resources = (oc_resource_t *)calloc(
    OC_NUM_CORE_PLATFORM_RESOURCES, sizeof(oc_resource_t));
  if (g_core_platform_resources == NULL) {
    oc_abort("Insufficient memory");
  }
  g_core_device_resources = NULL;
  g_oc_device_info = NULL;
#else  /* !OC_DYNAMIC_ALLOCATION */
  memset(g_core_resources, 0, sizeof(g_core_resources));
  memset(g_oc_device_info, 0, sizeof(g_oc_device_info));
#endif /* OC_DYNAMIC_ALLOCATION */
}

static void
core_free_device_info_properties(oc_device_info_t *oc_device_info_item)
{
  oc_free_string(&(oc_device_info_item->name));
  oc_free_string(&(oc_device_info_item->icv));
  oc_free_string(&(oc_device_info_item->dmv));
}

// Remove all core resources
static void
core_resources_deinit(void)
{
  oc_resource_t *platform_resources = core_platform_resources();
  if (platform_resources != NULL) {
    for (size_t i = 0; i < OC_NUM_CORE_PLATFORM_RESOURCES; ++i) {
      oc_ri_free_resource_properties(&platform_resources[i]);
    }
  }

  uint32_t device_count = OC_ATOMIC_LOAD32(g_device_count);
  for (uint32_t device = 0; device < device_count; ++device) {
    oc_resource_t *device_resources = core_device_resources(device);
    if (device_resources == NULL) {
      continue;
    }
    for (size_t i = 0; i < OC_NUM_CORE_LOGICAL_DEVICE_RESOURCES; ++i) {
      oc_ri_free_resource_properties(&device_resources[i]);
    }
#ifdef OC_DYNAMIC_ALLOCATION
    free(device_resources);
#endif /* OC_DYNAMIC_ALLOCATION */
  }

#ifdef OC_DYNAMIC_ALLOCATION
  free(g_core_device_resources);
  g_core_device_resources = NULL;
  free(g_core_platform_resources);
  g_core_platform_resources = NULL;
#else  /* !OC_DYNAMIC_ALLOCATION */
  memset(g_core_resources, 0, sizeof(g_core_resources));
#endif /* OC_DYNAMIC_ALLOCATION */
}

// Remove all devices
static void
core_devices_deinit(void)
{
#ifdef OC_DYNAMIC_ALLOCATION
  if (g_oc_device_info == NULL) {
    return;
  }
#endif /* OC_DYNAMIC_ALLOCATION */

  uint32_t device_count = OC_ATOMIC_LOAD32(g_device_count);
  for (uint32_t i = 0; i < device_count; ++i) {
    core_free_device_info_properties(core_device_info(i));
#ifdef OC_DYNAMIC_ALLOCATION
    free(g_oc_device_info[i]);
#endif /* OC_DYNAMIC_ALLOCATION */
  }
#ifdef OC_DYNAMIC_ALLOCATION
  free(g_oc_device_info);
  g_oc_device_info = NULL;
#else  /* !OC_DYNAMIC_ALLOCATION */
  memset(g_oc_device_info, 0, sizeof(g_oc_device_info));
#endif /* OC_DYNAMIC_ALLOCATION */
}

void
oc_core_shutdown(void)
{
  oc_platform_deinit();
  core_resources_deinit();
  core_devices_deinit();
#ifdef OC_HAS_FEATURE_DEVICE_ADD
#ifdef OC_DYNAMIC_ALLOCATION
  free(g_device_removed);
  g_device_removed = NULL;
  g_device_removed_size = 0;
#else  /* !OC_DYNAMIC_ALLOCATION */
  memset(g_device_removed, 0, sizeof(g_device_removed));
#endif /* OC_DYNAMIC_ALLOCATION */
#endif /* OC_HAS_FEATURE_DEVICE_ADD */
  OC_ATOMIC_STORE32(g_device_count, 0);
}

void
oc_core_encode_interfaces_mask(CborEncoder *parent, unsigned iface_mask,
                               bool include_private)
{
  oc_rep_set_key((parent), "if");
  oc_rep_start_array((parent), if);
  if ((iface_mask & OC_IF_R) != 0) {
    oc_rep_add_text_string(if, OC_IF_R_STR);
  }
  if ((iface_mask & OC_IF_RW) != 0) {
    oc_rep_add_text_string(if, OC_IF_RW_STR);
  }
  if ((iface_mask & OC_IF_A) != 0) {
    oc_rep_add_text_string(if, OC_IF_A_STR);
  }
  if ((iface_mask & OC_IF_S) != 0) {
    oc_rep_add_text_string(if, OC_IF_S_STR);
  }
  if ((iface_mask & OC_IF_LL) != 0) {
    oc_rep_add_text_string(if, OC_IF_LL_STR);
  }
  if ((iface_mask & OC_IF_CREATE) != 0) {
    oc_rep_add_text_string(if, OC_IF_CREATE_STR);
  }
  if ((iface_mask & OC_IF_B) != 0) {
    oc_rep_add_text_string(if, OC_IF_B_STR);
  }
  if ((iface_mask & OC_IF_BASELINE) != 0) {
    oc_rep_add_text_string(if, OC_IF_BASELINE_STR);
  }
  if ((iface_mask & OC_IF_W) != 0) {
    oc_rep_add_text_string(if, OC_IF_W_STR);
  }
  if ((iface_mask & OC_IF_STARTUP) != 0) {
    oc_rep_add_text_string(if, OC_IF_STARTUP_STR);
  }
  if ((iface_mask & OC_IF_STARTUP_REVERT) != 0) {
    oc_rep_add_text_string(if, OC_IF_STARTUP_REVERT_STR);
  }
#ifdef OC_HAS_FEATURE_ETAG_INTERFACE
  if (include_private && (iface_mask & PLGD_IF_ETAG) != 0) {
    oc_rep_add_text_string(if, PLGD_IF_ETAG_STR);
  }
#else  /* OC_HAS_FEATURE_ETAG_INTERFACE */
  (void)include_private;
#endif /* OC_HAS_FEATURE_ETAG_INTERFACE */
  oc_rep_end_array((parent), if);
}

static void
oc_core_device_handler(oc_request_t *request, oc_interface_mask_t iface_mask,
                       void *data)
{
  (void)data;
  size_t device = request->resource->device;
  oc_rep_start_root_object();

  char di[OC_UUID_LEN];
  oc_uuid_to_str(&core_device_info(device)->di, di, OC_UUID_LEN);
  char piid[OC_UUID_LEN];
  if (request->origin && request->origin->version != OIC_VER_1_1_0) {
    oc_uuid_to_str(&core_device_info(device)->piid, piid, OC_UUID_LEN);
  }

  switch (iface_mask) {
  case OC_IF_BASELINE:
    oc_process_baseline_interface(request->resource);
    OC_FALLTHROUGH;
  case OC_IF_R: {
    oc_rep_set_text_string(root, di, di);
    if (request->origin && request->origin->version != OIC_VER_1_1_0) {
      oc_rep_set_text_string(root, piid, piid);
    }
    oc_rep_set_text_string(root, n, oc_string(core_device_info(device)->name));
    oc_rep_set_text_string(root, icv, oc_string(core_device_info(device)->icv));
    oc_rep_set_text_string(root, dmv, oc_string(core_device_info(device)->dmv));
    if (core_device_info(device)->add_device_cb) {
      core_device_info(device)->add_device_cb(core_device_info(device)->data);
    }
  } break;
  default:
    break;
  }

  oc_rep_end_root_object();
  oc_send_response_with_callback(request, OC_STATUS_OK, true);
}

size_t
oc_core_get_num_devices(void)
{
  return OC_ATOMIC_LOAD32(g_device_count);
}

bool
oc_core_device_is_valid(size_t device)
{
  return device < OC_ATOMIC_LOAD32(g_device_count);
}

bool
oc_core_device_is_removed(size_t device)
{
#ifdef OC_HAS_FEATURE_DEVICE_ADD
#ifdef OC_DYNAMIC_ALLOCATION
  return device < g_device_removed_size && g_device_removed[device];
#else  /* !OC_DYNAMIC_ALLOCATION */
  return device < OC_MAX_NUM_DEVICES && g_device_removed[device];
#endif /* OC_DYNAMIC_ALLOCATION */
#else  /* !OC_HAS_FEATURE_DEVICE_ADD */
  (void)device;
  return false;
#endif /* OC_HAS_FEATURE_DEVICE_ADD */
}

void
oc_core_set_latency(int latency)
{
  g_res_latency = latency;
}

int
oc_core_get_latency(void)
{
  return g_res_latency;
}

static void
core_set_device_info(oc_device_info_t *info, oc_add_new_device_t cfg)
{
  assert(cfg.name != NULL);
  assert(cfg.spec_version != NULL);
  assert(cfg.data_model_version != NULL);

  oc_gen_uuid(&info->di);
  oc_gen_uuid(&info->piid);

  oc_new_string(&info->name, cfg.name, strlen(cfg.name));
  oc_new_string(&info->icv, cfg.spec_version, strlen(cfg.spec_version));
  oc_new_string(&info->dmv, cfg.data_model_version,
                strlen(cfg.data_model_version));
  info->add_device_cb = cfg.add_device_cb;
  info->data = cfg.add_device_cb_data;
}

#ifdef OC_DYNAMIC_ALLOCATION

void *
oc_core_device_array_grow(void *array, size_t item_size, size_t count,
                          oc_core_device_array_item_moved_fn_t on_moved)
{
  assert(item_size > 0);
  assert(count > 0);
  if (count > SIZE_MAX / item_size) {
    oc_abort("Device array size overflow");
  }
  // the old pointer is invalid after realloc, so compare its value
  uintptr_t old_address = (uintptr_t)array;
  uint8_t *items = (uint8_t *)realloc(array, count * item_size);
  if (items == NULL) {
    oc_abort("Insufficient memory");
  }
  if (on_moved != NULL && (uintptr_t)items != old_address) {
    for (size_t i = 0; i < count - 1; ++i) {
      on_moved(items + (i * item_size));
    }
  }
  memset(items + ((count - 1) * item_size), 0, item_size);
  return items;
}

#endif /* OC_DYNAMIC_ALLOCATION */

/* Allocate the data of a new device, which must be the last device. */
static void
core_alloc_device_data(size_t device)
{
#ifdef OC_DYNAMIC_ALLOCATION
  oc_resource_t *device_resources = (oc_resource_t *)calloc(
    OC_NUM_CORE_LOGICAL_DEVICE_RESOURCES, sizeof(oc_resource_t));
  if (device_resources == NULL) {
    oc_abort("Insufficient memory");
  }
  g_core_device_resources = (oc_resource_t **)oc_core_device_array_grow(
    (void *)g_core_device_resources, sizeof(oc_resource_t *), device + 1, NULL);
  g_core_device_resources[device] = device_resources;

  oc_device_info_t *device_info =
    (oc_device_info_t *)calloc(1, sizeof(oc_device_info_t));
  if (device_info == NULL) {
    oc_abort("Insufficient memory");
  }
  g_oc_device_info = (oc_device_info_t **)oc_core_device_array_grow(
    (void *)g_oc_device_info, sizeof(oc_device_info_t *), device + 1, NULL);
  g_oc_device_info[device] = device_info;
#else  /* !OC_DYNAMIC_ALLOCATION */
  (void)device;
#endif /* OC_DYNAMIC_ALLOCATION */
}

/* Allocate the data of a new device, which must be the last device, and set
 * its information. */
static void
core_update_device_data(size_t device, oc_add_new_device_t cfg)
{
  core_alloc_device_data(device);
  core_set_device_info(core_device_info(device), cfg);
}

static void
oc_create_device_resource(size_t device, const char *uri, const char *rt)
{
  assert(uri != NULL);
  assert(rt != NULL);

  /* Construct device resource */
  int properties = OC_DISCOVERABLE;
#ifdef OC_CLOUD
  properties |= OC_OBSERVABLE;
#endif /* OC_CLOUD */
  oc_string_view_t rtv =
    oc_string_view(rt, oc_strnlen(rt, OC_CHAR_ARRAY_LEN(OCF_D_RT) + 1));
  if (oc_string_view_is_equal(
        rtv, oc_string_view(OCF_D_RT, OC_CHAR_ARRAY_LEN(OCF_D_RT)))) {
    oc_core_populate_resource(OCF_D, device, uri, OC_IF_R | OC_IF_BASELINE,
                              OC_IF_R, properties, oc_core_device_handler,
                              /*put*/ NULL,
                              /*post*/ NULL, /*delete*/ NULL, 1, rt);
  } else {
    oc_core_populate_resource(OCF_D, device, uri, OC_IF_R | OC_IF_BASELINE,
                              OC_IF_R, properties, oc_core_device_handler,
                              /*put*/ NULL,
                              /*post*/ NULL, /*delete*/ NULL, 2, rt, OCF_D_RT);
  }
}

static bool
core_device_count_can_increment(uint32_t device_count)
{
#ifndef OC_DYNAMIC_ALLOCATION
  if (device_count == OC_MAX_NUM_DEVICES) {
    OC_ERR("device limit reached");
    return false;
  }
#endif /* !OC_DYNAMIC_ALLOCATION */
  if ((uint64_t)device_count == (uint64_t)MIN(SIZE_MAX, UINT32_MAX)) {
    OC_ERR("limit of value type of g_device_count reached");
    return false;
  }
  return true;
}

static int64_t
core_increment_device_count(void)
{
  uint32_t device_count = OC_ATOMIC_LOAD32(g_device_count);

  bool exchanged = false;
  while (!exchanged) {
    if (!core_device_count_can_increment(device_count)) {
      return -1;
    }
    OC_ATOMIC_COMPARE_AND_SWAP32(g_device_count, device_count, device_count + 1,
                                 exchanged);
  }
  return device_count;
}

static void
oc_core_set_device_resources_at_index(uint32_t device, const char *uri,
                                      const char *rt)
{
  oc_create_device_resource(device, uri, rt);

  if (oc_get_con_res_announced()) {
    /* Construct oic.wk.con resource for this device. */
    oc_create_con_resource(device);
  }

  oc_create_discovery_resource(device);

#ifdef OC_WKCORE
  oc_create_wkcore_resource(device);
#endif /* OC_WKCORE */

#ifdef OC_INTROSPECTION
  oc_create_introspection_resource(device);
#endif /* OC_INTROSPECTION */

#ifdef OC_MNT
  oc_create_maintenance_resource(device);
#endif /* OC_MNT */
#if defined(OC_CLIENT) && defined(OC_SERVER) && defined(OC_CLOUD)
  oc_create_cloudconf_resource(device);
#endif /* OC_CLIENT && OC_SERVER && OC_CLOUD */

#ifdef OC_HAS_FEATURE_PUSH
  oc_create_pushconf_resource(device);
  oc_create_pushreceiver_resource(device);
#endif /* OC_HAS_FEATURE_PUSH */
}

oc_device_info_t *
oc_core_add_new_device(oc_add_new_device_t cfg)
{
  int64_t new_index = core_increment_device_count();
  if (new_index < 0) {
    return NULL;
  }
  uint32_t device = (uint32_t)new_index;

  core_update_device_data(device, cfg);
  oc_core_set_device_resources_at_index(device, cfg.uri, cfg.rt);

  if (oc_connectivity_init(device, cfg.ports) < 0) {
    oc_abort("error initializing connectivity for device");
  }

  return core_device_info(device);
}

bool
oc_core_get_device_index(oc_uuid_t di, size_t *device)
{
  uint32_t device_count = OC_ATOMIC_LOAD32(g_device_count);
  for (size_t i = 0; i < device_count; i++) {
    if (oc_core_device_is_removed(i)) {
      continue;
    }
    if (oc_uuid_is_equal(core_device_info(i)->di, di)) {
      if (device != NULL) {
        *device = i;
      }
      return true;
    }
  }
  return false;
}

#ifdef OC_HAS_FEATURE_DEVICE_ADD

static void
core_set_device_removed(size_t device, bool removed)
{
#ifdef OC_DYNAMIC_ALLOCATION
  if (device >= g_device_removed_size) {
    if (!removed) {
      return;
    }
    g_device_removed = (bool *)oc_core_device_array_grow(
      g_device_removed, sizeof(bool), device + 1, NULL);
    // oc_core_device_array_grow clears only the last item
    memset(&g_device_removed[g_device_removed_size], 0,
           (device - g_device_removed_size) * sizeof(bool));
    g_device_removed_size = device + 1;
  }
#endif /* OC_DYNAMIC_ALLOCATION */
  g_device_removed[device] = removed;
}

/* Append a slot with the allocated (empty) data of a device at index, which
 * must be equal to the number of devices. */
static bool
core_append_device_slot(uint32_t index)
{
  if (!core_device_count_can_increment(index)) {
    return false;
  }
  bool exchanged = false;
  OC_ATOMIC_COMPARE_AND_SWAP32(g_device_count, index, index + 1, exchanged);
  if (!exchanged) {
    OC_ERR("cannot add device(%u): number of devices changed concurrently",
           (unsigned)index);
    return false;
  }
  core_alloc_device_data(index);
  return true;
}

/* Append removed devices (placeholders) up to the index, so that a device can
 * be added at an index greater than the number of devices. A placeholder has
 * allocated data, but no resources and no stored data are loaded. */
static bool
core_append_removed_devices(size_t index)
{
  uint32_t device_count = OC_ATOMIC_LOAD32(g_device_count);
  while (device_count < index) {
    if (!core_append_device_slot(device_count)) {
      return false;
    }
#ifdef OC_SECURITY
    oc_sec_svr_init_new_device(device_count);
#endif /* OC_SECURITY */
#ifdef OC_SOFTWARE_UPDATE
    oc_swupdate_init_new_device(device_count);
#endif /* OC_SOFTWARE_UPDATE */
    core_set_device_removed(device_count, true);
    ++device_count;
  }
  return true;
}

static bool
core_add_device_check(oc_add_new_device_t cfg, size_t index)
{
  if (cfg.uri == NULL || cfg.rt == NULL || cfg.name == NULL ||
      cfg.spec_version == NULL || cfg.data_model_version == NULL ||
      // oc_store_uri rejects the URI, the device would have no /oic/d
      oc_strnlen(cfg.uri, OC_MAX_STRING_LENGTH) >= OC_MAX_STRING_LENGTH) {
    OC_ERR("cannot add device(%zu): invalid configuration", index);
    return false;
  }
  if (!oc_main_initialized()) {
    OC_ERR("cannot add device(%zu): the stack is not initialized", index);
    return false;
  }
#ifdef OC_DYNAMIC_ALLOCATION
  if ((uint64_t)index >= (uint64_t)MIN(SIZE_MAX, UINT32_MAX)) {
#else  /* !OC_DYNAMIC_ALLOCATION */
  if (index >= OC_MAX_NUM_DEVICES) {
#endif /* OC_DYNAMIC_ALLOCATION */
    OC_ERR("cannot add device(%zu): index out of range", index);
    return false;
  }
  return true;
}

oc_device_info_t *
oc_core_add_new_device_at_index(oc_add_new_device_t cfg, size_t index)
{
  if (!core_add_device_check(cfg, index)) {
    return NULL;
  }

  if (index < OC_ATOMIC_LOAD32(g_device_count)) {
    if (!oc_core_device_is_removed(index)) {
      OC_ERR("cannot add device(%zu): the index is used by another device",
             index);
      return NULL;
    }
  } else if (!core_append_removed_devices(index) ||
             !core_append_device_slot((uint32_t)index)) {
    return NULL;
  }

  core_set_device_info(core_device_info(index), cfg);
  oc_core_set_device_resources_at_index((uint32_t)index, cfg.uri, cfg.rt);

#ifdef OC_SECURITY
  oc_sec_svr_create_new_device(index);
#endif /* OC_SECURITY */
#ifdef OC_SOFTWARE_UPDATE
  oc_swupdate_create_new_device(index);
#endif /* OC_SOFTWARE_UPDATE */
  core_set_device_removed(index, false);

  // loading the unique ids of the device restores the stored platform UUID,
  // keep the UUID of the running platform
  oc_uuid_t pi = oc_core_get_platform_info()->pi;
  oc_main_load_device_resources(index);
  oc_core_get_platform_info()->pi = pi;

#ifdef OC_CORE_DEVICE_CLOUD
  // the cloud data of the device are initialized after the load of its pstat
  // (like by oc_main_init)
  if (!oc_cloud_init_device_at_index(index)) {
    OC_ERR("cannot add device(%zu): cannot initialize its cloud data", index);
    oc_core_remove_device_at_index(index);
    return NULL;
  }
#endif /* OC_CORE_DEVICE_CLOUD */

  return core_device_info(index);
}

static void
core_device_resources_free(size_t device)
{
  oc_resource_t *resources = core_device_resources(device);
  if (resources == NULL) {
    return;
  }
  for (size_t i = 0; i < OC_NUM_CORE_LOGICAL_DEVICE_RESOURCES; ++i) {
    oc_resource_t *resource = &resources[i];
#ifdef OC_SERVER
#ifdef OC_COLLECTIONS
    // the collections of other devices can link the core resources, the
    // collections of the device are already deleted
    oc_collections_remove_links_to_resource(resource, false, true);
#endif /* OC_COLLECTIONS */
    oc_notify_clear(resource);
    if (resource->num_observers > 0) {
      coap_remove_observers_by_resource(resource);
    }
    oc_periodic_observe_callback_remove(resource);
#endif /* OC_SERVER */
    oc_ri_free_resource_properties(resource);
    memset(resource, 0, sizeof(oc_resource_t));
  }
}

/* The devices which are being removed (a handler invoked by a removal can
 * remove another device). */
typedef struct core_removal_t
{
  struct core_removal_t *next;
  size_t device;
} core_removal_t;

static core_removal_t *g_core_removals = NULL;

static bool
core_device_is_being_removed(size_t device)
{
  for (const core_removal_t *r = g_core_removals; r != NULL; r = r->next) {
    if (r->device == device) {
      return true;
    }
  }
  return false;
}

static bool core_remove_device_at_index(size_t index);

bool
oc_core_remove_device_at_index(size_t index)
{
  if (!oc_core_device_is_valid(index) || oc_core_device_is_removed(index)) {
    OC_ERR("cannot remove device(%zu): no such device", index);
    return false;
  }
  if (core_device_is_being_removed(index)) {
    OC_ERR("cannot remove device(%zu): the device is being removed", index);
    return false;
  }
  core_removal_t removal = { .next = g_core_removals, .device = index };
  g_core_removals = &removal;
  bool removed = core_remove_device_at_index(index);
  core_removal_t **r = &g_core_removals;
  while (*r != &removal) {
    r = &(*r)->next;
  }
  *r = removal.next;
  return removed;
}

static bool
core_remove_device_at_index(size_t index)
{

#ifdef OC_CLIENT
  // the handlers invoked by the removal cannot send a request of the device
  oc_client_cbs_block_t block;
  oc_client_cbs_block_device(&block, index);
  // a request prepared by oc_init_post or oc_init_put is cancelled before its
  // callback is freed with the other callbacks of the device
  oc_client_cancel_prepared_request(index);
#endif /* OC_CLIENT */
#ifdef OC_CORE_DEVICE_CLOUD
  // the cloud manager of the device is stopped before its data are freed
  oc_cloud_deinit_device_at_index(index);
#endif /* OC_CORE_DEVICE_CLOUD */
  // the pending transactions of the device (e.g. retransmitted UDP requests)
  // are freed, the callbacks of the requests are notified
  coap_free_transactions_by_device(index, OC_CONNECTION_CLOSED);
#ifdef OC_CLIENT
  // the pending requests sent by the removed device are finished
  oc_client_cbs_free_by_device(index, OC_CONNECTION_CLOSED);
#endif /* OC_CLIENT */
#ifdef OC_SERVER
  oc_ri_delete_app_resources_per_device(index);
#endif /* OC_SERVER */
#ifdef OC_SOFTWARE_UPDATE
  oc_swupdate_deinit_device(index);
#endif /* OC_SOFTWARE_UPDATE */
#ifdef OC_SECURITY
  oc_sec_svr_deinit_device(index);
#endif /* OC_SECURITY */
  core_device_resources_free(index);

  oc_device_info_t *info = core_device_info(index);
  core_free_device_info_properties(info);
  memset(info, 0, sizeof(oc_device_info_t));

  core_set_device_removed(index, true);
#ifdef OC_CLIENT
  oc_client_cbs_unblock_device(&block);
#endif /* OC_CLIENT */
  return true;
}

#endif /* OC_HAS_FEATURE_DEVICE_ADD */

static void
oc_device_bind_rt(size_t device_index, const char *rt)
{
  oc_resource_t *r = oc_core_get_resource_by_index(OCF_D, device_index);
  if (!r) {
    return;
  }

  oc_string_array_t types;
  memcpy(&types, &r->types, sizeof(oc_string_array_t));

  size_t num_types = oc_string_array_get_allocated_size(types);
  ++num_types;

  memset(&r->types, 0, sizeof(oc_string_array_t));
  oc_new_string_array(&r->types, num_types);
  for (size_t i = 0; i < num_types; i++) {
    if (i == 0) {
      oc_string_array_add_item(r->types, rt);
      continue;
    }
    oc_string_array_add_item(r->types,
                             oc_string_array_get_item(types, (i - 1)));
  }
  oc_free_string_array(&types);
}

void
oc_core_device_set_name(size_t device, const char *name, size_t name_len)
{
  oc_device_info_t *d = oc_core_get_device_info(device);
  if (d == NULL) {
    return;
  }
  oc_set_string(&d->name, name, name_len);
}

void
oc_device_bind_resource_type(size_t device, const char *type)
{
  assert(type != NULL);
  oc_device_bind_rt(device, type);
}

bool
oc_store_uri(const char *s_uri, oc_string_t *d_uri)
{
  size_t s_len = oc_strnlen(s_uri, OC_MAX_STRING_LENGTH);
  if (s_len >= OC_MAX_STRING_LENGTH) {
    OC_ERR("Invalid URI");
    return false;
  }

  if (s_uri[0] == '/') {
    oc_set_string(d_uri, s_uri, s_len);
    return true;
  }

  oc_string_t uri;
  oc_alloc_string(&uri, s_len + 2);
  memcpy(oc_string(uri) + 1, s_uri, s_len);
  (oc_string(uri))[0] = '/';
  (oc_string(uri))[s_len + 1] = '\0';
  oc_new_string(d_uri, oc_string(uri), s_len + 1);
  oc_free_string(&uri);
  return true;
}

static oc_resource_t *
core_get_resource_memory_by_index(int type, size_t device)
{
  if (type < 0 || type > OCF_D) {
    return NULL;
  }
  if (type < OCF_CON) {
    oc_resource_t *platform_resources = core_platform_resources();
    return platform_resources != NULL ? &platform_resources[type] : NULL;
  }
  if (!oc_core_device_is_valid(device)) {
    return NULL;
  }
  oc_resource_t *device_resources = core_device_resources(device);
  return device_resources != NULL ? &device_resources[type - OCF_CON] : NULL;
}

oc_resource_t *
oc_core_get_resource_by_index(int type, size_t device)
{
  oc_resource_t *r = core_get_resource_memory_by_index(type, device);
  if (r == NULL) {
    return NULL;
  }
  if (!oc_resource_is_initialized(r)) {
    return NULL;
  }
  return r;
}

void
oc_core_populate_resource(int core_resource, size_t device_index,
                          const char *uri, oc_interface_mask_t iface_mask,
                          oc_interface_mask_t default_interface, int properties,
                          oc_request_callback_t get, oc_request_callback_t put,
                          oc_request_callback_t post,
                          oc_request_callback_t delete, int num_resource_types,
                          ...)
{
  oc_resource_t *r =
    core_get_resource_memory_by_index(core_resource, device_index);
  if (r == NULL) {
    OC_ERR("Could not find resource(type:%d device:%zu)", core_resource,
           device_index);
    return;
  }
  r->device = device_index;
  oc_store_uri(uri, &r->uri);
  r->properties = properties;
  va_list rt_list;
  va_start(rt_list, num_resource_types);
  oc_new_string_array(&r->types, num_resource_types);
  for (int i = 0; i < num_resource_types; ++i) {
    oc_string_array_add_item(r->types, va_arg(rt_list, const char *));
  }
  va_end(rt_list);
  r->interfaces = iface_mask;
  r->default_interface = default_interface;
  r->get_handler.cb = get;
  r->put_handler.cb = put;
  r->post_handler.cb = post;
  r->delete_handler.cb = delete;
#ifdef OC_HAS_FEATURE_ETAG
  r->etag = oc_etag_get();
#endif /* OC_HAS_FEATURE_ETAG */
}

oc_uuid_t *
oc_core_get_device_id(size_t device)
{
  if (!oc_core_device_is_valid(device)) {
    return NULL;
  }
  return &core_device_info(device)->di;
}

oc_device_info_t *
oc_core_get_device_info(size_t device)
{
  if (!oc_core_device_is_valid(device)) {
    return NULL;
  }
  return core_device_info(device);
}

#ifdef OC_SECURITY
bool
oc_core_is_SVR(const oc_resource_t *resource, size_t device)
{
  if (resource == NULL) {
    return false;
  }
  if (!oc_core_device_is_valid(device)) {
    return false;
  }

  for (int type = OCF_SEC_DOXM; type < OCF_D; ++type) {
    if (core_is_device_resource(resource, device, type)) {
      return true;
    }
  }
  return false;
}
#endif /* OC_SECURITY */

static bool
core_is_platform_resource(const oc_resource_t *resource)
{
  const oc_resource_t *platform_resources = core_platform_resources();
  if (platform_resources == NULL) {
    return false;
  }
  for (size_t i = 0; i < OC_NUM_CORE_PLATFORM_RESOURCES; ++i) {
    if (resource == &platform_resources[i]) {
      return true;
    }
  }
  return false;
}

bool
oc_core_is_vertical_resource(const oc_resource_t *resource, size_t device)
{
  if (resource == NULL) {
    return false;
  }

  if (core_is_platform_resource(resource)) {
    return true;
  }

  if (!oc_core_device_is_valid(device)) {
    return false;
  }

  for (int type = OCF_CON; type <= OCF_D; ++type) {
    if (core_is_device_resource(resource, device, type)) {
      return false;
    }
  }

  return true;
}

bool
oc_core_is_DCR(const oc_resource_t *resource, size_t device)
{
  if (resource == NULL) {
    return false;
  }

  if (core_is_platform_resource(resource)) {
    return true;
  }

  if (!oc_core_device_is_valid(device)) {
    return false;
  }

  for (int type = OCF_CON; type <= OCF_D; ++type) {
    if (core_is_device_resource(resource, device, type)) {
#ifdef OC_INTROSPECTION
      if (type == OCF_INTROSPECTION_WK || type == OCF_INTROSPECTION_DATA) {
        return false;
      }
#endif /* OC_INTROSPECTION */
      return type != OCF_CON;
    }
  }

  return false;
}

static bool
core_is_resource_uri(const char *uri, size_t uri_len, const char *r_uri,
                     size_t r_uri_len)
{
  if (uri_len > 0 && uri[0] == '/') {
    uri = &uri[1];
    --uri_len;
  }
  oc_string_view_t uriv = oc_string_view(uri, uri_len);

  if (r_uri[0] == '/') {
    r_uri = &r_uri[1];
    --r_uri_len;
  }
  oc_string_view_t r_uriv = oc_string_view(r_uri, r_uri_len);

  return oc_string_view_is_equal(uriv, r_uriv);
}

int
oc_core_get_resource_type_by_uri(const char *uri, size_t uri_len)
{
  if (oc_is_platform_resource_uri(oc_string_view(uri, uri_len))) {
    return OCF_P;
  }
  if (oc_is_device_resource_uri(oc_string_view(uri, uri_len))) {
    return OCF_D;
  }
  if (oc_is_discovery_resource_uri(oc_string_view(uri, uri_len))) {
    return OCF_RES;
  }
  if (oc_get_con_res_announced() &&
      core_is_resource_uri(uri, uri_len, OC_CON_URI,
                           OC_CHAR_ARRAY_LEN(OC_CON_URI))) {
    return OCF_CON;
  }
#ifdef OC_INTROSPECTION
  if (core_is_resource_uri(uri, uri_len, OC_INTROSPECTION_WK_URI,
                           OC_CHAR_ARRAY_LEN(OC_INTROSPECTION_WK_URI))) {
    return OCF_INTROSPECTION_WK;
  }
  if (core_is_resource_uri(uri, uri_len, OC_INTROSPECTION_DATA_URI,
                           OC_CHAR_ARRAY_LEN(OC_INTROSPECTION_DATA_URI))) {
    return OCF_INTROSPECTION_DATA;
  }
#endif /* OC_INTROSPECTION */
#ifdef OC_HAS_FEATURE_PLGD_TIME
  if (plgd_is_time_resource_uri(oc_string_view(uri, uri_len))) {
    return PLGD_TIME;
  }
#endif /* OC_HAS_FEATURE_PLGD_TIME */
#ifdef OC_WKCORE
  if (oc_is_wkcore_resource_uri(oc_string_view(uri, uri_len))) {
    return WELLKNOWNCORE;
  }
#endif /* OC_WKCORE */
#ifdef OC_MNT
  if (oc_is_maintenance_resource_uri(oc_string_view(uri, uri_len))) {
    return OCF_MNT;
  }
#endif /* OC_MNT */
#if defined(OC_CLIENT) && defined(OC_SERVER) && defined(OC_CLOUD)
  if (core_is_resource_uri(uri, uri_len, "/CoapCloudConfResURI",
                           OC_CHAR_ARRAY_LEN("/CoapCloudConfResURI"))) {
    return OCF_COAPCLOUDCONF;
  }
#endif /* OC_CLIENT && OC_SERVER && OC_CLOUD */
#ifdef OC_SECURITY
  if (oc_sec_is_pstat_resource_uri(oc_string_view(uri, uri_len))) {
    return OCF_SEC_PSTAT;
  }
  if (oc_sec_is_doxm_resource_uri(oc_string_view(uri, uri_len))) {
    return OCF_SEC_DOXM;
  }
  if (oc_sec_is_acl_resource_uri(oc_string_view(uri, uri_len))) {
    return OCF_SEC_ACL;
  }
  if (oc_sec_is_cred_resource_uri(oc_string_view(uri, uri_len))) {
    return OCF_SEC_CRED;
  }
  if (core_is_resource_uri(uri, uri_len, "/oic/sec/ael",
                           OC_CHAR_ARRAY_LEN("/oic/sec/ael"))) {
    return OCF_SEC_AEL;
  }
  if (core_is_resource_uri(uri, uri_len, OCF_SEC_SP_URI,
                           OC_CHAR_ARRAY_LEN(OCF_SEC_SP_URI))) {
    return OCF_SEC_SP;
  }
#ifdef OC_PKI
  if (core_is_resource_uri(uri, uri_len, OCF_SEC_CSR_URI,
                           OC_CHAR_ARRAY_LEN(OCF_SEC_CSR_URI))) {
    return OCF_SEC_CSR;
  }
  if (oc_sec_is_roles_resource_uri(oc_string_view(uri, uri_len))) {
    return OCF_SEC_ROLES;
  }
#endif /* OC_PKI */
  if (core_is_resource_uri(uri, uri_len, OCF_SEC_SDI_URI,
                           OC_CHAR_ARRAY_LEN(OCF_SEC_SDI_URI))) {
    return OCF_SEC_SDI;
  }
#endif /* OC_SECURITY */
#ifdef OC_SOFTWARE_UPDATE
  if (core_is_resource_uri(uri, uri_len, OCF_SW_UPDATE_URI,
                           OC_CHAR_ARRAY_LEN(OCF_SW_UPDATE_URI))) {
    return OCF_SW_UPDATE;
  }
#endif /* OC_SOFTWARE_UPDATE */
  return -1;
}

oc_resource_t *
oc_core_get_resource_by_uri_v1(const char *uri, size_t uri_len, size_t device)
{
  int type = oc_core_get_resource_type_by_uri(uri, uri_len);
  if (type < 0) {
    return NULL;
  }
  return core_get_resource_memory_by_index(type, device);
}

oc_resource_t *
oc_core_get_resource_by_uri(const char *uri, size_t device)
{
  size_t uri_len = oc_strnlen(uri, OC_MAX_OCF_URI_PATH_SIZE);
  if (uri_len == OC_MAX_OCF_URI_PATH_SIZE) {
    return NULL;
  }
  return oc_core_get_resource_by_uri_v1(uri, uri_len, device);
}

bool
oc_filter_resource_by_rt(const oc_resource_t *resource,
                         const oc_request_t *request)
{
  bool match = true;
  bool more_query_params = false;
  oc_init_query_iterator();
  do {
    const char *rt = NULL;
    int rt_len = -1;
    more_query_params = oc_iterate_query_get_values_v1(
      request, "rt", OC_CHAR_ARRAY_LEN("rt"), &rt, &rt_len);
    if (rt_len <= 0) {
      continue;
    }
    match = false;
    for (size_t i = 0; i < oc_string_array_get_allocated_size(resource->types);
         ++i) {
      size_t size = oc_string_array_get_item_size(resource->types, i);
      const char *t =
        (const char *)oc_string_array_get_item(resource->types, i);
      if ((size_t)rt_len == size && strncmp(rt, t, rt_len) == 0) {
        return true;
      }
    }
  } while (more_query_params);
  return match;
}
