/****************************************************************************
 *
 * Copyright 2023 Daniel Adam, All Rights Reserved.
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

#ifndef OC_CORE_RES_INTERNAL_H
#define OC_CORE_RES_INTERNAL_H

#include "api/oc_helpers_internal.h"
#include "oc_api.h"
#include "oc_core_res.h"
#include "oc_helpers.h"
#include "oc_ri.h"
#include "port/oc_connectivity_internal.h"
#include "util/oc_compiler.h"
#include "util/oc_features.h"

#include "cbor.h"

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OCF_D_URI "/oic/d"
#define OCF_D_RT "oic.wk.d"

/** @brief Check if the URI matches the device resource URI (with or without
 *  the leading slash)
 */
bool oc_is_device_resource_uri(oc_string_view_t uri);

/**
 * @brief initialize the core functionality
 */
void oc_core_init(void);

/**
 * @brief shutdown the core functionality
 */
void oc_core_shutdown(void);

/**
 * @brief Add new device to the platform
 *
 * @param cfg device configuration
 * @return oc_device_info_t* the device information
 */
oc_device_info_t *oc_core_add_new_device(oc_add_new_device_t cfg);

#ifdef OC_HAS_FEATURE_DEVICE_ADD
/**
 * @brief Add a new device after the stack was initialized.
 *
 * Creates the core resources, the security resources (OC_SECURITY) and the
 * software update resource (OC_SOFTWARE_UPDATE) of the device and loads their
 * stored data in the same way as oc_main_init does for the devices added during
 * initialization.
 *
 * The index can be:
 *  - the number of devices: the device is appended,
 *  - greater than the number of devices: the slots between are added as
 *    removed devices (placeholders) and the device is appended,
 *  - the index of a removed device: the slot is reused.
 * The stored data are keyed by the index of the device, so a device re-added
 * at the same index loads its stored data.
 *
 * @note The connectivity of the device is not initialized, the caller decides
 * when to call oc_connectivity_init for it.
 * @note The cloud context is not created for the device.
 * @note Must be called from the thread running the stack. The number of
 * devices is increased before the device is initialized, so other threads must
 * not access the device until the function returns.
 *
 * @param cfg device configuration
 * @param index index of the new device
 * @return oc_device_info_t* information of the new device
 * @return NULL on failure (stack not initialized, index used by another
 * device, invalid configuration, device limit reached)
 */
oc_device_info_t *oc_core_add_new_device_at_index(oc_add_new_device_t cfg,
                                                  size_t index);

/**
 * @brief Remove a device added by oc_core_add_new_device_at_index.
 *
 * Deletes the application resources and the collections of the device,
 * removes the observers and the scheduled callbacks of its resources, closes
 * its (D)TLS sessions and frees its runtime data (core resources, device
 * information, security and software update data). The slot of the device is
 * kept and marked as removed, so the indexes of the other devices do not
 * change; the slot can be reused by oc_core_add_new_device_at_index.
 *
 * @note The stored data of the device are not deleted, call oc_reset_device
 * before the removal to reset them.
 * @note The connectivity of the device must be shut down
 * (oc_connectivity_shutdown) by the caller before the removal.
 * @note The devices added by oc_add_device must not be removed (their cloud
 * contexts and other data created by oc_main_init are not freed).
 * @note Must be called from the thread running the stack.
 *
 * @param index index of the device
 * @return true the device was removed
 * @return false no such device (invalid index or already removed)
 */
bool oc_core_remove_device_at_index(size_t index);

#endif /* OC_HAS_FEATURE_DEVICE_ADD */

#ifdef OC_DYNAMIC_ALLOCATION
/** @brief Callback for an item of an array that was moved to a new address. */
typedef void (*oc_core_device_array_item_moved_fn_t)(void *item);

/**
 * @brief Grow an array with one item for each device so that it has `count`
 * items.
 *
 * The last item is set to zero. If the array is moved to a new address,
 * `on_moved` is called for each of the other items, so that the items which
 * point into themselves (for example an OC_LIST_STRUCT) can be fixed.
 *
 * @note Aborts if the memory cannot be allocated.
 *
 * @param array the array (NULL allocates a new array)
 * @param item_size size of one item
 * @param count new number of items (must be > 0)
 * @param on_moved called for each moved item except the last one (can be NULL)
 * @return the array
 */
void *oc_core_device_array_grow(void *array, size_t item_size, size_t count,
                                oc_core_device_array_item_moved_fn_t on_moved);
#endif /* OC_DYNAMIC_ALLOCATION */

/**
 * @brief encode the interfaces with the cbor (payload) encoder
 *
 * @param parent the cbor encoder (cannot be NULL)
 * @param iface_mask the interfaces (as bit mask)
 * @param include_private include private interfaces
 */
void oc_core_encode_interfaces_mask(CborEncoder *parent, unsigned iface_mask,
                                    bool include_private) OC_NONNULL();

/**
 * @brief store the uri as a string
 *
 * @param s_uri source string (cannot be NULL)
 * @param d_uri destination (to be allocated) to store the uri (cannot be NULL)
 *
 * @return true on success
 */
bool oc_store_uri(const char *s_uri, oc_string_t *d_uri) OC_NONNULL();

/**
 * @brief populate resource
 * mainly used for creation of core resources
 *
 * @param core_resource the resource index
 * @param device_index the device index
 * @param uri the uri for the resource (cannot be NULL)
 * @param iface_mask interfaces (as mask) to be implemented on the resource
 * @param default_interface the default interface
 * @param properties the properties (as mask)
 * @param get_cb get callback function
 * @param put_cb put callback function
 * @param post_cb post callback function
 * @param delete_cb delete callback function
 * @param num_resource_types amount of resource types, listed as variable
 * arguments after this argument
 * @param ... variadic args with C-string representing resource types
 */
void oc_core_populate_resource(int core_resource, size_t device_index,
                               const char *uri, oc_interface_mask_t iface_mask,
                               oc_interface_mask_t default_interface,
                               int properties, oc_request_callback_t get_cb,
                               oc_request_callback_t put_cb,
                               oc_request_callback_t post_cb,
                               oc_request_callback_t delete_cb,
                               int num_resource_types, ...) OC_NONNULL(3);

/**
 * @brief filter if the query param of the request contains the resource
 * (determined by resource type "rt")
 *
 * @param resource the resource to look for (cannot be NULL)
 * @param request the request to scan (cannot be NULL)
 * @return true resource is in the request
 * @return false resource is not in the request
 */
bool oc_filter_resource_by_rt(const oc_resource_t *resource,
                              const oc_request_t *request) OC_NONNULL();

#define OC_MAX_OCF_URI_PATH_SIZE (256)

/**
 * @brief Convert URI of a core resource to oc_core_resource_t.
 *
 * @param uri URI of a core resource (cannot be NULL)
 * @param uri_len length of the URI
 * @return oc_core_resource_t on success
 * @return -1 on failure
 */
int oc_core_get_resource_type_by_uri(const char *uri, size_t uri_len)
  OC_NONNULL();

/** @brief Set the device name */
void oc_core_device_set_name(size_t device, const char *name, size_t name_len)
  OC_NONNULL();

/** @brief Check if the value is a valid device index */
bool oc_core_device_is_valid(size_t device);

/** @brief Check if the device at the index was removed by
 * oc_core_remove_device_at_index (or is a placeholder created by
 * oc_core_add_new_device_at_index) */
bool oc_core_device_is_removed(size_t device);

#ifdef __cplusplus
}
#endif

#endif /* OC_CORE_RES_INTERNAL_H */
