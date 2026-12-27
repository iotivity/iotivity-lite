/******************************************************************
 *
 * Copyright 2020 Intel Corporation
 * Copyright 2023 ETRI Joo-Chul Kevin Lee (rune@etri.re.kr)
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

/**
 * @file
 * Functions to aid bridging IoTivity to other eco-systems
 */
#ifndef OC_BRIDGE_H
#define OC_BRIDGE_H

#include "oc_uuid.h"
#include "util/oc_list.h"
#include "oc_helpers.h"
#include "oc_api.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Item of the vods property of the oic.r.vodlist resource of the
 * bridge: an owned VOD.
 *
 * The list contains all owned VODs created since the last hardware reset,
 * regardless of whether they are online. A VOD is added when it becomes owned
 * and removed when it becomes unowned or when it is deleted. The list is
 * stored, so after a restart it contains also the owned VODs that were not
 * added yet.
 */
typedef struct oc_vods_s
{
  struct oc_vods_s *next;
  oc_string_t name;
  oc_uuid_t di;
  oc_string_t econame;
  uint32_t sid; ///< storage id of the VOD (0 if it is not known: an entry
                ///< stored by a previous version, it is not listed by
                ///< oic.r.vodlist until its owned VOD is added), the entry of
                ///< a VOD that becomes unowned while the bridge is stopped is
                ///< removed when the VOD is added again
} oc_vods_t;

/**
 * @brief VOD mapping entry: maps a bridged (non-OCF) device to the index of the
 * virtual OCF device (VOD) that represents it.
 *
 * The stored data of a device are keyed by its index, so the mapping is
 * stored and a bridged device gets the same index after a restart.
 */
typedef struct oc_virtual_device_s
{
  struct oc_virtual_device_s *next;
  uint8_t *v_id;       ///< identifier of the bridged (non-OCF) device
  size_t v_id_size;    ///< size of v_id
  oc_string_t econame; ///< ecosystem name of the bridged device
  size_t index;        ///< index of the VOD (device index)
  uint32_t sid;       ///< storage id of the VOD: the stored data of the VOD are
                      ///< bound to it (not to the index) and it is never reused
  bool is_vod_added;  ///< the VOD was added by oc_bridge_add_virtual_device
  bool is_vod_online; ///< the bridged device is online (the VOD was not
                      ///< removed by oc_bridge_remove_virtual_device)
  bool is_vod_connected; ///< the connectivity of the VOD is initialized
  bool erase_index_data; ///< internal: the data stored with the index by a
                         ///< previous version are moved to the storage id but
                         ///< not erased yet
} oc_virtual_device_t;

/**
 * Add an oic.d.bridge device.
 *
 * The oic.r.vodlist resource will be registered to the bridge device.
 *
 * @param[in] name the user readable name of the device
 * @param[in] spec_version The version of the OCF Server.
 *                       This is the "icv" device property
 * @param[in] data_model_version Spec version of the resource and device
 *                               specifications to which this device data model
 *                               is implemented. This is the "dmv" device
 *                               property
 * @param[in] add_device_cb callback function invoked during oc_add_device().
 *                          The purpose is to add additional device properties
 *                          that are not supplied to
 *                          oc_bridge_add_bridge_device() function call.
 * @param[in] data context pointer that is passed to the oc_add_device_cb_t
 *
 * @return
 *   `0` on success
 *   `-1` on failure
 *
 * @note The stored data of the bridge device and of the virtual devices are
 *       not bound to their device indexes (the virtual devices use a storage
 *       id from the VOD mapping list), so they are not mixed with the stored
 *       data of other devices when the indexes change between restarts.
 *       The data of the stack stored by a previous version with the device
 *       indexes are moved when the bridge device is added (the data stored by
 *       the application with oc_storage_data_save are not moved). The data at
 *       the index of the bridge device are moved only if the VOD mapping list
 *       of a previous version is stored there (otherwise they can belong to
 *       another device; a bridge device of a previous version without virtual
 *       devices must be onboarded again). The function fails if the data of the
 * bridge device or of the VODs cannot be moved: the application should not
 * continue (the migration is repeated at the next start).
 */
OC_API
int oc_bridge_add_bridge_device(const char *name, const char *spec_version,
                                const char *data_model_version,
                                oc_add_device_cb_t add_device_cb, void *data);

/**
 * @brief Check if the value is an allowed econame of a bridged device
 * ("BLE", "oneM2M", "UPlus", "Zigbee", "Z-Wave", "EnOcean", "AllJoyn" or
 * "LWM2M").
 *
 * @param econame ecosystem name
 * @return true if the value is allowed
 */
OC_API
bool oc_bridge_is_valid_econame(const char *econame);

/**
 * Add a virtual ocf device to the the stack.
 *
 * This function is called to add a newly discovered non-ocf device to a bridge
 * device. This will typically be called in response to the non-ocf devices
 * discovery mechanism.
 *
 * The `oc_bridge_add_virtual_device()` function may be called as many times as
 * needed.  Each call will add a new device to the stack with its own port
 * address. Each device is automatically assigned a device index number. Unlike
 * the `oc_add_device()` function this number is not incremented by one but
 * assigned an index number based on avalibility.  The index assigned to the
 * virtual device will be returned from the function call. The function
 * `oc_bridge_get_virtual_device_index()` can also be used to get the logical
 * device index number after this function call.
 *
 * The function `oc_bridge_add_bridge_device()` must be called before this
 * function.
 *
 * @param virtual_device_id a unique identifier that identifies the virtual
 *                          device this could be a UUID, serial number or other
 *                          means of uniquely identifying the device
 * @param virtual_device_id_size size in bytes of the virtual_device_id param
 * @param econame ecosystem name of the bridged device which is exposed by this
 *                virtual device (see oc_bridge_is_valid_econame; a virtual
 *                device stored by a previous version keeps its ecosystem
 *                name, it is not checked)
 * @param cfg configuration of the virtual device (URI, resource type, name,
 *            spec and data model versions, the add device callback and its
 *            data), the same as for oc_add_device_v1(); `ports` is ignored,
 *            the virtual device uses ephemeral ports
 *
 * @return
 *   - the logical index of the virtual device on success
 *   - `0` on failure since a bridge device is required to add virtual devices
 *         a zero index cannot be assigned to a virtual device.
 *
 * @note The function `oc_bridge_add_bridge_device()` must be called before this
 *       function and the stack must be initialized (oc_main_init).
 * @note If the virtual device was already added, it is brought online (see
 *       oc_bridge_add_vod()) and its index is returned.
 * @note The connectivity of an unowned virtual device is initialized only when
 *       the bridge device is owned (Security Specification, clause 15.1).
 * @note If the connectivity of the virtual device cannot be initialized, `0` is
 *       returned, but the virtual device stays added (offline). The call can be
 *       retried (or oc_bridge_add_vod() can be used).
 *
 * @see init
 */
OC_API
size_t oc_bridge_add_virtual_device(const uint8_t *virtual_device_id,
                                    size_t virtual_device_id_size,
                                    const char *econame,
                                    oc_add_new_device_t cfg);

/**
 * @brief Bring an existing virtual device online again, usually after
 * `oc_bridge_remove_virtual_device()` was called.
 *
 * The connectivity of the virtual device is initialized if the virtual device
 * or the bridge device is owned.
 *
 * @param device_index index of the virtual device
 * @return 0: success, -1: failure (not a virtual device or the connectivity
 * cannot be initialized)
 */
OC_API
int oc_bridge_add_vod(size_t device_index);

/**
 * If the non-ocf device is no longer reachable this can be used to remove
 * the virtual device from the bridge device.
 *
 * This will shutdown network connectivity for the device. The device and its
 * resources are kept and an owned virtual device stays in the vods list of the
 * bridge (the list contains the owned virtual devices regardless of whether
 * they are online). Use `oc_bridge_add_vod()` to bring it online again.
 *
 * Any any persistant settings will remain unchanged.  If the virtual device has
 * already been onboarded and permission settings have been modified when the
 * device is added again using `oc_bridge_add_virtual_device` those
 * persistant settings will still be in place.
 *
 * @param device_index the index of the virtual device
 *
 * @return
 *   - `0` on succes
 *   - `-1` on failure
 */
OC_API
int oc_bridge_remove_virtual_device(size_t device_index);

/**
 * This will remove the virtual device and free memory associated with that
 * device.
 *
 * Delete virtual device will reset the device (remove all persistant
 * settings), remove it from the vods list of the bridge, remove the device and
 * its VOD mapping entry. If the virtual device is added again the onboarding
 * and device permissions will need to be setup as if the device were a new
 * device.
 *
 * The index of the deleted virtual device is not assigned to a new virtual
 * device until the stack is restarted, so work of the application for the
 * deleted device (e.g. a software update notification) cannot reach another
 * device. Work held outside of the process must be finished or cancelled
 * before a restart. A new virtual device then uses a new index (and memory for
 * it) until the restart.
 *
 * @param device_index index of the virtual device
 *
 * @return
 *   - `0` on success
 *   - `-1` on failure (if the persistent settings cannot be removed, the
 *     virtual device is kept offline and the deletion can be retried)
 */
OC_API
int oc_bridge_delete_virtual_device(size_t device_index);

/**
 * Get the logical device index for the virtual device
 *
 * @param virtual_device_id a unique identifier that identifies the virtual
 *                          device this could be a UUID, serial number or other
 *                          means of uniquely identifying the device
 * @param virtual_device_id_size size in bytes of the virtual_device_id param
 * @param econame ecosystem name of the bridged virtual device
 *
 * @return
 *   - the logical index of the virtual device on success
 *   - `0` on failure since a bridge device is required to add virtual devices
 *         a zero index cannot be assigned to a virtual device.
 */
OC_API
size_t oc_bridge_get_virtual_device_index(const uint8_t *virtual_device_id,
                                          size_t virtual_device_id_size,
                                          const char *econame);

/**
 * Use the device index of the virtual device to look up the virtual device
 * info.
 *
 * @param virtual_device_index the logical index of the virtual device
 *
 * @return
 *    - a pointer to the oc_virtual_device_t upon success
 *    - NULL if no virtual device was found using the provided index
 */
OC_API
oc_virtual_device_t *oc_bridge_get_vod_mapping_info(
  size_t virtual_device_index);

/**
 * find VOD mapping entry which is corresponding to an item of
 * "oic.r.vodlist:vods"
 *
 * The entry is found by the storage id of the item (an item stored by a
 * previous version without a storage id is found by the device id of an added
 * VOD). The VOD of the returned entry may not be added (is_vod_added is false),
 * e.g. an owned VOD that is not online after a restart.
 *
 * @param vod an item of "oic.r.vodlist:vods"
 *
 * @return
 *    - a pointer to the oc_virtual_device_t upon success
 *    - NULL if no virtual device was found corresponding to the `vod`
 */
OC_API
oc_virtual_device_t *oc_bridge_get_vod_mapping_info2(const oc_vods_t *vod);

/**
 * @brief return entry of "oic.r.vodlist:vods" list
 * @param di Device id of the VOD to be returned
 * @return VOD entry (oc_vods_t)
 */
OC_API
oc_vods_t *oc_bridge_get_vod(oc_uuid_t di);

/**
 * @brief return the vods list of the bridge (the owned VODs)
 *
 * @return head of the list
 */
OC_API
oc_vods_t *oc_bridge_get_vod_list(void);

/**
 * @brief Print out the information of all devices
 */
OC_API
void oc_bridge_print_device_list(void);

#ifdef __cplusplus
}
#endif
#endif // OC_BRIDGE_H
