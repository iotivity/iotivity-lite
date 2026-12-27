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

#ifndef OC_VOD_MAP_INTERNAL_H
#define OC_VOD_MAP_INTERNAL_H

#include "util/oc_features.h"

#ifdef OC_HAS_FEATURE_BRIDGE

#include "oc_bridge.h"
#include "util/oc_compiler.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Name of the store with the VOD mapping list */
#define OC_VOD_MAP_STORE_NAME "vod_map"

/** Name of the store with the copy of the VOD mapping list (it is stored
 * before the list, so an interrupted storing of the list does not lose it) */
#define OC_VOD_MAP_COPY_STORE_NAME "vod_map_copy"

/**
 * The VOD mapping list maps the identifiers of the bridged (non-OCF) devices
 * to the indexes of the virtual OCF devices (VODs) that represent them.
 *
 * The stored data of a device (security resources, ...) are keyed by the
 * index of the device, so a bridged device must always get the same index.
 * The list is stored (keyed by the index of the bridge device):
 * {
 *   "vods": [
 *     { "vod_id": <byte string>, "econame": "Zigbee", "index": 1, "sid": 1 },
 *     ...
 *   ],
 *   "nextsid": 2,
 *   "gen": 3
 * }
 *
 * "gen" is the generation of the stored list, it is increased by every storing
 * (the copy of the list carries it too).
 */

/**
 * @brief Initialize the VOD mapping list and load it from the storage.
 *
 * A copy of the list newer than the stored list (or a copy with a stored list
 * that cannot be parsed) commits a change whose storing of the list was
 * interrupted or failed: it is loaded and stored as the list. A copy that is
 * corrupt (its storing was interrupted) or older than the stored list is
 * erased. A copy or list that cannot be read now (a read error or an
 * allocation failure) makes the initialization fail, nothing is erased.
 *
 * An entry stored with the index of the bridge device (the bridge device moved
 * to the index) keeps its storage id and so its stored data, it gets a new
 * index.
 *
 * A stored list that exists but cannot be read or parsed (or an entry that
 * cannot be allocated) is not handled as an empty list: the stored identities
 * of the VODs would be lost.
 *
 * @param bridge_device index of the bridge device
 * @return true on success
 * @return false the stored list was not loaded completely or it cannot be
 * stored
 */
bool oc_vod_map_init(size_t bridge_device);

/** @brief Free the VOD mapping list (the storage is not changed) */
void oc_vod_map_free(void);

/** @brief Remove all VOD mapping entries and store the empty list */
void oc_vod_map_reset(void);

/**
 * @brief Find the index of the VOD of a bridged device.
 *
 * @param vod_id identifier of the bridged device (cannot be NULL)
 * @param vod_id_size size of vod_id
 * @param econame ecosystem name of the bridged device (cannot be NULL)
 * @return index of the VOD
 * @return 0 if not found
 */
size_t oc_vod_map_get_vod_index(const uint8_t *vod_id, size_t vod_id_size,
                                const char *econame) OC_NONNULL();

/**
 * @brief The storage id of the next new VOD mapping entry (the stored data of
 * a new VOD can be cleared before its entry is stored).
 *
 * @return the storage id
 * @return 0 no storage id is free
 */
uint32_t oc_vod_map_next_storage_id(void);

/**
 * @brief Add a VOD mapping entry for a bridged device and store the list.
 *
 * If the bridged device has an entry, its index is returned. Otherwise the
 * lowest index that is used neither by a device nor by another entry is
 * assigned to the bridged device.
 *
 * @param vod_id identifier of the bridged device (cannot be NULL)
 * @param vod_id_size size of vod_id (must be > 0)
 * @param econame ecosystem name of the bridged device (cannot be NULL)
 * @return index of the VOD
 * @return 0 on failure (a new entry that cannot be stored is not added)
 */
size_t oc_vod_map_add_mapping_entry(const uint8_t *vod_id, size_t vod_id_size,
                                    const char *econame) OC_NONNULL();

/**
 * @brief Remove the VOD mapping entry of the VOD and store the list.
 *
 * @param device_index index of the VOD
 * @return true the entry is removed (or there is no entry for the index)
 * @return false the list cannot be stored, the entry is kept
 */
bool oc_vod_map_remove_mapping_entry(size_t device_index);

/**
 * @brief The index is not assigned to a new VOD until the stack is restarted
 * (oc_vod_map_free), e.g. because the application can still have work in
 * progress for the deleted VOD at the index.
 *
 * @param index index of a deleted VOD
 * @return true on success
 * @return false the index cannot be retired (allocation failure)
 */
bool oc_vod_map_retire_index(size_t index);

/**
 * @brief Assign a new free index to the VOD at the index (e.g. when the index
 * is used by another device), the VOD keeps its storage id and so its stored
 * data.
 *
 * @param device_index current index of the VOD
 * @return the new index of the VOD
 * @return 0 on failure (no entry for the index or the list cannot be stored)
 */
size_t oc_vod_map_reassign_index(size_t device_index);

/**
 * @brief Free the mapping list and forget the bridge device.
 */
void oc_vod_map_shutdown(void);

/**
 * @brief Write the suffix of the storage tags of the device, if the device is
 * the bridge device ("_b") or an added VOD ("_v<storage id>"), so their stored
 * data are not bound to their indexes and are not mixed with the stored data of
 * other devices.
 *
 * @param device index of the device
 * @param buffer output buffer
 * @param buffer_size size of the buffer
 * @return > 0 length of the suffix
 * @return 0 the device is not the bridge device or a VOD (the index is used)
 * @return < 0 on error
 */
int oc_vod_map_storage_suffix(size_t device, char *buffer, size_t buffer_size);

/**
 * @brief Get the VOD mapping entry of the VOD.
 *
 * @param device_index index of the VOD
 * @return the entry
 * @return NULL if not found
 */
oc_virtual_device_t *oc_vod_map_get_mapping_entry(size_t device_index);

/**
 * @brief Get the VOD mapping entry with the storage id.
 *
 * @param sid storage id of the VOD (0 never matches)
 * @return the entry (the VOD of the entry may not be added)
 * @return NULL if not found
 */
oc_virtual_device_t *oc_vod_map_get_mapping_entry_by_sid(uint32_t sid);

/**
 * @brief Store the VOD mapping list if a previous storing of the list failed
 * (the copy of the list is then the only complete stored list).
 *
 * @return true if the list is stored or no storing is pending
 * @return false if the storing failed
 */
bool oc_vod_map_store_pending(void);

/** @brief Get the head of the VOD mapping list */
oc_virtual_device_t *oc_vod_map_get_mapping_list(void);

#ifdef __cplusplus
}
#endif

#endif /* OC_HAS_FEATURE_BRIDGE */

#endif /* OC_VOD_MAP_INTERNAL_H */
