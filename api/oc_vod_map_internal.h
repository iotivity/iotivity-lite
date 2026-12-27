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

/** Name of the store with the VOD mapping list before a migration of the
 * entries stored by a previous version (it exists only while the migration is
 * not finished) */
#define OC_VOD_MAP_MIGRATION_STORE_NAME "vod_map_mig"

/**
 * The VOD mapping list maps the identifiers of the bridged (non-OCF) devices
 * to the indexes of the virtual OCF devices (VODs) that represent them.
 *
 * The stored data of a device (security resources, ...) are keyed by the
 * index of the device, so a bridged device must always get the same index.
 * The list is stored (keyed by the index of the bridge device):
 * {
 *   "vods": [
 *     { "vod_id": <byte string>, "econame": "Zigbee", "index": 1 },
 *     ...
 *   ]
 * }
 */

/**
 * @brief Initialize the VOD mapping list and load it from the storage.
 *
 * An entry stored with the index of the bridge device (the bridge device moved
 * to the index) keeps its storage id, it gets a new index by
 * oc_vod_map_migrate_legacy_entries.
 *
 * If the list stored before an unfinished migration exists (the storing of the
 * migrated list was interrupted), it is loaded instead of the stored list, so
 * the migration is repeated. If that list cannot be read or parsed (its
 * storing was interrupted), the stored list is loaded and the list before the
 * migration is erased by oc_vod_map_migrate_legacy_entries. If the stored list
 * is missing (or empty), the list before the migration is the only complete
 * list: it is kept and oc_vod_map_migrate_legacy_entries fails.
 *
 * A stored list that exists but cannot be read or parsed is not handled as an
 * empty list: oc_vod_map_migrate_legacy_entries fails.
 *
 * @param bridge_device index of the bridge device
 */
void oc_vod_map_init(size_t bridge_device);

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
 * @return 0 on failure (no entry for the index, the stored data of the VOD are
 * not migrated from the index yet or the list cannot be stored)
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

typedef enum {
  OC_VOD_MAP_MIGRATE_COPY,     ///< copy the stored data to the storage id
  OC_VOD_MAP_MIGRATE_COMMIT,   ///< the list is stored, erase the data at index
  OC_VOD_MAP_MIGRATE_ROLLBACK, ///< the list is not stored, erase the copies
} oc_vod_map_migrate_step_t;

typedef bool (*oc_vod_map_migrate_fn_t)(const oc_virtual_device_t *vod,
                                        oc_vod_map_migrate_step_t step);

/**
 * @brief Assign storage ids to the entries stored by a previous version
 * (without a storage id) and store the list.
 *
 * The list is stored before the migration (OC_VOD_MAP_MIGRATION_STORE_NAME),
 * it is erased after the migrated list is stored and before the data at the
 * indexes are erased.
 *
 * For each such entry the stored data are copied to its storage id first
 * (OC_VOD_MAP_MIGRATE_COPY). An entry whose data cannot be copied keeps no
 * storage id (its data stay at its index) and it is migrated at the next
 * start. Then the list is stored: on success the data at the indexes are
 * erased (OC_VOD_MAP_MIGRATE_COMMIT, repeated at the next start until it
 * succeeds), otherwise the copies are erased (OC_VOD_MAP_MIGRATE_ROLLBACK) and
 * the entries keep no storage id. At last an entry at the index of the bridge
 * device gets a new index.
 *
 * The migration fails without any change if a valid stored entry, an entry
 * stored by a previous version or the stored list was not loaded (e.g. it
 * cannot be allocated, read or parsed): the data would stay at the indexes
 * and the stored list would be replaced.
 *
 * The list stored after the data at the indexes are erased (and every later
 * change of the list) is stored as the list before the migration first, so an
 * interrupted storing does not lose the list (the data at the indexes cannot be
 * migrated again). The migration fails if the list is not stored.
 *
 * @param migrate moves the stored data of a VOD (can be NULL)
 * @return true on success
 * @return false the data of some entries are still stored at their indexes
 * (the migration is repeated at the next start)
 */
bool oc_vod_map_migrate_legacy_entries(oc_vod_map_migrate_fn_t migrate);

#ifdef OC_TEST
/** @brief Simulate a stored entry that cannot be allocated at the load. */
void oc_vod_map_set_load_incomplete(void);
#endif /* OC_TEST */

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
