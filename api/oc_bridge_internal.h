/******************************************************************
 *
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

#ifndef OC_BRIDGE_INTERNAL_H
#define OC_BRIDGE_INTERNAL_H

#include "util/oc_features.h"

#ifdef OC_HAS_FEATURE_BRIDGE

#include "oc_bridge.h"
#include "oc_uuid.h"

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Name of the store with the vods list of the bridge */
#define OC_BRIDGE_VODLIST_STORE_NAME "vodlist"

/**
 * @brief Free the runtime data of the bridge (the vods list). The stored data
 * are not changed.
 *
 * The VOD mapping list is kept, the storage tags of the bridge and the VODs
 * depend on it until oc_bridge_free_storage_map is invoked.
 *
 * Invoked by oc_main_shutdown.
 */
void oc_bridge_shutdown(void);

/**
 * @brief Free the VOD mapping list. Afterwards the data of all devices are
 * stored with the index-based tags.
 *
 * Invoked by oc_main_shutdown after the devices in RFOTM are reset, so the
 * reset data of the bridge and the VODs are written to their own tags.
 */
void oc_bridge_free_storage_map(void);

#ifdef OC_TEST
/**
 * @brief Invoke the handler of the ownership changes of the bridge.
 */
void oc_bridge_owned_changed(const oc_uuid_t *device_uuid, size_t device_index,
                             bool owned);
#endif /* OC_TEST */

#ifdef __cplusplus
}
#endif

#endif /* OC_HAS_FEATURE_BRIDGE */

#endif /* OC_BRIDGE_INTERNAL_H */
