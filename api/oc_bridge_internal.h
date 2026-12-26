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

#include "oc_uuid.h"

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Name of the store with the vods list of the bridge */
#define OC_BRIDGE_VODLIST_STORE_NAME "vodlist"

/**
 * @brief Free the runtime data of the bridge (the vods list and the VOD
 * mapping list). The stored data are not changed.
 *
 * Invoked by oc_main_shutdown.
 */
void oc_bridge_shutdown(void);

/**
 * @brief Release the index reserved for a VOD before another device is added
 * at the index.
 *
 * A device that is not a VOD (e.g. after the configuration of the application
 * changed) must not take over the stored data (ownership, credentials, ACLs)
 * of the VOD. The stored data of the VOD at the index are cleared, the VOD is
 * removed from the list of VODs and its mapping is removed, the VOD gets a new
 * index when it is added again.
 *
 * @param device_index index of the device to be added
 * @return true the index can be used
 * @return false the stored data of the VOD cannot be cleared
 */
bool oc_bridge_release_reserved_index(size_t device_index);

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
