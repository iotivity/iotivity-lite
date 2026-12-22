/****************************************************************************
 *
 * Copyright (c) 2016-2019 Intel Corporation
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

#ifndef OC_SVR_INTERNAL_H
#define OC_SVR_INTERNAL_H

#include "util/oc_features.h"

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Initialize secure vertical resources.
 */
void oc_sec_svr_create(void);

#ifdef OC_HAS_FEATURE_DEVICE_ADD

/**
 * @brief Allocate (for the last device) or reset (for a removed device) the
 * security data of a device added by oc_core_add_new_device_at_index. No
 * resources are created.
 *
 * @param device_index index of the device
 */
void oc_sec_svr_init_new_device(size_t device_index);

/**
 * @brief Initialize the security data (see oc_sec_svr_init_new_device) and
 * create the security resources of a device added by
 * oc_core_add_new_device_at_index.
 *
 * @param device_index index of the device
 */
void oc_sec_svr_create_new_device(size_t device_index);

/**
 * @brief Close the (D)TLS sessions and free the security data of a device
 * removed by oc_core_remove_device_at_index. The stored data of the device
 * are not changed.
 *
 * @param device_index index of the device
 */
void oc_sec_svr_deinit_device(size_t device_index);

#endif /* OC_HAS_FEATURE_DEVICE_ADD */

/**
 * @brief Deinitialize secure vertical resources;
 */
void oc_sec_svr_free(void);

#ifdef __cplusplus
}
#endif

#endif /* OC_SVR_INTERNAL_H */
