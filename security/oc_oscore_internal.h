/****************************************************************************
 *
 * Copyright (c) 2020 Intel Corporation
 *
 * Licensed under the Apache License, Version 2.0 (the "License"),
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 ******************************************************************/

#ifndef OC_OSCORE_INTERNAL_H
#define OC_OSCORE_INTERNAL_H

#include "port/oc_connectivity.h"
#include "security/oc_cred_internal.h"
#include "util/oc_list.h"
#include "util/oc_process.h"

#ifdef __cplusplus
extern "C" {
#endif

OC_PROCESS_NAME(oc_oscore_handler);

/** @brief Cancel the scheduled dump of the credentials of the device. */
void oc_oscore_cancel_dump_cred(size_t device);

#ifdef __cplusplus
}
#endif

#endif /* OC_OSCORE_INTERNAL_H */
