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

#ifdef OC_SECURITY

#include "api/oc_core_res_internal.h"
#include "oc_acl_internal.h"
#include "oc_ael_internal.h"
#include "oc_api.h"
#include "oc_core_res.h"
#include "oc_cred_internal.h"
#include "oc_csr_internal.h"
#include "oc_csr.h"
#include "oc_doxm_internal.h"
#include "oc_pstat_internal.h"
#include "oc_ri.h"
#include "oc_roles_internal.h"
#include "oc_sdi_internal.h"
#include "oc_sp_internal.h"
#include "oc_svr_internal.h"
#include "oc_tls_internal.h"
#include "port/oc_log_internal.h"

static void
svr_create_device_resources(size_t device)
{
  oc_sec_doxm_create_resource(device);
  oc_sec_pstat_create_resource(device);
  oc_sec_acl_create_resource(device);
  oc_sec_cred_create_resource(device);
  oc_core_populate_resource(
    OCF_SEC_AEL, device, "/oic/sec/ael", OC_IF_RW | OC_IF_BASELINE, OC_IF_RW,
    OC_DISCOVERABLE | OC_SECURE, get_ael, 0, post_ael, 0, 1, "oic.r.ael");

  oc_sec_sp_create_resource(device);
  oc_sec_sdi_create_resource(device);
#ifdef OC_PKI
  oc_sec_csr_create_resource(device);
  oc_sec_roles_create_resource(device);
#endif /* OC_PKI */
}

void
oc_sec_svr_create(void)
{
  oc_sec_doxm_init();
  oc_sec_pstat_init();
  oc_sec_acl_init();
  oc_sec_cred_init();
  oc_sec_ael_init();
  oc_sec_sp_init();
  oc_sec_sdi_init();

  for (size_t i = 0; i < oc_core_get_num_devices(); i++) {
    svr_create_device_resources(i);
  }
}

#ifdef OC_HAS_FEATURE_DEVICE_ADD

void
oc_sec_svr_init_new_device(size_t device_index)
{
  oc_sec_doxm_init_at_index(device_index);
  oc_sec_pstat_init_at_index(device_index);
  oc_sec_acl_init_at_index(device_index);
  oc_sec_cred_init_at_index(device_index);
  oc_sec_ael_init_at_index(device_index);
  oc_sec_sp_init_at_index(device_index);
  oc_sec_sdi_init_at_index(device_index);
}

void
oc_sec_svr_create_new_device(size_t device_index)
{
  oc_sec_svr_init_new_device(device_index);
  svr_create_device_resources(device_index);
}

static bool
svr_tls_peer_of_device(const oc_tls_peer_t *peer, void *user_data)
{
  return peer->endpoint.device == *(const size_t *)user_data;
}

void
oc_sec_svr_deinit_device(size_t device_index)
{
  // the device is removed: closing its onboarding connection must not reset it
  // (the reset would change the stored data of the device)
  oc_tls_close_peers_v1(svr_tls_peer_of_device, &device_index, true);
#ifdef OC_PKI
  oc_sec_free_roles_for_device(device_index);
#endif /* OC_PKI */
  oc_sec_sdi_deinit_at_index(device_index);
  oc_sec_sp_deinit_at_index(device_index);
  oc_sec_ael_deinit_at_index(device_index);
  oc_sec_cred_deinit_at_index(device_index);
  oc_sec_acl_deinit_at_index(device_index);
  oc_sec_pstat_deinit_at_index(device_index);
  oc_sec_doxm_deinit_at_index(device_index);
}

#endif /* OC_HAS_FEATURE_DEVICE_ADD */

void
oc_sec_svr_free(void)
{
  oc_sec_sdi_free();
  oc_sec_sp_free();
  oc_sec_ael_free();
  oc_sec_cred_deinit();
  oc_sec_acl_free();
  oc_sec_pstat_free();
  oc_sec_doxm_free();
}

#endif /* OC_SECURITY */
