/****************************************************************************
 *
 * Copyright (c) 2019 Intel Corporation
 * Copyright 2019 Jozef Kralik All Rights Reserved.
 * Copyright 2018 Samsung Electronics All Rights Reserved.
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

#include "oc_config.h"

#ifdef OC_CLOUD

#include "oc_cloud_access.h"
#include "oc_cloud_access_internal.h"
#include "oc_cloud_internal.h"
#include "oc_cloud_log_internal.h"
#include "oc_core_res.h"

#ifdef OC_SECURITY
#include "security/oc_pstat_internal.h"
#include "security/oc_tls_internal.h"
#endif /* OC_SECURITY */

/** Account URI.*/
#ifdef OC_SPEC_VER_OIC
#define OC_RSRVD_ACCOUNT_URI "/oic/account"
#else
#define OC_RSRVD_ACCOUNT_URI "/oic/sec/account"
#endif

/** Account session URI.*/
#ifdef OC_SPEC_VER_OIC
#define OC_RSRVD_ACCOUNT_SESSION_URI "/oic/account/session"
#else
#define OC_RSRVD_ACCOUNT_SESSION_URI "/oic/sec/session"
#endif

/** Account token refresh URI.*/
#ifdef OC_SPEC_VER_OIC
#define OC_RSRVD_ACCOUNT_TOKEN_REFRESH_URI "/oic/account/tokenrefresh"
#else
#define OC_RSRVD_ACCOUNT_TOKEN_REFRESH_URI "/oic/sec/tokenrefresh"
#endif

/** To represent grant type with refresh token. */
#define OC_RSRVD_GRANT_TYPE_REFRESH_TOKEN "refresh_token"

#ifdef OC_SECURITY

static bool
cloud_tls_peer_connected(const oc_tls_peer_t *peer)
{
  return (peer->role == MBEDTLS_SSL_IS_CLIENT &&
          peer->ssl_ctx.state == MBEDTLS_SSL_HANDSHAKE_OVER);
}

#if defined(OC_PKI) && defined(OC_CLIENT)
/* Checks that the UUID of the peer (from the Common Name of its certificate)
 * is the cloud server id ("sid") of the device; true if the server id is not
 * set. In the handshake a failure is logged as an error, otherwise (when an
 * established connection is checked) quietly. */
static bool
cloud_peer_has_server_id(const oc_tls_peer_t *peer, bool handshake)
{
  const oc_cloud_context_t *ctx = oc_cloud_get_context(peer->endpoint.device);
  if (ctx == NULL) {
    return true;
  }
  // oc_tls_verify_cloud_certificate sets the wildcard UUID if the Common Name
  // has no UUID; a wildcard server id identifies no cloud
  oc_uuid_t wildcard = { .id = { '*' } };
  const oc_uuid_t *sid = oc_cloud_get_server_id(ctx);
  if (sid == NULL || oc_uuid_is_empty(*sid) ||
      oc_uuid_is_equal(*sid, wildcard)) {
    if (handshake) {
      OC_CLOUD_WRN("cloud server id is not set, the UUID of the cloud "
                   "certificate is not checked");
    }
    return true;
  }
  if (oc_uuid_is_equal(*sid, peer->uuid)) {
    return true;
  }
  if (!handshake) {
    OC_CLOUD_DBG("cloud server id has changed, the connection is not reused");
    return false;
  }
  if (oc_uuid_is_equal(peer->uuid, wildcard)) {
    OC_CLOUD_ERR("the Common Name of the cloud certificate has no UUID");
    return false;
  }
  char sid_str[OC_UUID_LEN] = { 0 };
  oc_uuid_to_str(sid, sid_str, OC_ARRAY_SIZE(sid_str));
  OC_CLOUD_ERR("UUID in the cloud certificate does not match the cloud "
               "server id(%s)",
               sid_str);
  return false;
}

int
oc_cloud_verify_certificate(oc_tls_peer_t *peer, const mbedtls_x509_crt *crt,
                            int depth, uint32_t *flags)
{
  int ret = oc_tls_verify_cloud_certificate(peer, crt, depth, flags);
  if (ret != 0 || depth != 0) {
    return ret;
  }
  return cloud_peer_has_server_id(peer, true) ? 0 : -1;
}
#endif /* OC_PKI && OC_CLIENT */

bool
oc_cloud_tls_peer_usable(const oc_tls_peer_t *peer)
{
  if (!cloud_tls_peer_connected(peer)) {
    return false;
  }
#if defined(OC_PKI) && defined(OC_CLIENT)
  return cloud_peer_has_server_id(peer, false);
#else  /* !OC_PKI || !OC_CLIENT */
  return true;
#endif /* OC_PKI && OC_CLIENT */
}

static bool
cloud_tls_add_peer(const oc_endpoint_t *endpoint, int selected_identity_cred_id)
{
  const oc_tls_peer_t *peer = oc_tls_get_peer(endpoint);
  if (peer != NULL) {
    if (oc_cloud_tls_peer_usable(peer)) {
      return true;
    }
    OC_CLOUD_DBG("cloud need to initialized from the device");
    oc_tls_close_connection(endpoint);
    // TODO: might need to wait for closing of TLS connection before adding a
    // new peer
  }
  if (oc_tls_get_peer(endpoint) != NULL) {
    return true;
  }
  // the selection is reset when the peer is created
  oc_tls_select_cloud_ciphersuite();
  oc_tls_select_identity_cert_chain(selected_identity_cred_id);
  oc_tls_new_peer_params_t params = {
    .endpoint = endpoint,
    .role = MBEDTLS_SSL_IS_CLIENT,
  };
#ifdef OC_PKI
#ifdef OC_CLIENT
  params.verify_certificate = oc_cloud_verify_certificate;
#else  /* !OC_CLIENT */
  oc_tls_pki_verification_params_t pki_params =
    oc_tls_peer_pki_default_verification_params();
  params.user_data = pki_params.user_data;
  params.verify_certificate = pki_params.verify_certificate;
#endif /* OC_CLIENT */
#endif /* OC_PKI */
  return oc_tls_add_new_peer(params) != NULL;
}

#endif /* OC_SECURITY */

/* Internal APIs for accessing the OCF Cloud */
bool
oc_cloud_access_register(oc_cloud_access_conf_t conf, const char *auth_provider,
                         const char *auth_code, const char *uid,
                         const char *access_token)
{
  if (conf.endpoint == NULL || conf.handler == NULL ||
      ((auth_provider == NULL || auth_code == NULL) && access_token == NULL)) {
    OC_CLOUD_ERR("Error of input parameters");
    return false;
  }

#ifdef OC_SECURITY
  const oc_sec_pstat_t *pstat = oc_sec_get_pstat(conf.device);
  if (pstat->s != OC_DOS_RFNOP) {
    return false;
  }
#endif /* OC_SECURITY */

#ifdef OC_SECURITY
  if (!cloud_tls_add_peer(conf.endpoint, conf.selected_identity_cred_id)) {
    OC_CLOUD_ERR("cannot connect to cloud");
    return false;
  }
#endif /* OC_SECURITY */

  if (!oc_init_post(OC_RSRVD_ACCOUNT_URI, conf.endpoint, NULL, conf.handler,
                    LOW_QOS, conf.user_data)) {
    OC_CLOUD_ERR("Could not init POST request for sign up");
    return false;
  }

  char uuid[OC_UUID_LEN] = { 0 };
  oc_uuid_to_str(oc_core_get_device_id(conf.device), uuid, OC_UUID_LEN);

  oc_rep_start_root_object();
  oc_rep_set_text_string(root, di, uuid);
  if (auth_provider != NULL) {
    oc_rep_set_text_string(root, authprovider, auth_provider);
  }
  if (auth_code != NULL) {
    oc_rep_set_text_string(root, accesstoken, auth_code);
  } else {
    if (uid != NULL) {
      oc_rep_set_text_string(root, uid, uid);
    }
    oc_rep_set_text_string(root, accesstoken, access_token);
  }
  oc_rep_set_text_string(root, devicetype, "device");
  oc_rep_end_root_object();

  if (conf.timeout > 0) {
    return oc_do_post_with_timeout(conf.timeout);
  }
  return oc_do_post();
}

void
cloud_access_deregister_query(const char *uid, const char *access_token,
                              size_t device, oc_string_t *query)
{
  assert(uid != NULL);
  assert(query != NULL);
  oc_string_t q_uid;
  oc_concat_strings(&q_uid, "uid=", uid);

  char uuid[OC_UUID_LEN] = { 0 };
  oc_uuid_to_str(oc_core_get_device_id(device), uuid, sizeof(uuid));
  oc_string_t q_di;
  oc_concat_strings(&q_di, "&di=", uuid);
  oc_string_t q_uid_di;
  oc_concat_strings(&q_uid_di, oc_string(q_uid), oc_string(q_di));
  oc_free_string(&q_uid);
  oc_free_string(&q_di);

  if (access_token != NULL) {
    oc_string_t q_at;
    oc_concat_strings(&q_at, "&accesstoken=", access_token);
    oc_concat_strings(query, oc_string(q_uid_di), oc_string(q_at));
    oc_free_string(&q_at);
  } else {
    oc_new_string(query, oc_string(q_uid_di), oc_string_len(q_uid_di));
  }

  oc_free_string(&q_uid_di);
}

bool
oc_cloud_access_deregister(oc_cloud_access_conf_t conf, const char *uid,
                           const char *access_token)
{
  if (conf.endpoint == NULL || conf.handler == NULL) {
    OC_CLOUD_ERR("Error of input parameters");
    return false;
  }

#ifdef OC_SECURITY
  if (!cloud_tls_add_peer(conf.endpoint, conf.selected_identity_cred_id)) {
    OC_CLOUD_ERR("cannot connect to cloud");
    return false;
  }
#endif /* OC_SECURITY */

  oc_string_t query;
  cloud_access_deregister_query(uid, access_token, conf.device, &query);

  bool s;
  if (conf.timeout > 0) {
    s = oc_do_delete_with_timeout(OC_RSRVD_ACCOUNT_URI, conf.endpoint,
                                  oc_string(query), conf.timeout, conf.handler,
                                  HIGH_QOS, conf.user_data);
  } else {
    s = oc_do_delete(OC_RSRVD_ACCOUNT_URI, conf.endpoint, oc_string(query),
                     conf.handler, HIGH_QOS, conf.user_data);
  }
  oc_free_string(&query);
  return s;
}

static bool
cloud_access_login_out(oc_cloud_access_conf_t conf, const char *uid,
                       const char *access_token, bool is_sign_in)
{
  if (conf.endpoint == NULL || conf.handler == NULL || uid == NULL ||
      access_token == NULL) {
    OC_CLOUD_ERR("Error of input parameters");
    return false;
  }

#ifdef OC_SECURITY
  const oc_sec_pstat_t *pstat = oc_sec_get_pstat(conf.device);
  if (pstat->s != OC_DOS_RFNOP) {
    return false;
  }
#endif /* OC_SECURITY */

#ifdef OC_SECURITY
  if (!cloud_tls_add_peer(conf.endpoint, conf.selected_identity_cred_id)) {
    OC_CLOUD_ERR("cannot connect to cloud");
    return false;
  }
#endif /* OC_SECURITY */

  if (!oc_init_post(OC_RSRVD_ACCOUNT_SESSION_URI, conf.endpoint, NULL,
                    conf.handler, LOW_QOS, conf.user_data)) {
    OC_CLOUD_ERR("Could not init POST request for sign in/out");
    return false;
  }
  char di[OC_UUID_LEN] = { 0 };
  oc_uuid_to_str(oc_core_get_device_id(conf.device), di, OC_UUID_LEN);

  oc_rep_start_root_object();
  oc_rep_set_text_string(root, uid, uid);
  oc_rep_set_text_string(root, di, di);
  oc_rep_set_text_string(root, accesstoken, access_token);
  oc_rep_set_boolean(root, login, is_sign_in);
  oc_rep_end_root_object();

  if (conf.timeout > 0) {
    return oc_do_post_with_timeout(conf.timeout);
  }
  return oc_do_post();
}

bool
oc_cloud_access_login(oc_cloud_access_conf_t conf, const char *uid,
                      const char *access_token)
{
  return cloud_access_login_out(conf, uid, access_token, /*is_sign_in*/ true);
}

bool
oc_cloud_access_logout(oc_cloud_access_conf_t conf, const char *uid,
                       const char *access_token)
{
  return cloud_access_login_out(conf, uid, access_token, /*is_sign_in*/ false);
}

bool
oc_cloud_access_refresh_access_token(oc_cloud_access_conf_t conf,
                                     const char *auth_provider, const char *uid,
                                     const char *refresh_token)
{
  if (conf.endpoint == NULL || conf.handler == NULL || uid == NULL ||
      refresh_token == NULL) {
    OC_CLOUD_ERR("Error of input parameters");
    return false;
  }

#ifdef OC_SECURITY
  const oc_sec_pstat_t *pstat = oc_sec_get_pstat(conf.device);
  if (pstat->s != OC_DOS_RFNOP) {
    return false;
  }
#endif /* OC_SECURITY */

#ifdef OC_SECURITY
  if (!cloud_tls_add_peer(conf.endpoint, conf.selected_identity_cred_id)) {
    OC_CLOUD_ERR("cannot connect to cloud");
    return false;
  }
#endif /* OC_SECURITY */

  if (!oc_init_post(OC_RSRVD_ACCOUNT_TOKEN_REFRESH_URI, conf.endpoint, NULL,
                    conf.handler, LOW_QOS, conf.user_data)) {
    OC_CLOUD_ERR("Could not init POST request for refresh access token");
    return false;
  }
  char uuid[OC_UUID_LEN] = { 0 };
  oc_uuid_to_str(oc_core_get_device_id(conf.device), uuid, OC_UUID_LEN);

  oc_rep_start_root_object();
  oc_rep_set_text_string(root, uid, uid);
  oc_rep_set_text_string(root, di, uuid);
  if (auth_provider != NULL) {
    oc_rep_set_text_string(root, authprovider, auth_provider);
  }
  oc_rep_set_text_string(root, granttype, OC_RSRVD_GRANT_TYPE_REFRESH_TOKEN);
  oc_rep_set_text_string(root, refreshtoken, refresh_token);
  oc_rep_end_root_object();

  if (conf.timeout > 0) {
    return oc_do_post_with_timeout(conf.timeout);
  }
  return oc_do_post();
}

#endif /* OC_CLOUD */
