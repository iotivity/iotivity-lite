/****************************************************************************
 *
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

#ifndef TCP_ADAPTER_H
#define TCP_ADAPTER_H

#include "ipcontext.h"
#include "port/oc_clock.h"
#include "port/oc_connectivity.h"
#include <sys/select.h>

#ifdef __cplusplus
extern "C" {
#endif

int oc_tcp_connectivity_init(ip_context_t *dev);

void oc_tcp_connectivity_shutdown(ip_context_t *dev);

int oc_tcp_send_buffer(ip_context_t *dev, oc_message_t *message,
                       const struct sockaddr_storage *receiver);

void oc_tcp_add_socks_to_fd_set(ip_context_t *dev);

void oc_tcp_add_controlflow_socks_to_rfd_set(fd_set *rfd_set,
                                             const ip_context_t *dev);

/**
 * @brief Receive the available data of a TCP socket without blocking.
 *
 * @param dev the device context
 * @param fds the ready sockets
 * @param message the buffer for a new message (*message can be NULL, then only
 * a partially received message continues); a received message is returned in
 * *message
 */
adapter_receive_state_t oc_tcp_receive_message(ip_context_t *dev, fd_set *fds,
                                               oc_message_t **message);

/**
 * @brief Close the sessions of the device that did not receive a started
 * message in time.
 *
 * @return time until the next check, 0 if no session is receiving a message
 */
oc_clock_time_t oc_tcp_check_receive_timeouts(ip_context_t *dev,
                                              oc_clock_time_t now);

bool oc_tcp_end_session(ip_context_t *dev, const oc_endpoint_t *endpoint,
                        bool notify_session_end,
                        oc_endpoint_t *session_endpoint);

#ifdef __cplusplus
}
#endif

#endif /* TCP_ADAPTER_H */
