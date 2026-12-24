/****************************************************************************
 *
 * Copyright (c) 2023 plgd.dev s.r.o.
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

#ifndef PORT_COMMON_OC_TCP_SOCKET_H
#define PORT_COMMON_OC_TCP_SOCKET_H

#ifdef OC_TCP

#include "oc_endpoint.h"
#include "port/oc_clock.h"
#include "port/oc_connectivity.h"
#include "util/oc_features.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <WinSock2.h>
#else /* !_WIN32 */
#include <sys/socket.h>
#endif /* _WIN32 */

#ifdef __cplusplus
extern "C" {
#endif

#ifdef _WIN32
#define OC_SOCKET_T SOCKET
#define OC_CLOSE_SOCKET closesocket
#define OC_INVALID_SOCKET (INVALID_SOCKET)
#else /* !_WIN32 */
#define OC_SOCKET_T int
#define OC_CLOSE_SOCKET close
#define OC_INVALID_SOCKET (-1)
#endif /* _WIN32 */

typedef struct
{
  OC_SOCKET_T fd;
  int state;
} oc_tcp_socket_t;

/**
 * @brief Initialize a non-blocking TCP socket and attempt to connect to the
 * given endpoint.
 *
 * @param endpoint endpoint of the socket
 * @param receiver receiver of the socket (if NULL, the address from the
 * endpoint will be used)
 * @return oc_tcp_socket_t value with -1 in state on error
 * @return oc_tcp_socket_t with a valid file descriptor and in
 * OC_TCP_SOCKET_STATE_CONNECTED or OC_TCP_SOCKET_STATE_CONNECTING state on
 * success
 */
oc_tcp_socket_t oc_tcp_socket_connect(const oc_endpoint_t *endpoint,
                                      const struct sockaddr_storage *receiver)
  OC_NONNULL(1);

#ifndef OC_TCP_RECEIVE_TIMEOUT
/// timeout in seconds of receiving a started TCP message
#define OC_TCP_RECEIVE_TIMEOUT (10)
#endif /* OC_TCP_RECEIVE_TIMEOUT */

#ifndef OC_TCP_SEND_TIMEOUT
/// timeout in seconds of sending a TCP message
#define OC_TCP_SEND_TIMEOUT (10)
#endif /* OC_TCP_SEND_TIMEOUT */

/** @brief State of the message received from a TCP socket. */
typedef struct
{
  oc_message_t *message; ///< partially received message, NULL if none
  size_t total_length;   ///< length of the message, 0 until the header is read
  oc_clock_time_t start; ///< monotonic time of the start of the receive
} oc_tcp_receive_t;

typedef enum {
  OC_TCP_RECEIVE_COMPLETE = 0, ///< a message was received
  OC_TCP_RECEIVE_WAIT,         ///< the message is not complete, wait for data
  OC_TCP_RECEIVE_CLOSED,       ///< the peer closed the connection
  OC_TCP_RECEIVE_ERROR,        ///< a receive error or an invalid message
} oc_tcp_receive_status_t;

/**
 * @brief Receive the available data of a TCP socket without blocking.
 *
 * The header of a message is read exactly, so the data of the next message are
 * not consumed. A partially received message is kept in the receive state until
 * it is received completely.
 *
 * @param sock the socket of the session
 * @param endpoint the endpoint of the session
 * @param receive the receive state of the session
 * @param message the buffer to start a new message (*message can be NULL, then
 * only a started message continues); a completely received message is
 * returned in *message, the caller releases it; for other results *message is
 * not changed and the caller releases its buffer
 * @param[out] release a buffer that the caller must release (with
 * oc_message_unref), NULL if none; the release can call the buffers
 * availability callback of the application, so it should be done without
 * holding a lock
 * @return OC_TCP_RECEIVE_COMPLETE a message was received
 * @return OC_TCP_RECEIVE_WAIT more data are needed
 * @return OC_TCP_RECEIVE_CLOSED the peer closed the connection, the session
 * should be closed
 * @return OC_TCP_RECEIVE_ERROR a receive error or an invalid message, the
 * session should be closed
 */
oc_tcp_receive_status_t oc_tcp_socket_receive(
  OC_SOCKET_T sock, const oc_endpoint_t *endpoint, oc_tcp_receive_t *receive,
  oc_message_t **message, oc_message_t **release) OC_NONNULL();

/**
 * @brief Reset the receive state.
 *
 * @return the partially received message that the caller must release
 * (with oc_message_unref), NULL if none
 */
oc_message_t *oc_tcp_receive_reset(oc_tcp_receive_t *receive) OC_NONNULL();

/**
 * @brief Check the timeout of a started message.
 *
 * Data already waiting in the socket extend the timeout by one second at most,
 * they were not read because the socket was not watched.
 *
 * @param sock the socket of the session
 * @param receive the receive state of the session
 * @param now current monotonic time
 * @param timeout the receive timeout
 * @param[out] expires_in time until the receive should be checked again, 0 if
 * no check is needed
 * @return true the receive has timed out, the session should be closed
 */
bool oc_tcp_receive_timed_out(OC_SOCKET_T sock, const oc_tcp_receive_t *receive,
                              oc_clock_time_t now, oc_clock_time_t timeout,
                              oc_clock_time_t *expires_in) OC_NONNULL();

/**
 * @brief Send data to a TCP socket with a deadline.
 *
 * The thread is not blocked longer than the timeout. If a part of the data was
 * sent before an error, the stream is shut down.
 *
 * @param sock the socket
 * @param data the data
 * @param length the length of the data
 * @param timeout the timeout of sending all data
 * @return the number of sent bytes, -1 on error
 */
int oc_tcp_socket_send(OC_SOCKET_T sock, const uint8_t *data, size_t length,
                       oc_clock_time_t timeout) OC_NONNULL();

#ifndef OC_HAS_FEATURE_TCP_ASYNC_CONNECT

/**
 * @brief Initialize a non-blocking TCP socket and attempt to connect to the
 * given endpoint. This function will block until the socket is connected or the
 * timeout expires.
 *
 * @param endpoint endpoint of the socket
 * @param receiver receiver of the socket
 * @param timeout_s timeout in seconds
 * @return OC_SOCKET_T on success
 * @return OC_INVALID_SOCKET on error
 */
OC_SOCKET_T oc_tcp_socket_connect_and_wait(
  const oc_endpoint_t *endpoint, const struct sockaddr_storage *receiver,
  int timeout_s) OC_NONNULL(1);

#endif /* !OC_HAS_FEATURE_TCP_ASYNC_CONNECT */

#ifdef __cplusplus
}
#endif

#endif /* OC_TCP */

#endif /* PORT_COMMON_OC_TCP_SOCKET_H */
