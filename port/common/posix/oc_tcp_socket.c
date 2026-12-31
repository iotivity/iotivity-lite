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

#include "util/oc_features.h"

#ifdef OC_TCP

#include "api/oc_message_internal.h"
#include "api/oc_tcp_internal.h"
#include "messaging/coap/coap_internal.h"
#include "port/common/posix/oc_socket_internal.h"
#include "port/oc_connectivity.h"
#include "port/oc_fcntl_internal.h"
#include "port/oc_log_internal.h"
#include "port/oc_tcp_socket_internal.h"

#include <limits.h>
#include <string.h>

#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <WinSock2.h>

#else /* !_WIN32 */

#include <errno.h>
#include <netinet/in.h>
#ifdef ESP_PLATFORM
// ESP-IDF provides select() but no poll()
#include <sys/select.h>
#else /* !ESP_PLATFORM */
#include <poll.h>
#endif /* ESP_PLATFORM */
#include <sys/socket.h>
#include <unistd.h>

#endif /* _WIN32 */

static int
tcp_last_error(void)
{
#ifdef _WIN32
  return WSAGetLastError();
#else  /* !_WIN32 */
  return errno;
#endif /* _WIN32 */
}

#ifdef _WIN32
#define OC_ADDRLEN_T int
#else /* !_WIN32 */
#define OC_ADDRLEN_T socklen_t
#endif /* _WIN32 */

#ifdef _WIN32

static SOCKET
tcp_create_socket(const oc_endpoint_t *endpoint)
{
  SOCKET sock = INVALID_SOCKET;
  if ((endpoint->flags & IPV6) != 0) {
    sock = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
#ifdef OC_IPV4
  } else if ((endpoint->flags & IPV4) != 0) {
    sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
#endif
  }

  if (sock == INVALID_SOCKET) {
    OC_ERR("could not create socket for new TCP session %d", WSAGetLastError());
    return INVALID_SOCKET;
  }
  return sock;
}

static int
tcp_try_connect_nonblocking(SOCKET sock, const struct sockaddr *r, int r_len)
{
  if (!oc_fcntl_set_nonblocking(sock)) {
    OC_ERR("cannot set non-blocking socket(%llu)", sock);
    return -1;
  }

  while (true) {
    int n = connect(sock, r, r_len);
    if (n == 0) {
      return OC_TCP_SOCKET_STATE_CONNECTED;
    }

    int error = WSAGetLastError();
    if (error == WSAEINTR) {
      continue;
    }
    if (error == WSAEWOULDBLOCK || error == WSAEALREADY) {
      return OC_TCP_SOCKET_STATE_CONNECTING;
    }

    OC_ERR("connect to socket(%llu) failed with error: %d", sock, error);
    return -1;
  }
}

#else /* !_WIN32 */

static int
tcp_create_socket(const oc_endpoint_t *endpoint)
{
  int sock = -1;
  if ((endpoint->flags & IPV6) != 0) {
    sock = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
#ifdef OC_IPV4
  } else if ((endpoint->flags & IPV4) != 0) {
    sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
#endif
  }

  if (sock < 0) {
    OC_ERR("could not create socket for TCP session");
    return OC_INVALID_SOCKET;
  }
  return sock;
}

static int
tcp_try_connect_nonblocking(int sockfd, const struct sockaddr *r,
                            socklen_t r_len)
{
  if (!oc_fcntl_set_nonblocking(sockfd)) {
    OC_ERR("cannot set non-blocking socket(%d)", sockfd);
    return -1;
  }

  while (true) {
    int n = connect(sockfd, r, r_len);
    if (n == 0) {
      return OC_TCP_SOCKET_STATE_CONNECTED;
    }
    if (errno == EINPROGRESS || errno == EALREADY) {
      return OC_TCP_SOCKET_STATE_CONNECTING;
    }
    if (errno == EINTR || errno == EAGAIN) {
      continue;
    }
    OC_ERR("connect to socket(%d) failed with error: %d", sockfd, (int)errno);
    return -1;
  }
}

#endif /* _WIN32 */

oc_tcp_socket_t
oc_tcp_socket_connect(const oc_endpoint_t *endpoint,
                      const struct sockaddr_storage *receiver)
{
  oc_tcp_socket_t cs = {
    .fd = OC_INVALID_SOCKET,
    .state = -1,
  };
  OC_SOCKET_T sock = tcp_create_socket(endpoint);
  if (sock == OC_INVALID_SOCKET) {
    return cs;
  }

  struct sockaddr_storage rc;
  if (receiver == NULL) {
    rc = oc_socket_get_address(endpoint);
    receiver = &rc;
  }

  OC_ADDRLEN_T size = sizeof(*receiver);
  int ret =
    tcp_try_connect_nonblocking(sock, (const struct sockaddr *)receiver, size);
  if (ret < 0) {
    OC_CLOSE_SOCKET(sock);
    return cs;
  }
  cs.fd = sock;
  cs.state = ret;
  return cs;
}

#ifndef OC_HAS_FEATURE_TCP_ASYNC_CONNECT

static bool
tcp_socket_wait_for_connection(oc_tcp_socket_t *socket, int timeout_s)
{
  fd_set wset;
  FD_ZERO(&wset);
  FD_SET(socket->fd, &wset);
  struct timeval tval = {
    .tv_sec = timeout_s,
    .tv_usec = 0,
  };
  int n =
    select(socket->fd + 1, NULL, &wset, NULL, timeout_s != 0 ? &tval : NULL);
  if (n == 0) {
#ifdef _WIN32
    WSASetLastError(WSAETIMEDOUT);
#else  /* !_WIN32 */
    errno = ETIMEDOUT;
#endif /* _WIN32 */
    return false;
  }

#ifdef _WIN32
  if (n == SOCKET_ERROR) {
    OC_ERR("select error: %d", WSAGetLastError());
    return false;
  }
#else  /* !_WIN32 */
  if (n < 0) {
    OC_ERR("select error: %d", (int)errno);
    return false;
  }
#endif /* _WIN32 */

  if (!FD_ISSET(socket->fd, &wset)) {
    OC_ERR("select error: sockfd not set");
    return false;
  }

#ifndef _WIN32
  int error = 0;
  socklen_t len = sizeof(error);
  if (getsockopt(socket->fd, SOL_SOCKET, SO_ERROR, &error, &len) < 0) {
    OC_ERR("get socket options error: %d", (int)errno);
    return false; /* Solaris pending error */
  }
  if (error != 0) {
    OC_ERR("socket error: %d", error);
    return false;
  }
#endif /* !_WIN32 */

  socket->state = OC_TCP_SOCKET_STATE_CONNECTED;
  return true;
}

OC_SOCKET_T
oc_tcp_socket_connect_and_wait(const oc_endpoint_t *endpoint,
                               const struct sockaddr_storage *receiver,
                               int timeout_s)
{
  oc_tcp_socket_t ts = oc_tcp_socket_connect(endpoint, receiver);
  if (ts.state == -1) {
    return OC_INVALID_SOCKET;
  }

  if (ts.state == OC_TCP_SOCKET_STATE_CONNECTED) {
    goto done;
  }

  if (!tcp_socket_wait_for_connection(&ts, timeout_s)) {
    OC_ERR("failed to connect to address (error=%d)", tcp_last_error());
    OC_CLOSE_SOCKET(ts.fd);
    return OC_INVALID_SOCKET;
  }

done:
  if (!oc_fcntl_set_blocking(ts.fd)) {
    OC_ERR("cannot set blocking socket (error=%d)", tcp_last_error());
    OC_CLOSE_SOCKET(ts.fd);
    return OC_INVALID_SOCKET;
  }
  return ts.fd;
}

#endif /* !OC_HAS_FEATURE_TCP_ASYNC_CONNECT */

#ifdef _WIN32
#define OC_TCP_RECV_FLAGS (0)
#define OC_TCP_SEND_FLAGS (0)
#define OC_TCP_SHUTDOWN_BOTH SD_BOTH
#else /* !_WIN32 */
// the socket is not blocked by a receive or a send of the network thread
#define OC_TCP_RECV_FLAGS (MSG_DONTWAIT)
#ifdef MSG_NOSIGNAL
#define OC_TCP_SEND_FLAGS (MSG_DONTWAIT | MSG_NOSIGNAL)
#else /* !MSG_NOSIGNAL */
#define OC_TCP_SEND_FLAGS (MSG_DONTWAIT)
#endif /* MSG_NOSIGNAL */
#define OC_TCP_SHUTDOWN_BOTH SHUT_RDWR
#endif /* _WIN32 */

#define OC_TCP_TLS_HEADER_SIZE (5)

typedef enum {
  TCP_IO_INTERRUPTED,
  TCP_IO_WOULD_BLOCK,
  TCP_IO_ERROR,
} tcp_io_error_t;

static tcp_io_error_t
tcp_io_error(void)
{
  int err = tcp_last_error();
#ifdef _WIN32
  if (err == WSAEINTR) {
    return TCP_IO_INTERRUPTED;
  }
  if (err == WSAEWOULDBLOCK) {
    return TCP_IO_WOULD_BLOCK;
  }
#else  /* !_WIN32 */
  if (err == EINTR) {
    return TCP_IO_INTERRUPTED;
  }
  if (err == EAGAIN || err == EWOULDBLOCK) {
    return TCP_IO_WOULD_BLOCK;
  }
#endif /* _WIN32 */
  return TCP_IO_ERROR;
}

static long
tcp_recv(OC_SOCKET_T sock, uint8_t *data, size_t length, int flags)
{
#ifdef _WIN32
  return recv(sock, (char *)data, (int)length, flags);
#else  /* !_WIN32 */
  return (long)recv(sock, data, length, flags); // NOSONAR(c:S5314)
#endif /* _WIN32 */
}

/* The size of the header that defines the length of the message. */
static size_t
tcp_receive_header_size(const oc_endpoint_t *endpoint,
                        const oc_message_t *message)
{
#ifdef OC_SECURITY
  if ((endpoint->flags & SECURED) != 0) {
    return OC_TCP_TLS_HEADER_SIZE;
  }
#else  /* !OC_SECURITY */
  (void)endpoint;
#endif /* OC_SECURITY */
  if (message->length == 0) {
    return 1;
  }
  // the length nibble defines the number of extended length bytes
  uint8_t tcp_len = message->data[0] >> 4;
  if (tcp_len < COAP_TCP_EXTENDED_LENGTH_1) {
    return 1;
  }
  return 1 + ((size_t)1 << (tcp_len - COAP_TCP_EXTENDED_LENGTH_1));
}

/* Set the total length of the message from its header. Returns false if the
 * header is invalid. */
static bool
tcp_receive_process_header(oc_tcp_receive_t *receive)
{
  const oc_message_t *message = receive->message;
  long length_from_header =
    oc_tcp_get_total_length_from_message_header(message);
  if (length_from_header < 0) {
    OC_ERR("invalid message size in header");
    return false;
  }
  size_t total_length = (size_t)length_from_header;
  // check to avoid buffer overflow
  if (total_length > oc_message_buffer_size(message) ||
      total_length < message->length) {
    OC_ERR("invalid total receive length(%zu), message buffer size(%zu)",
           total_length, oc_message_buffer_size(message));
    return false;
  }
  OC_TRACE("tcp packet total length : %zu bytes.", total_length);
  receive->total_length = total_length;
  return true;
}

/* Start receiving a new message into the buffer. */
static void
tcp_receive_start(oc_tcp_receive_t *receive, const oc_endpoint_t *endpoint,
                  oc_message_t *message)
{
  // the receive state keeps a reference until the message is received
  oc_message_add_ref(message);
  memcpy(&message->endpoint, endpoint, sizeof(oc_endpoint_t));
#ifdef OC_SECURITY
  if ((message->endpoint.flags & SECURED) != 0) {
    message->encrypted = 1;
  }
#endif /* OC_SECURITY */
  message->length = 0;
  receive->message = message;
  receive->total_length = 0;
  receive->start = oc_clock_time_monotonic();
}

/* Read the available data of the received message without blocking. */
static oc_tcp_receive_status_t
tcp_receive_read(OC_SOCKET_T sock, const oc_endpoint_t *endpoint,
                 oc_tcp_receive_t *receive)
{
  oc_message_t *message = receive->message;
  while (receive->total_length == 0 ||
         message->length < receive->total_length) {
    size_t want_read;
    if (receive->total_length == 0) {
      want_read = tcp_receive_header_size(endpoint, message) - message->length;
    } else {
      want_read = receive->total_length - message->length;
    }
    if (message->length + want_read > oc_message_buffer_size(message)) {
      OC_ERR("receive of %zu bytes does not fit into the message buffer(%zu)",
             want_read, oc_message_buffer_size(message));
      return OC_TCP_RECEIVE_ERROR;
    }
    long count = tcp_recv(sock, message->data + message->length, want_read,
                          OC_TCP_RECV_FLAGS);
    if (count < 0) {
      tcp_io_error_t err = tcp_io_error();
      if (err == TCP_IO_INTERRUPTED) {
        continue;
      }
      if (err == TCP_IO_WOULD_BLOCK) {
        return OC_TCP_RECEIVE_WAIT;
      }
      OC_ERR("recv error! %d", tcp_last_error());
      return OC_TCP_RECEIVE_ERROR;
    }
    if (count == 0) {
      OC_DBG("peer closed TCP session");
      return OC_TCP_RECEIVE_CLOSED;
    }
    OC_TRACE("recv(): %ld bytes.", count);
    message->length += (size_t)count;
    if (receive->total_length == 0 &&
        message->length >= tcp_receive_header_size(endpoint, message) &&
        !tcp_receive_process_header(receive)) {
      return OC_TCP_RECEIVE_ERROR;
    }
  }
  return OC_TCP_RECEIVE_COMPLETE;
}

oc_tcp_receive_status_t
oc_tcp_socket_receive(OC_SOCKET_T sock, const oc_endpoint_t *endpoint,
                      oc_tcp_receive_t *receive, oc_message_t **message,
                      oc_message_t **release)
{
  *release = NULL;
  if (receive->message == NULL) {
    if (*message == NULL) {
      // no buffer to start a new message, try again later
      return OC_TCP_RECEIVE_WAIT;
    }
    tcp_receive_start(receive, endpoint, *message);
  }

  oc_tcp_receive_status_t ret = tcp_receive_read(sock, endpoint, receive);
  if (ret == OC_TCP_RECEIVE_WAIT && receive->message->length == 0) {
    // nothing was received, do not keep the buffer and the receive timeout
    *release = oc_tcp_receive_reset(receive);
  }
  if (ret != OC_TCP_RECEIVE_COMPLETE) {
    return ret;
  }

  oc_message_t *received = receive->message;
  receive->message = NULL;
  receive->total_length = 0;
  if (!oc_tcp_is_valid_message(received)) {
    *release = received;
    return OC_TCP_RECEIVE_ERROR;
  }
  // the reference of the receive state is passed to the caller
  *release = *message;
  *message = received;
  return OC_TCP_RECEIVE_COMPLETE;
}

oc_message_t *
oc_tcp_receive_reset(oc_tcp_receive_t *receive)
{
  oc_message_t *message = receive->message;
  receive->message = NULL;
  receive->total_length = 0;
  return message;
}

/* Check if received data are waiting in the socket. */
static bool
tcp_socket_has_pending_data(OC_SOCKET_T sock)
{
  uint8_t byte;
  return tcp_recv(sock, &byte, 1, MSG_PEEK | OC_TCP_RECV_FLAGS) > 0;
}

bool
oc_tcp_receive_timed_out(OC_SOCKET_T sock, const oc_tcp_receive_t *receive,
                         oc_clock_time_t now, oc_clock_time_t timeout,
                         oc_clock_time_t *expires_in)
{
  *expires_in = 0;
  if (receive->message == NULL) {
    return false;
  }
  // the receive could start after now was taken by another thread
  oc_clock_time_t elapsed = now > receive->start ? now - receive->start : 0;
  if (elapsed < timeout) {
    *expires_in = timeout - elapsed;
    return false;
  }
  // the data could be received while the network thread was busy, they are
  // read in the next round; the grace is bounded, because the socket is not
  // watched while the event queue of the device is full
  if (elapsed < timeout + OC_CLOCK_SECOND &&
      tcp_socket_has_pending_data(sock)) {
    // check the session again soon (about 1 ms, at least one tick)
    *expires_in = (OC_CLOCK_SECOND + 999) / 1000;
    return false;
  }
  return true;
}

/* Wait until data can be sent to the socket or the deadline expires. */
static bool
tcp_socket_wait_for_send(OC_SOCKET_T sock, oc_clock_time_t deadline)
{
  oc_clock_time_t now = oc_clock_time_monotonic();
  if (now >= deadline) {
    return false;
  }
  oc_clock_time_t remaining = deadline - now;
  // round up to milliseconds, so the deadline is reached
  long timeout_ms =
    (long)((remaining * 1000 + OC_CLOCK_SECOND - 1) / OC_CLOCK_SECOND);
#ifdef _WIN32
  fd_set wfds;
  FD_ZERO(&wfds);
  FD_SET(sock, &wfds);
  struct timeval tv = {
    .tv_sec = timeout_ms / 1000,
    .tv_usec = (timeout_ms % 1000) * 1000,
  };
  return select(0, NULL, &wfds, NULL, &tv) > 0;
#elif defined(ESP_PLATFORM)
  if (sock < 0 || sock >= FD_SETSIZE) {
    return false;
  }
  fd_set wfds;
  FD_ZERO(&wfds);
  FD_SET(sock, &wfds);
  struct timeval tv = {
    .tv_sec = timeout_ms / 1000,
    .tv_usec = (timeout_ms % 1000) * 1000,
  };
  int ret = select(sock + 1, NULL, &wfds, NULL, &tv);
  // after an interrupt the caller tries to send again and waits only until
  // the deadline
  return ret > 0 || (ret < 0 && errno == EINTR);
#else  /* !_WIN32 && !ESP_PLATFORM */
  struct pollfd pfd = {
    .fd = sock,
    .events = POLLOUT,
  };
  int ret = poll(&pfd, 1, (int)timeout_ms);
  // after an interrupt the caller tries to send again and waits only until
  // the deadline
  return ret > 0 || (ret < 0 && errno == EINTR);
#endif /* _WIN32 */
}

static long
tcp_send(OC_SOCKET_T sock, const uint8_t *data, size_t length)
{
#ifdef _WIN32
  // send() of Windows takes the length as int, a longer message is sent in
  // parts
  int len = length > (size_t)INT_MAX ? INT_MAX : (int)length;
  return send(sock, (const char *)data, len, OC_TCP_SEND_FLAGS);
#else  /* !_WIN32 */
  return (long)send(sock, data, length, OC_TCP_SEND_FLAGS);
#endif /* _WIN32 */
}

int
oc_tcp_socket_send(OC_SOCKET_T sock, const uint8_t *data, size_t length,
                   oc_clock_time_t timeout)
{
  // the whole message has one deadline
  const oc_clock_time_t deadline = oc_clock_time_monotonic() + timeout;
  size_t bytes_sent = 0;
  bool failed = false;
  while (bytes_sent < length) {
    size_t remaining = length - bytes_sent;
    long send_len = tcp_send(sock, data + bytes_sent, remaining);
    if (send_len >= 0) {
      // send() never reports more bytes than requested
      bytes_sent += (size_t)send_len < remaining ? (size_t)send_len : remaining;
      continue;
    }
    tcp_io_error_t err = tcp_io_error();
    if (err == TCP_IO_INTERRUPTED) {
      continue;
    }
    if (err == TCP_IO_WOULD_BLOCK && tcp_socket_wait_for_send(sock, deadline)) {
      continue;
    }
    OC_WRN("send() failed with error %d", tcp_last_error());
    failed = true;
    break;
  }

  if (failed) {
    // a peer that does not read would block the next sends too, and a part
    // of the message could be sent, so the stream cannot be used anymore; the
    // session is closed by the network thread
    OC_ERR("message not sent(%zu of %zu bytes), closing the stream", bytes_sent,
           length);
    shutdown(sock, OC_TCP_SHUTDOWN_BOTH);
    return -1;
  }
  OC_TRACE("Sent %zu bytes", bytes_sent);
  return bytes_sent > (size_t)INT_MAX ? INT_MAX : (int)bytes_sent;
}

#endif /* OC_TCP */
