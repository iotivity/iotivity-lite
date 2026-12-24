/****************************************************************************
 *
 * Copyright (c) 2019 Kistler Instrumente AG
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

#define WIN32_LEAN_AND_MEAN
#include "api/oc_message_internal.h"
#include "api/oc_network_events_internal.h"
#include "api/oc_session_events_internal.h"
#include "api/oc_tcp_internal.h"
#include "port/oc_assert.h"
#include "port/oc_connectivity_internal.h"
#include "port/oc_fcntl_internal.h"
#include "port/oc_log_internal.h"
#include "port/oc_tcp_socket_internal.h"
#include "ipcontext.h"
#include "messaging/coap/coap_internal.h"
#include "mutex.h"
#include "network_addresses.h"
#include "oc_endpoint.h"
#include "oc_session_events.h"
#include "tcpadapter.h"
#include "util/oc_memb.h"

#include <assert.h>
#include <fcntl.h>
#include <stdlib.h>

#ifdef OC_TCP

#define OC_TCP_LISTEN_BACKLOG 3

#define LIMIT_RETRY_CONNECT 5

#define TCP_CONNECT_TIMEOUT 5

/* interval in milliseconds of retrying a read that had no free message buffer
 */
#define OC_TCP_READ_RETRY_MS 100

typedef struct tcp_session
{
  struct tcp_session *next;
  ip_context_t *dev;
  oc_endpoint_t endpoint;
  SOCKET sock;
  HANDLE sock_event;
  tcp_csm_state_t csm_state;
  bool notify_session_end;
  oc_tcp_receive_t recv; ///< partially received message
  bool read_pending;     ///< the data were not read, no message buffer was free
} tcp_session_t;

OC_LIST(session_list);
OC_LIST(free_session_list_async);
OC_MEMB(tcp_session_s, tcp_session_t, OC_MAX_TCP_PEERS);

static HANDLE mutex;

void
oc_tcp_adapter_mutex_init(void)
{
  mutex = mutex_new();
}

void
oc_tcp_adapter_mutex_destroy(void)
{
  mutex_free(mutex);
}

static void
oc_tcp_adapter_mutex_lock(void)
{
  mutex_lock(mutex);
}

static void
oc_tcp_adapter_mutex_unlock(void)
{
  mutex_unlock(mutex);
}

static int
configure_tcp_socket(SOCKET sock, struct sockaddr_storage *sock_info)
{
  if (bind(sock, (struct sockaddr *)sock_info, sizeof(*sock_info)) ==
      SOCKET_ERROR) {
    OC_ERR("binding socket %d", WSAGetLastError());
    return SOCKET_ERROR;
  }
  int reuse = 1;
  if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, (char *)&reuse,
                 sizeof(reuse)) == SOCKET_ERROR) {
    OC_ERR("setting reuseaddr option %d", WSAGetLastError());
    return SOCKET_ERROR;
  }
  if (listen(sock, OC_TCP_LISTEN_BACKLOG) == SOCKET_ERROR) {
    OC_ERR("listening socket %d", WSAGetLastError());
    return SOCKET_ERROR;
  }

  return 0;
}

static int
get_assigned_tcp_port(SOCKET sock, struct sockaddr_storage *sock_info)
{
  socklen_t socklen = sizeof(*sock_info);
  if (getsockname(sock, (struct sockaddr *)sock_info, &socklen) ==
      SOCKET_ERROR) {
    OC_ERR("obtaining socket information %d", WSAGetLastError());
    return SOCKET_ERROR;
  }

  return 0;
}

static long
get_interface_index(SOCKET sock)
{
  struct sockaddr_storage addr;
  memset(&addr, 0, sizeof(addr));
  if (get_assigned_tcp_port(sock, &addr) == SOCKET_ERROR) {
    return SOCKET_ERROR;
  }

  ifaddr_t *ifaddr_list = get_network_addresses();
  for (ifaddr_t *iface = ifaddr_list; iface != NULL; iface = iface->next) {
    if (addr.ss_family != iface->addr.ss_family) {
      continue;
    }
    if (addr.ss_family == AF_INET6) {
      struct sockaddr_in6 *a = (struct sockaddr_in6 *)&iface->addr;
      struct sockaddr_in6 *b = (struct sockaddr_in6 *)&addr;
      if (memcmp(a->sin6_addr.s6_addr, b->sin6_addr.s6_addr, 16) == 0) {
        long if_index = iface->if_index;
        free_network_addresses(ifaddr_list);
        return if_index;
      }
    }
#ifdef OC_IPV4
    else if (addr.ss_family == AF_INET) {
      struct sockaddr_in *a = (struct sockaddr_in *)&iface->addr;
      struct sockaddr_in *b = (struct sockaddr_in *)&addr;
      if (a->sin_addr.s_addr == b->sin_addr.s_addr) {
        long if_index = iface->if_index;
        free_network_addresses(ifaddr_list);
        return if_index;
      }
    }
#endif /* OC_IPV4 */
  }

  free_network_addresses(ifaddr_list);
  return 0;
}

static void
release_message(oc_message_t *message)
{
  if (message != NULL) {
    oc_message_unref(message);
  }
}

/* Free the session. Returns the partially received message that must be
 * released (with oc_message_unref) without holding the mutex, NULL if none. */
static oc_message_t *
free_tcp_session_locked(tcp_session_t *session, oc_endpoint_t *endpoint,
                        SOCKET *sock, HANDLE *sock_event,
                        bool *notify_session_end)
{
  oc_tcp_adapter_mutex_lock();
  oc_list_remove(session_list, session);
  // the session could be scheduled to be freed by another thread while it was
  // read by the network thread
  oc_list_remove(free_session_list_async, session);
  memcpy_s(endpoint, sizeof(*endpoint), &session->endpoint,
           sizeof(session->endpoint));
  *sock = session->sock;
  *sock_event = session->sock_event;
  if (notify_session_end != NULL) {
    *notify_session_end = session->notify_session_end;
  }
  oc_message_t *recv_message = oc_tcp_receive_reset(&session->recv);
  oc_memb_free(&tcp_session_s, session);
  oc_tcp_adapter_mutex_unlock();

  OC_DBG("freed TCP session");
  return recv_message;
}

static void
free_tcp_session(tcp_session_t *session)
{
  oc_endpoint_t endpoint;
  SOCKET sock;
  HANDLE sock_event;
  bool notify_session_end;
  oc_message_t *recv_message = free_tcp_session_locked(
    session, &endpoint, &sock, &sock_event, &notify_session_end);
  release_message(recv_message);
  WSACloseEvent(sock_event);
  closesocket(sock);
  if (!oc_session_events_disconnect_is_ongoing() && notify_session_end) {
    oc_session_end_event(&endpoint);
  }

  OC_DBG("freed TCP session");
}

static void
free_tcp_session_async_locked(tcp_session_t *session, bool notify_session_end)
{
  oc_list_remove(session_list, session);
  oc_list_add(free_session_list_async, session);
  session->notify_session_end = notify_session_end;

  if (!SetEvent(session->dev->tcp.signal_event)) {
    OC_ERR("could not trigger signal event (%ld)\n", GetLastError());
  }
  OC_DBG("free TCP session async");
}

static int
add_new_session_locked(SOCKET sock, ip_context_t *dev, oc_endpoint_t *endpoint,
                       uint32_t session_id, tcp_csm_state_t state)
{
  HANDLE sock_event = WSACreateEvent();
  if (WSAEventSelect(sock, sock_event, FD_READ | FD_CLOSE) == SOCKET_ERROR) {
    OC_ERR("creating socket session event %d", WSAGetLastError());
    return SOCKET_ERROR;
  }

  long if_index = get_interface_index(sock);
  if (if_index == SOCKET_ERROR) {
    WSACloseEvent(sock_event);
    OC_ERR("could not obtain interface index");
    return SOCKET_ERROR;
  }

  tcp_session_t *session = oc_memb_alloc(&tcp_session_s);
  if (!session) {
    WSACloseEvent(sock_event);
    OC_ERR("could not allocate new TCP session object");
    return SOCKET_ERROR;
  }

  session->dev = dev;
  endpoint->interface_index = (unsigned)if_index;
  if (session_id == 0) {
    session_id = oc_tcp_get_new_session_id();
  }
  endpoint->session_id = session_id;
  memcpy(&session->endpoint, endpoint, sizeof(oc_endpoint_t));
  session->endpoint.next = NULL;
  session->sock = sock;
  session->csm_state = state;
  session->sock_event = sock_event;
  session->notify_session_end = true;

  oc_list_add(session_list, session);

  if ((session->endpoint.flags & SECURED) == 0) {
    oc_session_start_event(&session->endpoint);
  }

  OC_DBG("recorded new TCP session");

  return 0;
}

static int
accept_new_session(ip_context_t *dev, SOCKET fd, oc_endpoint_t *endpoint)
{
  struct sockaddr_storage receive_from;
  socklen_t receive_len = sizeof(receive_from);

  SOCKET new_socket =
    accept(fd, (struct sockaddr *)&receive_from, &receive_len);
  if (new_socket == INVALID_SOCKET) {
    OC_ERR("failed to accept incoming TCP connection %d", WSAGetLastError());
    return SOCKET_ERROR;
  }
  OC_DBG("accepted incomming TCP connection");

  if (endpoint->flags & IPV6) {
    struct sockaddr_in6 *r = (struct sockaddr_in6 *)&receive_from;
    memcpy(endpoint->addr.ipv6.address, r->sin6_addr.s6_addr,
           sizeof(r->sin6_addr.s6_addr));
    endpoint->addr.ipv6.scope = (uint8_t)r->sin6_scope_id;
    endpoint->addr.ipv6.port = ntohs(r->sin6_port);
#ifdef OC_IPV4
  } else if (endpoint->flags & IPV4) {
    struct sockaddr_in *r = (struct sockaddr_in *)&receive_from;
    memcpy(endpoint->addr.ipv4.address, &r->sin_addr.s_addr,
           sizeof(r->sin_addr.s_addr));
    endpoint->addr.ipv4.port = ntohs(r->sin_port);
#endif /* !OC_IPV4 */
  }

  oc_tcp_adapter_mutex_lock();
  if (add_new_session_locked(new_socket, dev, endpoint, /*session_id*/ 0,
                             CSM_NONE) < 0) {
    oc_tcp_adapter_mutex_unlock();
    OC_ERR("could not record new TCP session");
    closesocket(new_socket);
    return SOCKET_ERROR;
  }
  oc_tcp_adapter_mutex_unlock();

  if (!SetEvent(dev->tcp.signal_event)) {
    OC_ERR("could not trigger signal event (%ld)\n", GetLastError());
    return SOCKET_ERROR;
  }

  return 0;
}

static tcp_session_t *
find_session_by_endpoint_locked(const oc_endpoint_t *endpoint)
{
  tcp_session_t *session = oc_list_head(session_list);
  while (session != NULL &&
         oc_endpoint_compare(&session->endpoint, endpoint) != 0) {
    session = session->next;
  }

  if (!session) {
    OC_DBG("could not find ongoing TCP session for");
    OC_LOGipaddr(OC_LOG_LEVEL_DEBUG, *endpoint);
    OC_DBG("%s", "");
    return NULL;
  }
  OC_DBG("found TCP session for");
  OC_LOGipaddr(OC_LOG_LEVEL_DEBUG, *endpoint);
  OC_DBG("%s", "");
  return session;
}

static tcp_session_t *
find_session_by_id_locked(uint32_t session_id)
{
  tcp_session_t *session = oc_list_head(session_list);
  while (session != NULL && session->endpoint.session_id != session_id) {
    session = session->next;
  }

  if (!session) {
    OC_DBG("could not find ongoing TCP session for session id %d", session_id);
    return NULL;
  }
  OC_DBG("found TCP session for session id %d", session_id);
  return session;
}

bool
oc_tcp_end_session(const oc_endpoint_t *endpoint, bool notify_session_end,
                   oc_endpoint_t *session_endpoint)
{
  oc_tcp_adapter_mutex_lock();
  tcp_session_t *session = find_session_by_endpoint_locked(endpoint);
  if (session) {
    if (session_endpoint) {
      memcpy(session_endpoint, &session->endpoint, sizeof(oc_endpoint_t));
    }
    free_tcp_session_async_locked(session, notify_session_end);
  }
  oc_tcp_adapter_mutex_unlock();
  return session != NULL;
}

static SOCKET
get_session_socket_locked(oc_endpoint_t *endpoint)
{
  SOCKET sock = INVALID_SOCKET;
  tcp_session_t *session = find_session_by_endpoint_locked(endpoint);
  if (!session) {
    return INVALID_SOCKET;
  }

  sock = session->sock;
  return sock;
}

static SOCKET
initiate_new_session_locked(ip_context_t *dev, oc_endpoint_t *endpoint,
                            uint32_t session_id,
                            const struct sockaddr_storage *receiver)
{
  SOCKET sock = INVALID_SOCKET;
  uint8_t retry_cnt = 0;

  while (retry_cnt < LIMIT_RETRY_CONNECT) {
    sock =
      oc_tcp_socket_connect_and_wait(endpoint, receiver, TCP_CONNECT_TIMEOUT);
    if (sock != INVALID_SOCKET) {
      break;
    }

    retry_cnt++;
    OC_DBG("connect failed, retry(%d)", retry_cnt);
  }

  if (retry_cnt >= LIMIT_RETRY_CONNECT) {
    OC_ERR("could not initiate TCP connection - retry exhausted");
    return INVALID_SOCKET;
  }

  OC_DBG("successfully initiated TCP connection");

  if (add_new_session_locked(sock, dev, endpoint, session_id, CSM_SENT) < 0) {
    OC_ERR("could not record new TCP session");
    closesocket(sock);
    return INVALID_SOCKET;
  }

  if (!SetEvent(dev->tcp.signal_event)) {
    OC_ERR("could not trigger signal event (%ld)\n", GetLastError());
  }

  OC_DBG("signaled network event thread to monitor the newly added session\n");

  return sock;
}

int
oc_tcp_send_buffer(ip_context_t *dev, oc_message_t *message,
                   const struct sockaddr_storage *receiver)
{
  oc_tcp_adapter_mutex_lock();
  SOCKET send_sock = get_session_socket_locked(&message->endpoint);
  int bytes_sent = 0;

  if (send_sock == INVALID_SOCKET) {
    if (message->endpoint.flags & ACCEPTED) {
      OC_ERR("connection was closed");
      goto oc_tcp_send_buffer_done;
    }
    if ((send_sock = initiate_new_session_locked(dev, &message->endpoint,
                                                 message->endpoint.session_id,
                                                 receiver)) == INVALID_SOCKET) {
      OC_ERR("could not initiate new TCP session");
      goto oc_tcp_send_buffer_done;
    }
  }

  // a peer that does not read must not block the network thread forever
  int send_len =
    oc_tcp_socket_send(send_sock, message->data, message->length,
                       (oc_clock_time_t)OC_TCP_SEND_TIMEOUT * OC_CLOCK_SECOND);
  if (send_len > 0) {
    bytes_sent = send_len;
  } else if (send_len < 0) {
    // the stream was shut down, but the socket is not signaled after a local
    // shutdown, so the network thread is asked to close the session
    tcp_session_t *session =
      find_session_by_endpoint_locked(&message->endpoint);
    if (session != NULL) {
      free_tcp_session_async_locked(session, true);
    }
  }

  OC_TRACE("Sent %d bytes", bytes_sent);
oc_tcp_send_buffer_done:
  oc_tcp_adapter_mutex_unlock();

  if (bytes_sent == 0) {
    return -1;
  }

  return bytes_sent;
}

/* Receive the available data of the session without blocking. The event of
 * the socket is signaled again when more data arrive, because the read ends
 * with WSAEWOULDBLOCK or the end of a message. Returns true if the data were
 * not read, because no message buffer was free. */
static bool
receive_session_data(tcp_session_t *session)
{
  oc_message_t *message = NULL;
  // a partially received message continues without a new buffer
  if (session->recv.message == NULL) {
    message = oc_allocate_message();
    if (message == NULL) {
      // nothing is read, so the event of the socket is not signaled again;
      // the network thread retries the read
      session->read_pending = true;
      return true;
    }
  }
  session->read_pending = false;
  oc_message_t *release = NULL;
  oc_tcp_receive_status_t status = oc_tcp_socket_receive(
    session->sock, &session->endpoint, &session->recv, &message, &release);
  release_message(release);
  if (status != OC_TCP_RECEIVE_COMPLETE) {
    // the buffer for a new message was not used
    release_message(message);
    if (status != OC_TCP_RECEIVE_WAIT) {
      OC_DBG("TCP session closed(status=%d)", (int)status);
      free_tcp_session(session);
    }
    return false;
  }

  OC_TRACE("Incoming message of size %zd bytes from", message->length);
  OC_LOGipaddr(OC_LOG_LEVEL_TRACE, message->endpoint);
  OC_TRACE("%s", "");
  oc_network_receive_event(message);
  return false;
}

static void
recv_message(SOCKET s, void *ctx)
{
  (void)s;
  tcp_session_t *session = (tcp_session_t *)ctx;
  WSANETWORKEVENTS network_events;
  if (WSAEnumNetworkEvents(session->sock, session->sock_event,
                           &network_events) == SOCKET_ERROR) {
    OC_ERR("enumerate network event %d", WSAGetLastError());
    free_tcp_session(session);
    return;
  }
  if (!(network_events.lNetworkEvents & (FD_READ | FD_CLOSE))) {
    return;
  }
  (void)receive_session_data(session);
}

/* Retry the reads of the sessions of the device that had no free message
 * buffer. Returns true if a session still waits for a buffer. */
static bool
retry_pending_reads(const ip_context_t *dev)
{
  tcp_session_t *pending[MAXIMUM_WAIT_OBJECTS];
  size_t count = 0;
  bool still_pending = false;
  oc_tcp_adapter_mutex_lock();
  for (tcp_session_t *session = (tcp_session_t *)oc_list_head(session_list);
       session != NULL; session = session->next) {
    if (session->dev != dev || !session->read_pending) {
      continue;
    }
    if (count == MAXIMUM_WAIT_OBJECTS) {
      // the rest is retried in the next round
      still_pending = true;
      break;
    }
    session->read_pending = false;
    pending[count++] = session;
  }
  oc_tcp_adapter_mutex_unlock();
  // the sessions of the device are freed only by this thread, a session
  // scheduled to be freed by another thread meanwhile is removed from that
  // list when it is freed here
  for (size_t i = 0; i < count; ++i) {
    if (receive_session_data(pending[i])) {
      still_pending = true;
    }
  }
  return still_pending;
}

static void
accept_socket(SOCKET s, void *ctx)
{
  ip_context_t *dev = (ip_context_t *)ctx;
  oc_endpoint_t endpoint;
  memset(&endpoint, 0, sizeof(endpoint));
  WSANETWORKEVENTS network_events;
  if (s == dev->tcp.server_sock) {
    if (WSAEnumNetworkEvents(dev->tcp.server_sock, dev->tcp.server_event,
                             &network_events) == SOCKET_ERROR) {
      OC_ERR("enumerate network event %d", WSAGetLastError());
      return;
    }
    if (!(network_events.lNetworkEvents & (FD_ACCEPT | FD_CLOSE))) {
      return;
    }
    endpoint.flags = IPV6 | TCP | ACCEPTED;
    if (accept_new_session(dev, dev->tcp.server_sock, &endpoint) ==
        SOCKET_ERROR) {
      OC_ERR("accept new tcp session fail");
    }
    return;
#ifdef OC_SECURITY
  } else if (s == dev->tcp.secure_sock) {
    if (WSAEnumNetworkEvents(dev->tcp.secure_sock, dev->tcp.secure_event,
                             &network_events) == SOCKET_ERROR) {
      OC_ERR("enumerate network event %d", WSAGetLastError());
      return;
    }
    if (!(network_events.lNetworkEvents & (FD_ACCEPT | FD_CLOSE))) {
      return;
    }
    endpoint.flags = IPV6 | SECURED | TCP | ACCEPTED;
    if (accept_new_session(dev, dev->tcp.secure_sock, &endpoint) ==
        SOCKET_ERROR) {
      OC_ERR("accept new tcp secure session fail");
    }
    return;
#endif /* OC_SECURITY */
#ifdef OC_IPV4
  } else if (s == dev->tcp.server4_sock) {
    if (WSAEnumNetworkEvents(dev->tcp.server4_sock, dev->tcp.server4_event,
                             &network_events) == SOCKET_ERROR) {
      OC_ERR("enumerate network event %d", WSAGetLastError());
      return;
    }
    if (!(network_events.lNetworkEvents & (FD_ACCEPT | FD_CLOSE))) {
      return;
    }
    endpoint.flags = IPV4 | TCP | ACCEPTED;
    if (accept_new_session(dev, dev->tcp.server4_sock, &endpoint) ==
        SOCKET_ERROR) {
      OC_ERR("accept new tcp4 session fail");
    }
    return;
#ifdef OC_SECURITY
  } else if (s == dev->tcp.secure4_sock) {
    if (WSAEnumNetworkEvents(dev->tcp.secure4_sock, dev->tcp.secure4_event,
                             &network_events) == SOCKET_ERROR) {
      OC_ERR("enumerate network event %d", WSAGetLastError());
      return;
    }
    if (!(network_events.lNetworkEvents & (FD_ACCEPT | FD_CLOSE))) {
      return;
    }
    endpoint.flags = IPV4 | SECURED | TCP | ACCEPTED;
    if (accept_new_session(dev, dev->tcp.secure4_sock, &endpoint) ==
        SOCKET_ERROR) {
      OC_ERR("accept new tcp4 secure session fail");
    }
    return;
#endif /* OC_SECURITY */
#endif /* OC_IPV4 */
  }
  OC_ERR("invalid socket %ld", (long)s);
  return;
}

static void
process_signal(SOCKET s, void *ctx)
{
  (void)s;
  const ip_context_t *dev = (const ip_context_t *)ctx;
  OC_DBG("process signal");
  tcp_session_t *session = NULL;
  do {
    oc_tcp_adapter_mutex_lock();
    // only the sessions of the device, the sessions of other devices are used
    // by their network threads
    session = (tcp_session_t *)oc_list_head(free_session_list_async);
    while (session != NULL && session->dev != dev) {
      session = session->next;
    }
    if (session != NULL) {
      oc_list_remove(free_session_list_async, session);
    }
    oc_tcp_adapter_mutex_unlock();
    if (session != NULL) {
      free_tcp_session(session);
    }
  } while (session != NULL);
}

typedef void (*socket_handler_t)(SOCKET, void *);

typedef struct sockets_handler_t
{
  HANDLE handlers[MAXIMUM_WAIT_OBJECTS];
  socket_handler_t cbks[MAXIMUM_WAIT_OBJECTS];
  void *ctxs[MAXIMUM_WAIT_OBJECTS];
  SOCKET sockets[MAXIMUM_WAIT_OBJECTS];
} sockets_handler_t;

static DWORD
fill_sockets_handlers(ip_context_t *dev, sockets_handler_t *s)
{
  DWORD n = 0;
  s->handlers[n] = dev->tcp.signal_event;
  s->cbks[n] = process_signal;
  s->ctxs[n] = dev;
  s->sockets[n] = INVALID_SOCKET;
  n++;
  s->handlers[n] = dev->tcp.server_event;
  s->cbks[n] = accept_socket;
  s->ctxs[n] = dev;
  s->sockets[n] = dev->tcp.server_sock;
  n++;
#ifdef OC_IPV4
  s->handlers[n] = dev->tcp.server4_event;
  s->cbks[n] = accept_socket;
  s->ctxs[n] = dev;
  s->sockets[n] = dev->tcp.server4_sock;
  n++;
#endif // OC_IPV4
#ifdef OC_SECURITY
  s->handlers[n] = dev->tcp.secure_event;
  s->cbks[n] = accept_socket;
  s->ctxs[n] = dev;
  s->sockets[n] = dev->tcp.secure_sock;
  n++;
#ifdef OC_IPV4
  s->handlers[n] = dev->tcp.secure4_event;
  s->cbks[n] = accept_socket;
  s->ctxs[n] = dev;
  s->sockets[n] = dev->tcp.secure4_sock;
  n++;
#endif // OC_IPV4
#endif // OC_SECURITY
  oc_tcp_adapter_mutex_lock();
  tcp_session_t *session = (tcp_session_t *)oc_list_head(session_list);
  while (session != NULL && n < MAXIMUM_WAIT_OBJECTS) {
    if (session->endpoint.device == dev->device) {
      s->handlers[n] = session->sock_event;
      s->cbks[n] = recv_message;
      s->ctxs[n] = session;
      s->sockets[n] = session->sock;
      n++;
    }
    session = session->next;
  }
  oc_tcp_adapter_mutex_unlock();
  return n;
}

/* Close the sessions of the device that did not receive a started message in
 * time. Returns the time until the next check, 0 if no session is receiving a
 * message. */
static oc_clock_time_t
check_receive_timeouts(const ip_context_t *dev)
{
  const oc_clock_time_t timeout =
    (oc_clock_time_t)OC_TCP_RECEIVE_TIMEOUT * OC_CLOCK_SECOND;
  oc_clock_time_t expires_in = 0;
  oc_tcp_adapter_mutex_lock();
  // the time is taken with the mutex, a send can hold it for a long time; it
  // is taken only when a session is receiving a message
  oc_clock_time_t now = 0;
  bool has_now = false;
  tcp_session_t *session = (tcp_session_t *)oc_list_head(session_list);
  while (session != NULL) {
    tcp_session_t *next = session->next;
    if (session->dev != dev || session->recv.message == NULL) {
      session = next;
      continue;
    }
    if (!has_now) {
      now = oc_clock_time_monotonic();
      has_now = true;
    }
    oc_clock_time_t session_expires_in = 0;
    if (oc_tcp_receive_timed_out(session->sock, &session->recv, now, timeout,
                                 &session_expires_in)) {
      OC_WRN("receive of TCP message timed out");
      // freed by the signal handler of the network thread
      free_tcp_session_async_locked(session, true);
    } else if (session_expires_in > 0 &&
               (expires_in == 0 || session_expires_in < expires_in)) {
      expires_in = session_expires_in;
    }
    session = next;
  }
  oc_tcp_adapter_mutex_unlock();
  return expires_in;
}

static DWORD
network_event_thread(void *data)
{
  ip_context_t *dev = (ip_context_t *)data;
  sockets_handler_t socks;
  oc_clock_time_t expires_in = 0;
  bool read_pending = false;
  while (!dev->terminate) {
    DWORD size = fill_sockets_handlers(dev, &socks);
    DWORD wait_ms = INFINITE;
    if (read_pending) {
      // retry the reads that had no free message buffer
      wait_ms = OC_TCP_READ_RETRY_MS;
    }
    if (expires_in > 0) {
      // wake up to check the receive timeouts of the TCP sessions
      oc_clock_time_t ms =
        (expires_in * 1000 + OC_CLOCK_SECOND - 1) / OC_CLOCK_SECOND;
      if (ms < wait_ms) {
        wait_ms = (DWORD)ms;
      }
    }
    DWORD ret = WaitForMultipleObjects(size, socks.handlers, FALSE, wait_ms);
    if (ret == WAIT_FAILED) {
      OC_ERR("cannot wait for multiple objects: error_code(%ld)",
             GetLastError());
      continue;
    }
    if (ret != WAIT_TIMEOUT) {
      DWORD idx = ret - WAIT_OBJECT_0;
      if (idx >= size) {
        oc_abort("err in network event thread");
      }
      socks.cbks[idx](socks.sockets[idx], socks.ctxs[idx]);
    }
    read_pending = retry_pending_reads(dev);
    expires_in = check_receive_timeouts(dev);
  }

  return 0;
}

#ifdef OC_IPV4
static int
tcp_connectivity_ipv4_init(ip_context_t *dev)
{
  OC_DBG("Initializing TCP adapter IPv4 for device %zd", dev->device);

  memset(&dev->tcp.server4, 0, sizeof(struct sockaddr_storage));
  struct sockaddr_in *l = (struct sockaddr_in *)&dev->tcp.server4;
  l->sin_family = AF_INET;
  l->sin_addr.s_addr = INADDR_ANY;
  l->sin_port = 0;

  dev->tcp.server4_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (dev->tcp.server4_sock == INVALID_SOCKET) {
    OC_ERR("creating TCP server socket %d", WSAGetLastError());
    return SOCKET_ERROR;
  }
  if (configure_tcp_socket(dev->tcp.server4_sock, &dev->tcp.server4) ==
      SOCKET_ERROR) {
    closesocket(dev->tcp.server4_sock);
    OC_ERR("set socket option in server socket");
    return SOCKET_ERROR;
  }
  if (get_assigned_tcp_port(dev->tcp.server4_sock, &dev->tcp.server4) ==
      SOCKET_ERROR) {
    closesocket(dev->tcp.server4_sock);
    OC_ERR("get port for server socket");
    return SOCKET_ERROR;
  }

  dev->tcp.port4 = ntohs(((struct sockaddr_in *)&dev->tcp.server4)->sin_port);
  dev->tcp.server4_event = WSACreateEvent();
  if (WSAEventSelect(dev->tcp.server4_sock, dev->tcp.server4_event,
                     FD_READ | FD_ACCEPT) == SOCKET_ERROR) {
    OC_ERR("creating TCP server socket event %d", WSAGetLastError());
    WSACloseEvent(dev->tcp.server4_event);
    closesocket(dev->tcp.server4_sock);
    return SOCKET_ERROR;
  }

#ifdef OC_SECURITY
  memset(&dev->tcp.secure4, 0, sizeof(struct sockaddr_storage));
  struct sockaddr_in *sm = (struct sockaddr_in *)&dev->tcp.secure4;
  sm->sin_family = AF_INET;
  sm->sin_addr.s_addr = INADDR_ANY;
  sm->sin_port = 0;

  dev->tcp.secure4_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (dev->tcp.secure4_sock == INVALID_SOCKET) {
    OC_ERR("creating TCP secure socket %d", WSAGetLastError());
    closesocket(dev->tcp.server4_sock);
    WSACloseEvent(dev->tcp.server4_event);
    closesocket(dev->tcp.server4_sock);
    return SOCKET_ERROR;
  }

  if (configure_tcp_socket(dev->tcp.secure4_sock, &dev->tcp.secure4) ==
      SOCKET_ERROR) {
    OC_ERR("set socket option in secure socket");
    closesocket(dev->tcp.server4_sock);
    WSACloseEvent(dev->tcp.server4_event);
    closesocket(dev->tcp.server4_sock);
    return SOCKET_ERROR;
  }

  if (get_assigned_tcp_port(dev->tcp.secure4_sock, &dev->tcp.secure4) ==
      SOCKET_ERROR) {
    OC_ERR("get port for secure socket");
    closesocket(dev->tcp.server4_sock);
    WSACloseEvent(dev->tcp.server4_event);
    closesocket(dev->tcp.server4_sock);
    return SOCKET_ERROR;
  }
  dev->tcp.tls4_port =
    ntohs(((struct sockaddr_in *)&dev->tcp.secure4)->sin_port);
  dev->tcp.secure4_event = WSACreateEvent();
  if (WSAEventSelect(dev->tcp.secure4_sock, dev->tcp.secure4_event,
                     FD_READ | FD_ACCEPT) == SOCKET_ERROR) {
    OC_ERR("creating TCP secure socket event %d", WSAGetLastError());
    WSACloseEvent(dev->tcp.secure4_event);
    closesocket(dev->tcp.secure4_sock);
    WSACloseEvent(dev->tcp.server4_event);
    closesocket(dev->tcp.server4_sock);
    return SOCKET_ERROR;
  }
#endif /* OC_SECURITY */

  OC_DBG("Successfully initialized TCP adapter IPv4 for device %zd",
         dev->device);

  return 0;
}
#endif /* OC_IPV4 */

int
oc_tcp_connectivity_init(ip_context_t *dev)
{
  OC_DBG("Initializing TCP adapter for device %zd", dev->device);

  dev->tcp.signal_event = CreateEvent(NULL,  // default security attributes
                                      FALSE, // manual-reset event
                                      FALSE, // initial state is nonsignaled
                                      NULL);

  memset(&dev->tcp.server, 0, sizeof(struct sockaddr_storage));
  struct sockaddr_in6 *l = (struct sockaddr_in6 *)&dev->tcp.server;
  l->sin6_family = AF_INET6;
  l->sin6_addr = in6addr_any;
  l->sin6_port = 0;

  dev->tcp.server_sock = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
  if (dev->tcp.server_sock == (SOCKET)SOCKET_ERROR) {
    OC_ERR("creating TCP server socket %d", WSAGetLastError());
    return -1;
  }

  if (configure_tcp_socket(dev->tcp.server_sock, &dev->tcp.server) < 0) {
    OC_ERR("set socket option in server socket");
    return -1;
  }

  if (get_assigned_tcp_port(dev->tcp.server_sock, &dev->tcp.server) < 0) {
    OC_ERR("get port for server socket");
    return -1;
  }
  dev->tcp.port = ntohs(((struct sockaddr_in *)&dev->tcp.server)->sin_port);
  dev->tcp.server_event = WSACreateEvent();
  if (WSAEventSelect(dev->tcp.server_sock, dev->tcp.server_event,
                     FD_READ | FD_ACCEPT) == SOCKET_ERROR) {
    OC_ERR("creating TCP server socket event %d", WSAGetLastError());
    WSACloseEvent(dev->tcp.server_event);
    closesocket(dev->tcp.server_sock);
    return -1;
  }

#ifdef OC_SECURITY
  memset(&dev->tcp.secure, 0, sizeof(struct sockaddr_storage));
  struct sockaddr_in6 *sm = (struct sockaddr_in6 *)&dev->tcp.secure;
  sm->sin6_family = AF_INET6;
  sm->sin6_addr = in6addr_any;
  sm->sin6_port = 0;

  dev->tcp.secure_sock = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
  if (dev->tcp.secure_sock == (SOCKET)SOCKET_ERROR) {
    OC_ERR("creating TCP secure socket %d", WSAGetLastError());
    WSACloseEvent(dev->tcp.server_event);
    closesocket(dev->tcp.server_sock);
    return -1;
  }

  if (configure_tcp_socket(dev->tcp.secure_sock, &dev->tcp.secure) < 0) {
    OC_ERR("set socket option in secure socket");
    closesocket(dev->tcp.secure_sock);
    WSACloseEvent(dev->tcp.server_event);
    closesocket(dev->tcp.server_sock);
    return -1;
  }

  if (get_assigned_tcp_port(dev->tcp.secure_sock, &dev->tcp.secure) < 0) {
    OC_ERR("get port for secure socket");
    closesocket(dev->tcp.secure_sock);
    WSACloseEvent(dev->tcp.server_event);
    closesocket(dev->tcp.server_sock);
    return -1;
  }
  dev->tcp.tls_port = ntohs(((struct sockaddr_in *)&dev->tcp.secure)->sin_port);
  dev->tcp.secure_event = WSACreateEvent();
  if (WSAEventSelect(dev->tcp.secure_sock, dev->tcp.secure_event,
                     FD_READ | FD_ACCEPT) == SOCKET_ERROR) {
    OC_ERR("creating TCP secure socket event %d", WSAGetLastError());
    WSACloseEvent(dev->tcp.secure_event);
    closesocket(dev->tcp.secure_sock);
    WSACloseEvent(dev->tcp.server_event);
    closesocket(dev->tcp.server_sock);
    return -1;
  }
#endif /* OC_SECURITY */

#ifdef OC_IPV4
  if (tcp_connectivity_ipv4_init(dev) != 0) {
    OC_ERR("Could not initialize IPv4 for TCP");
    WSACloseEvent(dev->tcp.server_event);
    closesocket(dev->tcp.server_sock);
#ifdef OC_SECURITY
    WSACloseEvent(dev->tcp.secure_event);
    closesocket(dev->tcp.secure_sock);
#endif /* OC_SECURITY */
    return -1;
  }
#endif /* OC_IPV4 */

  OC_DBG("=======tcp port info.========");
  OC_DBG("  ipv6 port   : %u", dev->tcp.port);
#ifdef OC_SECURITY
  OC_DBG("  ipv6 secure : %u", dev->tcp.tls_port);
#endif
#ifdef OC_IPV4
  OC_DBG("  ipv4 port   : %u", dev->tcp.port4);
#ifdef OC_SECURITY
  OC_DBG("  ipv4 secure : %u", dev->tcp.tls4_port);
#endif /* OC_SECURITY */
#endif /* OC_IPV4 */

  dev->tcp.event_thread_handle =
    CreateThread(0, 0, network_event_thread, dev, 0, &dev->tcp.event_thread);
  if (dev->tcp.event_thread_handle == NULL) {
    OC_ERR("creating tcp network polling thread %ld", GetLastError());
    WSACloseEvent(dev->tcp.server_event);
    closesocket(dev->tcp.server_sock);
#ifdef OC_SECURITY
    WSACloseEvent(dev->tcp.secure_event);
    closesocket(dev->tcp.secure_sock);
#endif /* OC_SECURITY */
#ifdef OC_IPV4
    WSACloseEvent(dev->tcp.server4_event);
    closesocket(dev->tcp.server4_sock);
#ifdef OC_SECURITY
    WSACloseEvent(dev->tcp.secure4_event);
    closesocket(dev->tcp.secure4_sock);
#endif /* OC_SECURITY */
#endif /* OC_IPV4 */
    return -1;
  }

  OC_DBG("Successfully initialized TCP adapter for device %zd", dev->device);
  return 0;
}

void
oc_tcp_connectivity_shutdown(ip_context_t *dev)
{
  if (!SetEvent(dev->tcp.signal_event)) {
    OC_ERR("could not trigger signal event (%ld)\n", GetLastError());
  }
  WaitForSingleObject(dev->tcp.event_thread_handle, INFINITE);
  TerminateThread(dev->tcp.event_thread_handle, 0);

  process_signal(INVALID_SOCKET, dev);

  WSACloseEvent(dev->tcp.server_event);
  closesocket(dev->tcp.server_sock);

#ifdef OC_IPV4
  WSACloseEvent(dev->tcp.server4_event);
  closesocket(dev->tcp.server4_sock);
#endif /* OC_IPV4 */

#ifdef OC_SECURITY
  WSACloseEvent(dev->tcp.secure_event);
  closesocket(dev->tcp.secure_sock);
#ifdef OC_IPV4
  WSACloseEvent(dev->tcp.secure4_event);
  closesocket(dev->tcp.secure4_sock);
#endif /* OC_IPV4 */
#endif /* OC_SECURITY */

  // free one session at a time, the message and the session end event are
  // released without holding the mutex
  for (;;) {
    oc_tcp_adapter_mutex_lock();
    tcp_session_t *session = (tcp_session_t *)oc_list_head(session_list);
    while (session != NULL && session->dev->device != dev->device) {
      session = session->next;
    }
    if (session == NULL) {
      oc_tcp_adapter_mutex_unlock();
      break;
    }
    oc_endpoint_t endpoint;
    SOCKET sock;
    HANDLE sock_event;
    oc_message_t *message =
      free_tcp_session_locked(session, &endpoint, &sock, &sock_event, NULL);
    oc_tcp_adapter_mutex_unlock();
    release_message(message);
    WSACloseEvent(sock_event);
    closesocket(sock);
    if (!oc_session_events_disconnect_is_ongoing()) {
      oc_session_end_event(&endpoint);
    }
    OC_DBG("freed TCP session");
  }
  // sessions scheduled to be freed by other threads meanwhile
  process_signal(INVALID_SOCKET, dev);

  CloseHandle(dev->tcp.signal_event);

  OC_DBG("oc_tcp_connectivity_shutdown for device %zd", dev->device);
}

int
oc_tcp_connection_state(const oc_endpoint_t *endpoint)
{
  oc_tcp_adapter_mutex_lock();
  tcp_session_t *session = find_session_by_endpoint_locked(endpoint);
  oc_tcp_adapter_mutex_unlock();
  if (session != NULL) {
    return OC_TCP_SOCKET_STATE_CONNECTED;
  }
  return -1;
}

int
oc_tcp_session_state(uint32_t session_id)
{
  oc_tcp_adapter_mutex_lock();
  tcp_session_t *session = find_session_by_id_locked(session_id);
  oc_tcp_adapter_mutex_unlock();
  if (session != NULL) {
    return OC_TCP_SOCKET_STATE_CONNECTED;
  }
  return -1;
}

tcp_csm_state_t
oc_tcp_get_csm_state(const oc_endpoint_t *endpoint)
{
  if (!endpoint) {
    return CSM_ERROR;
  }

  oc_tcp_adapter_mutex_lock();
  tcp_session_t *session = find_session_by_endpoint_locked(endpoint);
  if (!session) {
    oc_tcp_adapter_mutex_unlock();
    return CSM_NONE;
  }
  tcp_csm_state_t state = session->csm_state;
  oc_tcp_adapter_mutex_unlock();

  return state;
}

int
oc_tcp_update_csm_state(const oc_endpoint_t *endpoint, tcp_csm_state_t csm)
{
  if (!endpoint) {
    return -1;
  }

  oc_tcp_adapter_mutex_lock();
  tcp_session_t *session = find_session_by_endpoint_locked(endpoint);
  if (!session) {
    oc_tcp_adapter_mutex_unlock();
    return -1;
  }
  session->csm_state = csm;
  oc_tcp_adapter_mutex_unlock();

  return 0;
}

#endif /* OC_TCP */
