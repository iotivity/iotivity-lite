/*
// Copyright (c) 2016 Intel Corporation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
*/

#include "oc_log.h"
#include "oc_api.h"
#include "oc_bridge.h"
#include "oc_core_res.h"
#include "port/oc_clock.h"
#include "util/oc_atomic.h"
#if defined(_WIN32)
#include <windows.h>
#elif defined(__linux__)
#include <pthread.h>
#include <sys/select.h>
#include <unistd.h>
#else
#error "Unsupported OS"
#endif
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/stat.h>

#if defined(OC_IDD_API)
#include "oc_introspection.h"
#endif

#if defined(_WIN32)
static HANDLE event_thread;
static CRITICAL_SECTION app_sync_lock;
static CONDITION_VARIABLE cv;
static CRITICAL_SECTION cs;

/* OS specific definition for lock/unlock */
#define app_mutex_lock(m) EnterCriticalSection(&(m))
#define app_mutex_unlock(m) LeaveCriticalSection(&(m))

#elif defined(__linux__)
static pthread_t event_thread;
static pthread_mutex_t app_sync_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv;

/* OS specific definition for lock/unlock */
#define app_mutex_lock(m) pthread_mutex_lock(&(m))
#define app_mutex_unlock(m) pthread_mutex_unlock(&(m))
#endif

static OC_ATOMIC_INT8_T quit = 0;
#if defined(__linux__)
/* Set (under mutex) when the event loop is signaled, so a signal that comes
 * before the event loop waits is not lost. */
static bool g_wake_pending = false;
#endif /* __linux__ */

/*
 * There are two ways that GET/POST/PUT calls can get the information about a
 * virtual device. The information can be passed to the GET/PUT/POST callback
 * via the user_data context pointer, or the device index can be used to obtain
 * the virtual device information and that information can then be used to look
 * up the virtual device.
 *
 * Both methods are shown in this sample if USE_VIRTUAL_DEVICE_LOOKUP is `1`
 * then the device index will be used to obtain the virtual device info. If it
 * is `0` then the information will be sent via the user_data context pointer.
 */
#define USE_VIRTUAL_DEVICE_LOOKUP 1

#define UUID_LEN 37

static bool discover_vitual_devices = true;
/* Read by the request handlers, which run in oc_main_poll with app_sync_lock
 * held by the event thread, and toggled by the main thread. */
static OC_ATOMIC_INT8_T display_ascii_ui = 0;

typedef struct virtual_light_t
{
  const char device_name[32];
  const char uuid[UUID_LEN];
  const char eco_system[32];
  bool on;
  bool discovered;
  bool added_to_bridge;
  bool resources_set_up;
} virtual_light_t;

#define VOD_COUNT 5
struct virtual_light_t virtual_lights[VOD_COUNT] = {
  { "Light 1", "1b32e152-3756-4fb6-b3f2-d8db7aafe39f", "Zigbee", true, false,
    false, false },
  { "Light 2", "f959f6fd-8d08-4766-849b-74c3eec5e041", "Zigbee", false, false,
    false, false },
  { "Light 3", "686ef93d-36e0-47fc-8316-fbd7045e850a", "Zigbee", true, false,
    false, false },
  { "Light 4", "02feb15a-bf94-4f33-9794-adfb25c7bc60", "BLE", false, false,
    false, false },
  { "Light 5", "e2f0109f-ef7d-496a-9676-d3d87b38e52f", "BLE", true, false,
    false, false }
};

#if defined(_WIN32)
HANDLE hConsole;
CONSOLE_SCREEN_BUFFER_INFO consoleInfo;
WORD saved_attributes;

#define C_RESET                                                                \
  do {                                                                         \
    hConsole = GetStdHandle(STD_OUTPUT_HANDLE);                                \
    SetConsoleTextAttribute(hConsole, saved_attributes);                       \
  } while (false)
#define C_YELLOW                                                               \
  do {                                                                         \
    hConsole = GetStdHandle(STD_OUTPUT_HANDLE);                                \
    GetConsoleScreenBufferInfo(hConsole, &consoleInfo);                        \
    saved_attributes = consoleInfo.wAttributes;                                \
    SetConsoleTextAttribute(hConsole, FOREGROUND_GREEN | FOREGROUND_RED |      \
                                        FOREGROUND_INTENSITY);                 \
  } while (false)

#elif defined(__linux__)
#define C_RESET OC_PRINTF("\x1B[0m")
#define C_YELLOW OC_PRINTF("\x1B[1;33m")
#endif

static void
print_ascii_lights_ui(void)
{
  OC_PRINTF("\n");

  for (size_t i = 0; i < VOD_COUNT; i++) {
    if (virtual_lights[i].discovered) {
      if (virtual_lights[i].on) {
        C_YELLOW;
      }
      OC_PRINTF(" %s ", " _ ");
      if (virtual_lights[i].on) {
        C_RESET;
      }
    } else {
      OC_PRINTF("     ");
    }
  }
  OC_PRINTF("\n");
  for (size_t i = 0; i < VOD_COUNT; i++) {
    if (virtual_lights[i].discovered) {
      if (virtual_lights[i].on) {
        C_YELLOW;
      }
      OC_PRINTF(" %s ", (virtual_lights[i].on) ? "(*)" : "(~)");
      if (virtual_lights[i].on) {
        C_RESET;
      }
    } else {
      OC_PRINTF("     ");
    }
  }
  OC_PRINTF("\n");
  for (size_t i = 0; i < VOD_COUNT; i++) {
    if (virtual_lights[i].discovered) {
      if (virtual_lights[i].on) {
        C_YELLOW;
      }
      OC_PRINTF(" %s ", " # ");
      if (virtual_lights[i].on) {
        C_RESET;
      }
    } else {
      OC_PRINTF("     ");
    }
  }
  OC_PRINTF("\n");
  for (size_t i = 0; i < VOD_COUNT; i++) {
    if (virtual_lights[i].discovered) {
      OC_PRINTF(" %s ", (virtual_lights[i].on) ? "ON " : "OFF");
    } else {
      OC_PRINTF(" N/A ");
    }
  }
  OC_PRINTF("\n");
}

static void
set_idd_from_file(const char *file_name, size_t device)
{
  (void)file_name;
  (void)device;
#if defined(OC_IDD_API)
  const char introspection_error1[] = "\tERROR Could not read ";
  const char introspection_error2[] =
    "\tIntrospection data not set for device.\n";
  FILE *fp = fopen(file_name, "rb");
  if (fp == NULL) {
    OC_PRINTF("%s %s\n %s", introspection_error1, file_name,
              introspection_error2);
    return;
  }
  uint8_t *buffer = NULL;
  long buffer_size = -1;
  if (fseek(fp, 0, SEEK_END) == 0) {
    buffer_size = ftell(fp);
  }
  if (buffer_size > 0) {
    rewind(fp);
    buffer = (uint8_t *)malloc((size_t)buffer_size);
  }
  if (buffer != NULL && fread(buffer, (size_t)buffer_size, 1, fp) == 1 &&
      oc_set_introspection_data_v1(device, buffer, (size_t)buffer_size) >= 0) {
    OC_PRINTF("\tIntrospection data set for device.\n");
  } else {
    OC_PRINTF("%s %s\n %s", introspection_error1, file_name,
              introspection_error2);
  }
  free(buffer);
  fclose(fp);
#endif
}

static int
app_init(void)
{
  int ret = oc_init_platform("Desktop PC", NULL, NULL);
  ret |= oc_bridge_add_bridge_device("Dummy Bridge", "ocf.2.0.0",
                                     "ocf.res.1.0.0, ocf.sh.1.0.0", NULL, NULL);
  return ret;
}

static void
register_resources(void)
{
  set_idd_from_file("dummy_bridge_bridge_device_IDD.cbor", 0);
}

static void
signal_event_loop(void)
{
#if defined(_WIN32)
  WakeConditionVariable(&cv);
#elif defined(__linux__)
  app_mutex_lock(mutex);
  g_wake_pending = true;
  pthread_cond_signal(&cv);
  app_mutex_unlock(mutex);
#endif
}

static void
request_quit(void)
{
  OC_ATOMIC_STORE8(quit, 1);
  signal_event_loop();
}

static void
handle_signal(int signal)
{
  (void)signal;
  OC_ATOMIC_STORE8(quit, 1);
#if defined(_WIN32)
  // the console handler runs in its own thread
  WakeConditionVariable(&cv);
#endif
  // on Linux, SIGINT is delivered only while the main thread waits for input
  // (see wait_for_input), which then requests the shutdown
}

#if defined(__linux__)
/* Signal mask of the main thread while it waits for input; SIGINT is blocked
 * otherwise, so it cannot be lost between the check of quit and the wait. */
static sigset_t g_wait_for_input_sigmask;

/* Wait until the standard input is readable. Returns false when SIGINT was
 * received or the wait failed. */
static bool
wait_for_input(void)
{
  while (OC_ATOMIC_LOAD8(quit) != 1) {
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(STDIN_FILENO, &rfds);
    int ret = pselect(STDIN_FILENO + 1, &rfds, NULL, NULL, NULL,
                      &g_wait_for_input_sigmask);
    if (ret > 0) {
      return true;
    }
    if (ret < 0 && errno != EINTR) {
      return false;
    }
  }
  return false;
}
#endif /* __linux__ */

static virtual_light_t *
lookup_virtual_light(size_t device_index)
{
  oc_virtual_device_t *virtual_device_info =
    oc_bridge_get_vod_mapping_info(device_index);
  if (virtual_device_info == NULL) {
    return NULL;
  }
  for (size_t i = 0; i < VOD_COUNT; ++i) {
    if (strncmp(virtual_lights[i].eco_system,
                oc_string(virtual_device_info->econame), 32) == 0) {
      if (memcmp(virtual_lights[i].uuid, virtual_device_info->v_id,
                 virtual_device_info->v_id_size) == 0) {
        return &virtual_lights[i];
      }
    }
  }
  return NULL;
}

static void
get_binary_switch(oc_request_t *request, oc_interface_mask_t iface_mask,
                  void *user_data)
{
  (void)user_data;
  virtual_light_t *light = NULL;
#if USE_VIRTUAL_DEVICE_LOOKUP
  light = lookup_virtual_light(request->resource->device);
#else
  light = (virtual_light_t *)user_data;
#endif

  oc_status_t resp = OC_STATUS_OK;
  oc_rep_begin_root_object();
  if (light) {
    switch (iface_mask) {
    case OC_IF_BASELINE:
      oc_process_baseline_interface(request->resource);
      /* fall through */
    case OC_IF_A:
    case OC_IF_RW:
      oc_rep_set_boolean(root, value, light->on);
      break;
    default:
      resp = OC_STATUS_BAD_REQUEST;
      break;
    }
  } else {
    resp = OC_STATUS_BAD_REQUEST;
  }
  oc_rep_end_root_object();
  oc_send_response(request, resp);
}

static void
post_binary_switch(oc_request_t *request, oc_interface_mask_t iface_mask,
                   void *user_data)
{
  (void)iface_mask;
  (void)user_data;
  virtual_light_t *light = NULL;
#if USE_VIRTUAL_DEVICE_LOOKUP
  light = lookup_virtual_light(request->resource->device);
#else
  light = (virtual_light_t *)user_data;
#endif
  OC_PRINTF("POST_BinarySwitch\n");
  bool value = false;
  if (light == NULL ||
      !oc_rep_get_bool(request->request_payload, "value", &value)) {
    oc_send_response(request, OC_STATUS_BAD_REQUEST);
    return;
  }
  light->on = value;
  if (OC_ATOMIC_LOAD8(display_ascii_ui) != 0) {
    print_ascii_lights_ui();
  }
  oc_send_response(request, OC_STATUS_CHANGED);
}

static void
put_binary_switch(oc_request_t *request, oc_interface_mask_t iface_mask,
                  void *user_data)
{
  post_binary_switch(request, iface_mask, user_data);
}

static bool
register_binaryswitch_resource(const char *name, const char *uri,
                               size_t device_index, void *user_data)
{
  oc_resource_t *r = oc_new_resource(name, uri, 1, device_index);
  if (r == NULL) {
    return false;
  }
  oc_resource_bind_resource_type(r, "oic.r.switch.binary");
  oc_resource_bind_resource_interface(r, OC_IF_A);
  oc_resource_set_default_interface(r, OC_IF_A);
  oc_resource_set_discoverable(r, true);
  oc_resource_set_request_handler(r, OC_GET, get_binary_switch, user_data);
  oc_resource_set_request_handler(r, OC_POST, post_binary_switch, user_data);
  oc_resource_set_request_handler(r, OC_PUT, put_binary_switch, user_data);
  if (!oc_add_resource(r)) {
    oc_delete_resource(r);
    return false;
  }
  return true;
}

/*
 * Create the resources of a new virtual light.
 *
 * Must be called with app_sync_lock held.
 */
static bool
setup_virtual_light(size_t i, size_t virtual_device_index)
{
#if USE_VIRTUAL_DEVICE_LOOKUP
  void *switch_user_data = NULL;
#else
  void *switch_user_data = &virtual_lights[i];
#endif
  if (!register_binaryswitch_resource(virtual_lights[i].device_name,
                                      "/bridge/light/switch",
                                      virtual_device_index, switch_user_data)) {
    OC_PRINTF("FAILED to create switch resource of %s\n",
              virtual_lights[i].device_name);
    return false;
  }
  // the immutable_device_identifier ("piid")
  oc_uuid_t piid;
  oc_str_to_uuid(virtual_lights[i].uuid, &piid);
  oc_set_immutable_device_identifier(virtual_device_index, &piid);
  // Set Introspection Device Data
  set_idd_from_file("dummy_bridge_virtual_light_IDD.cbor",
                    virtual_device_index);
  return true;
}

/*
 * TODO place this in a thread loop
 * When a device is discovered it will be added to
 * the bridge as a virtual_device
 *
 * Must be called with app_sync_lock held.
 */
static void
poll_for_discovered_devices(void)
{
  for (size_t i = 0; i < VOD_COUNT; i++) {
    if (!virtual_lights[i].discovered || virtual_lights[i].added_to_bridge) {
      continue;
    }
    OC_PRINTF("Adding %s to bridge\n", virtual_lights[i].device_name);

    bool online;
    size_t virtual_device_index = oc_bridge_get_virtual_device_index(
      (uint8_t *)virtual_lights[i].uuid, OC_UUID_LEN,
      virtual_lights[i].eco_system);
    if (virtual_device_index != 0) {
      // the virtual device exists, bring it online
      online = oc_bridge_add_vod(virtual_device_index) == 0;
    } else {
      oc_add_new_device_t cfg = {
        .uri = "/oic/d",
        .rt = "oic.d.light",
        .name = virtual_lights[i].device_name,
        .spec_version = "ocf.2.0.0",
        .data_model_version = "ocf.res.1.0.0, ocf.sh.1.0.0",
      };
      virtual_device_index = oc_bridge_add_virtual_device(
        (uint8_t *)virtual_lights[i].uuid, OC_UUID_LEN,
        virtual_lights[i].eco_system, cfg);
      online = virtual_device_index != 0;
      if (!online) {
        // the device can be created but kept offline, when its connectivity
        // cannot be initialized; it is brought online by the next poll
        virtual_device_index = oc_bridge_get_virtual_device_index(
          (uint8_t *)virtual_lights[i].uuid, OC_UUID_LEN,
          virtual_lights[i].eco_system);
      }
    }
    if (virtual_device_index == 0) {
      OC_PRINTF("FAILED to add %s to the bridge\n",
                virtual_lights[i].device_name);
      continue;
    }
    if (!online) {
      OC_PRINTF("FAILED to bring %s online\n", virtual_lights[i].device_name);
    }
    // the resources are created once per virtual device, also when it was kept
    // offline or when an earlier setup failed
    if (!virtual_lights[i].resources_set_up) {
      if (!setup_virtual_light(i, virtual_device_index)) {
        oc_bridge_delete_virtual_device(virtual_device_index);
        continue;
      }
      virtual_lights[i].resources_set_up = true;
    }
    virtual_lights[i].added_to_bridge = online;
  }
}

#if defined(_WIN32)
DWORD WINAPI
ocf_event_thread(LPVOID lpParam)
{
  oc_clock_time_t next_event;
  while (OC_ATOMIC_LOAD8(quit) != 1) {
    app_mutex_lock(app_sync_lock);
    next_event = oc_main_poll();
    app_mutex_unlock(app_sync_lock);

    if (next_event == 0) {
      SleepConditionVariableCS(&cv, &cs, INFINITE);
    } else {
      oc_clock_time_t now = oc_clock_time();
      if (now < next_event) {
        SleepConditionVariableCS(
          &cv, &cs, (DWORD)((next_event - now) * 1000 / OC_CLOCK_SECOND));
      }
    }
  }

  oc_main_shutdown();
  return TRUE;
}
#elif defined(__linux__)
static void *
ocf_event_thread(void *data)
{
  (void)data;
  oc_clock_time_t next_event_mt;
  while (OC_ATOMIC_LOAD8(quit) != 1) {
    // a signal from now on is processed by the next poll
    app_mutex_lock(mutex);
    g_wake_pending = false;
    app_mutex_unlock(mutex);

    app_mutex_lock(app_sync_lock);
    next_event_mt = oc_main_poll_v1();
    app_mutex_unlock(app_sync_lock);

    app_mutex_lock(mutex);
    if (OC_ATOMIC_LOAD8(quit) == 1 || g_wake_pending) {
      // signaled before the lock was acquired, don't wait
    } else if (next_event_mt == 0) {
      pthread_cond_wait(&cv, &mutex);
    } else {
      struct timespec next_event = { 1, 0 };
      oc_clock_time_t next_event_cv;
      if (oc_clock_monotonic_time_to_posix(next_event_mt, CLOCK_MONOTONIC,
                                           &next_event_cv)) {
        next_event = oc_clock_time_to_timespec(next_event_cv);
      }
      pthread_cond_timedwait(&cv, &mutex, &next_event);
    }
    app_mutex_unlock(mutex);
  }
  oc_main_shutdown();
  return NULL;
}
#endif

static void
display_menu(void)
{
  OC_PRINTF("\n");
  app_mutex_lock(app_sync_lock);
  if (OC_ATOMIC_LOAD8(display_ascii_ui) != 0) {
    print_ascii_lights_ui();
  }
  app_mutex_unlock(app_sync_lock);
  OC_PRINTF("################################################\n");
  OC_PRINTF("Dummy Bridge\n");
  OC_PRINTF("################################################\n");
  OC_PRINTF("[0] Display this menu\n");
  OC_PRINTF("-----------------------------------------------\n");
  OC_PRINTF("[1] Simulate discovery of 'Light 1'\n");
  OC_PRINTF("[2] Simulate discovery of 'Light 2'\n");
  OC_PRINTF("[3] Simulate discovery of 'Light 3'\n");
  OC_PRINTF("[4] Simulate discovery of 'Light 4'\n");
  OC_PRINTF("[5] Simulate discovery of 'Light 5'\n");
  OC_PRINTF("   Select simulate discovery of any device again\n");
  OC_PRINTF("   to simulate that device being disconnected.\n");
  OC_PRINTF("-----------------------------------------------\n");
  OC_PRINTF("[6] Display summary of dummy bridge.\n");
  OC_PRINTF("[7] Start/Stop virtual device discovery.\n");
  OC_PRINTF("[8] Enable/Disable ASCII light bulb UI.\n");
  OC_PRINTF("    A representation of the bridged lights\n");
  OC_PRINTF("    using ASCII art.\n");
#ifdef OC_SECURITY
  OC_PRINTF("[9] Reset Device\n");
  OC_PRINTF("[10] Delete Device\n");
#endif /* OC_SECURITY */
  OC_PRINTF("-----------------------------------------------\n");
  OC_PRINTF("[99] Exit\n");
  OC_PRINTF("################################################\n");
  OC_PRINTF("Select option: \n");
}

/* Must be called with app_sync_lock held. */
static void
disconnect_light(unsigned int index)
{
  virtual_lights[index].discovered = false;
  virtual_lights[index].added_to_bridge = false;
  size_t device = oc_bridge_get_virtual_device_index(
    (uint8_t *)virtual_lights[index].uuid, OC_UUID_LEN,
    virtual_lights[index].eco_system);
  if (device != 0) {
    if (oc_bridge_remove_virtual_device(device) == 0) {
      OC_PRINTF("%s removed from the bridge\n",
                virtual_lights[index].device_name);
    } else {
      OC_PRINTF("FAILED to remove %s from the bridge\n",
                virtual_lights[index].device_name);
    }
  } else {
    OC_PRINTF("FAILED to find virtual light to remove.");
  }
}

static void
discover_light(unsigned int index)
{
  app_mutex_lock(app_sync_lock);
  virtual_lights[index].discovered = !virtual_lights[index].discovered;
  // virtual_lights[index].discovered = true;
  // TODO Move the poll code into its own thread.

  if (virtual_lights[index].discovered && discover_vitual_devices) {
    poll_for_discovered_devices();
  } else {
    if (!virtual_lights[index].discovered) {
      disconnect_light(index);
    }
  }
  app_mutex_unlock(app_sync_lock);
}

static void
display_summary(void)
{
  app_mutex_lock(app_sync_lock);
  for (size_t i = 0; i < VOD_COUNT; i++) {
    char di_str[OC_UUID_LEN] = "\0";
    if (virtual_lights[i].added_to_bridge) {
      size_t device = oc_bridge_get_virtual_device_index(
        (uint8_t *)virtual_lights[i].uuid, OC_UUID_LEN,
        virtual_lights[i].eco_system);
      if (device != 0) {
        oc_uuid_t *id = oc_core_get_device_id(device);
        oc_uuid_to_str(id, di_str, OC_UUID_LEN);
      } else {
        strcpy(di_str, "ERROR FETCHING");
      }
    }

    OC_PRINTF("%s:\n", virtual_lights[i].device_name);
    OC_PRINTF("\tVirtual Device ID :%s\n", virtual_lights[i].uuid);
    OC_PRINTF("\teconame: %s\n", virtual_lights[i].eco_system);
    OC_PRINTF("\tlight switch is: %s\n", (virtual_lights[i].on ? "ON" : "OFF"));
    OC_PRINTF("\tAdded to bridge: %s\n",
              (virtual_lights[i].discovered ? "discovered" : "not discovered"));
    OC_PRINTF("\tOCF Device ID: %s\n",
              (virtual_lights[i].added_to_bridge ? di_str : "N/A"));
  }
  OC_PRINTF((discover_vitual_devices) ? "ACTIVELY DISCOVERING DEVICES\n"
                                      : "NOT DISCOVERING DEVICES\n");
  app_mutex_unlock(app_sync_lock);
}

/*
 * Read a line from stdin. A final line without a newline is returned at EOF.
 * Returns false on EOF with no buffered characters, on error or when SIGINT was
 * received. On Linux a byte is read only when stdin is readable, so the read
 * does not block with SIGINT blocked. The characters of a line longer than the
 * buffer are read and dropped, and *overflow is set to true.
 */
static bool
read_line(char *buf, size_t size, bool *overflow)
{
  size_t len = 0;
  *overflow = false;
  for (;;) {
    char ch;
#if defined(__linux__)
    if (!wait_for_input()) {
      return false;
    }
    ssize_t ret = read(STDIN_FILENO, &ch, 1);
    if (ret < 0 && errno == EINTR) {
      continue;
    }
    if (ret < 0) {
      return false;
    }
    bool eof = ret == 0;
#else  /* !__linux__ */
    int c = getchar();
    if (c == EOF && ferror(stdin)) {
      return false;
    }
    bool eof = c == EOF;
    ch = (char)c;
#endif /* __linux__ */
    if (eof) {
      if (len == 0) {
        return false;
      }
      buf[len] = '\0';
      return true;
    }
    if (ch == '\n') {
      buf[len] = '\0';
      return true;
    }
    if (len + 1 < size) {
      buf[len++] = ch;
    } else {
      *overflow = true;
    }
  }
}

/*
 * Read a menu option from stdin. Returns false if no valid option was read. On
 * EOF the application shutdown is requested.
 */
static bool
read_option(int *option)
{
  char line[32];
  bool overflow;
  if (!read_line(line, sizeof(line), &overflow)) {
    request_quit();
    return false;
  }
  if (overflow) {
    // a truncated line could be parsed as another option
    OC_PRINTF("ERROR Invalid input\n");
    return false;
  }
  char *end = NULL;
  errno = 0;
  long value = strtol(line, &end, 10);
  // no digits
  bool valid =
    end != line && errno == 0 && value >= INT_MIN && value <= INT_MAX;
  while (isspace((unsigned char)*end)) {
    ++end;
  }
  if (!valid || *end != '\0') {
    OC_PRINTF("ERROR Invalid input\n");
    return false;
  }
  *option = (int)value;
  return true;
}

#ifdef OC_SECURITY
/* Must be called with app_sync_lock held. */
static void
reset_light(unsigned int index)
{
  (void)index;
  size_t device_index = oc_bridge_get_virtual_device_index(
    (uint8_t *)virtual_lights[index].uuid, OC_UUID_LEN,
    virtual_lights[index].eco_system);
  if (device_index != 0) {
    // the reset changes only the security state of the VOD, the VOD stays
    // added to the bridge (and online)
    oc_reset_device(device_index);
    OC_PRINTF("device %zu is being reset!!\n", device_index);
  }
}

static void
reset_device(void)
{
  OC_PRINTF("################################################\n");
  OC_PRINTF("[0] Reset Bridge\n");
  OC_PRINTF("    The unowned Virtual Devices are reset and\n");
  OC_PRINTF("    disconnected, owned ones are not changed.\n");
  OC_PRINTF("-----------------------------------------------\n");
  OC_PRINTF("[1] Reset 'Light 1'\n");
  OC_PRINTF("[2] Reset 'Light 2'\n");
  OC_PRINTF("[3] Reset 'Light 3'\n");
  OC_PRINTF("[4] Reset 'Light 4'\n");
  OC_PRINTF("[5] Reset 'Light 5'\n");
  OC_PRINTF("################################################\n");
  OC_PRINTF("Select option: \n");
  int c;
  if (!read_option(&c)) {
    return;
  }
  app_mutex_lock(app_sync_lock);
  switch (c) {
  case 0:
    oc_reset_device(0u);
    break;
  case 1:
    reset_light(0u);
    break;
  case 2:
    reset_light(1u);
    break;
  case 3:
    reset_light(2u);
    break;
  case 4:
    reset_light(3u);
    break;
  case 5:
    reset_light(4u);
    break;
  default:
    break;
  }
  app_mutex_unlock(app_sync_lock);
}
#endif /* OC_SECURITY */

/* Must be called with app_sync_lock held. */
static void
delete_light(unsigned int index)
{
  size_t device_index = oc_bridge_get_virtual_device_index(
    (uint8_t *)virtual_lights[index].uuid, OC_UUID_LEN,
    virtual_lights[index].eco_system);
  if (device_index != 0) {
    if (oc_bridge_delete_virtual_device(device_index) == 0) {
      virtual_lights[index].resources_set_up = false;
    }
    virtual_lights[index].discovered = false;
    virtual_lights[index].added_to_bridge = false;
  }
}

static void
delete_device(void)
{
  OC_PRINTF("################################################\n");
  OC_PRINTF("[1] Delete 'Light 1'\n");
  OC_PRINTF("[2] Delete 'Light 2'\n");
  OC_PRINTF("[3] Delete 'Light 3'\n");
  OC_PRINTF("[4] Delete 'Light 4'\n");
  OC_PRINTF("[5] Delete 'Light 5'\n");
  OC_PRINTF("################################################\n");
  OC_PRINTF("Select option: \n");
  int c;
  if (!read_option(&c)) {
    return;
  }
  app_mutex_lock(app_sync_lock);
  switch (c) {
  case 1:
    delete_light(0u);
    break;
  case 2:
    delete_light(1u);
    break;
  case 3:
    delete_light(2u);
    break;
  case 4:
    delete_light(3u);
    break;
  case 5:
    delete_light(4u);
    break;
  default:
    break;
  }
  app_mutex_unlock(app_sync_lock);
}

static bool
directoryFound(const char *path)
{
  struct stat info;
  if (stat(path, &info) != 0) {
    return false;
  }
  if (info.st_mode & S_IFDIR) {
    return true;
  }
  return false;
}

int
main(void)
{
  int init;
#if defined(_WIN32)
  InitializeCriticalSection(&cs);
  InitializeConditionVariable(&cv);
  InitializeCriticalSection(&app_sync_lock);
#elif defined(__linux__)
  struct sigaction sa;
  sigfillset(&sa.sa_mask);
  sa.sa_flags = 0;
  sa.sa_handler = handle_signal;
  sigaction(SIGINT, &sa, NULL);
  // SIGINT stays blocked in all threads (the threads of the stack inherit the
  // mask), the main thread unblocks it only while it waits for input
  sigset_t sigint_set;
  sigemptyset(&sigint_set);
  sigaddset(&sigint_set, SIGINT);
  pthread_sigmask(SIG_BLOCK, &sigint_set, &g_wait_for_input_sigmask);
  sigdelset(&g_wait_for_input_sigmask, SIGINT);
  // unbuffered, so no input is left in the stdio buffer while waiting on the
  // file descriptor
  setvbuf(stdin, NULL, _IONBF, 0);

  pthread_condattr_t attr;
  if (pthread_condattr_init(&attr) != 0) {
    return -1;
  }
  if (pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) != 0 ||
      pthread_cond_init(&cv, &attr) != 0) {
    pthread_condattr_destroy(&attr);
    return -1;
  }
  pthread_condattr_destroy(&attr);
#endif

#if 0
  oc_log_set_level(OC_LOG_LEVEL_DEBUG);
#endif

  static const oc_handler_t handler = { .init = app_init,
                                        .signal_event_loop = signal_event_loop,
                                        .register_resources =
                                          register_resources };

  oc_set_con_res_announced(false);
  // max app data size set to 13k large enough to hold full IDD
  oc_set_max_app_data_size(13312);
#ifdef OC_STORAGE
  if (!directoryFound("dummy_bridge_linux_creds")) {
    printf(
      "Creating dummy_bridge_linux_creds directory for persistant storage.");
#ifdef WIN32
    if (!CreateDirectory("dummy_bridge_linux_creds", NULL) &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
      printf("ERROR: cannot create dummy_bridge_linux_creds directory\n");
      return -1;
    }
#else
    if (mkdir("dummy_bridge_linux_creds", 0755) != 0 && errno != EEXIST) {
      printf("ERROR: cannot create dummy_bridge_linux_creds directory: %d\n",
             errno);
      return -1;
    }
#endif
  }
  oc_storage_config("./dummy_bridge_linux_creds/");
#endif /* OC_STORAGE */

  init = oc_main_init(&handler);
  if (init < 0)
    return init;

#if defined(_WIN32)
  event_thread = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)ocf_event_thread,
                              NULL, 0, NULL);
  if (NULL == event_thread) {
    return -1;
  }
#elif defined(__linux__)
  int err = pthread_create(&event_thread, NULL, &ocf_event_thread, NULL);
  if (err != 0) {
    return -1;
  }
#endif

  int c;
  while (OC_ATOMIC_LOAD8(quit) != 1) {
    display_menu();
    if (!read_option(&c)) {
      continue;
    }
    switch (c) {
    case 0:
      continue;
      break;
    case 1:
      discover_light(0u);
      break;
    case 2:
      discover_light(1u);
      break;
    case 3:
      discover_light(2u);
      break;
    case 4:
      discover_light(3u);
      break;
    case 5:
      discover_light(4u);
      break;
    case 6:
      display_summary();
      break;
    case 7:
      app_mutex_lock(app_sync_lock);
      discover_vitual_devices = !discover_vitual_devices;
      if (discover_vitual_devices) {
        poll_for_discovered_devices();
      }
      app_mutex_unlock(app_sync_lock);
      break;
    case 8:
      app_mutex_lock(app_sync_lock);
      OC_ATOMIC_STORE8(display_ascii_ui,
                       OC_ATOMIC_LOAD8(display_ascii_ui) != 0 ? 0 : 1);
      app_mutex_unlock(app_sync_lock);
      break;
#ifdef OC_SECURITY
    case 9:
      reset_device();
      break;
#endif /* OC_SECURITY */
    case 10:
      delete_device();
      break;
    case 99:
      request_quit();
      break;
    default:
      break;
    }
  }
  // make sure the event loop sees the quit flag
  signal_event_loop();

#if defined(_WIN32)
  WaitForSingleObject(event_thread, INFINITE);
#elif defined(__linux__)
  pthread_join(event_thread, NULL);
#endif
  return 0;
}
