/******************************************************************
 *
 * Copyright 2026 plgd.dev s.r.o. All Rights Reserved.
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

#if defined(OC_SECURITY) && defined(OC_CLIENT) &&                              \
  defined(OC_DYNAMIC_ALLOCATION) && defined(OC_TEST)

#include "api/client/oc_client_cb_internal.h"
#include "api/oc_discovery_internal.h"
#include "api/oc_endpoint_internal.h"
#include "oc_api.h"
#include "oc_endpoint.h"
#include "oc_rep.h"
#include "oc_uuid.h"
#include "security/oc_obt_internal.h"
#include "tests/gtest/Device.h"
#include "tests/gtest/RepPool.h"

#include "gtest/gtest.h"

#include <array>
#include <string>

using namespace std::chrono_literals;

class TestObtDiscovery : public testing::Test {
public:
  static void SetUpTestCase() { ASSERT_TRUE(oc::TestDevice::StartServer()); }

  static void TearDownTestCase() { oc::TestDevice::StopServer(); }

  void SetUp() override
  {
    auto ep = oc::TestDevice::GetEndpoint(/*device*/ 0);
    ASSERT_TRUE(ep.has_value());
    endpoint_ = *ep;
  }

  void TearDown() override { oc_obt_shutdown(); }

  static std::string anchorForUUID(const oc_uuid_t &uuid)
  {
    std::array<char, OC_UUID_LEN> uuid_str{};
    EXPECT_NE(-1, oc_uuid_to_str_v1(&uuid, uuid_str.data(), uuid_str.size()));
    return std::string(OC_SCHEME_OCF) + uuid_str.data();
  }

  // encode a response to GET /oic/res with a single link
  template<typename EncodeEps>
  static void encodeLink(const std::string &anchor, const EncodeEps &encodeEps)
  {
    oc_rep_start_links_array();
    oc_rep_object_array_start_item(links);
    oc_rep_set_text_string_v1(links, anchor, anchor.c_str(), anchor.length());
    oc_rep_set_array(links, eps);
    encodeEps(eps_array);
    oc_rep_close_array(links, eps);
    oc_rep_object_array_end_item(links);
    oc_rep_end_links_array();
    ASSERT_EQ(CborNoError, oc_rep_get_cbor_errno());
  }

  static void encodeStringEp(CborEncoder &eps_array, const std::string &ep)
  {
    oc_rep_object_array_start_item(eps);
    oc_rep_set_text_string_v1(eps, ep, ep.c_str(), ep.length());
    oc_rep_object_array_end_item(eps);
  }

  static void encodeIntEp(CborEncoder &eps_array, int64_t ep)
  {
    oc_rep_object_array_start_item(eps);
    oc_rep_set_int(eps, ep, ep);
    oc_rep_object_array_end_item(eps);
  }

  void handleResponse(oc_rep_t *payload, oc_device_t *device,
                      bool multicast = false)
  {
    oc_client_cb_t ccb{};
    ccb.multicast = multicast;
    oc_client_response_t data{};
    data.payload = payload;
    data.endpoint = &endpoint_;
    data.client_cb = &ccb;
    data.user_data = device;
    data.code = OC_STATUS_OK;
    oc_obt_handle_get_endpoints(&data);
  }

  static std::string newEndpointAddress()
  {
#ifdef OC_IPV4
    if ((oc::TestDevice::defaultEndpointIncludeFlags() & IPV4) != 0) {
#ifdef OC_TCP
      return "coap+tcp://127.0.0.1:12345";
#else  /* !OC_TCP */
      return "coap://127.0.0.1:12345";
#endif /* OC_TCP */
    }
#endif /* OC_IPV4 */
#ifdef OC_TCP
    return "coap+tcp://[::1]:12345";
#else  /* !OC_TCP */
    return "coap://[::1]:12345";
#endif /* OC_TCP */
  }

  oc_endpoint_t endpoint_{};
};

static bool
endpointHasPort(const oc_endpoint_t *ep, uint16_t port)
{
  if (ep == nullptr) {
    return false;
  }
#ifdef OC_IPV4
  if ((ep->flags & IPV4) != 0) {
    return ep->addr.ipv4.port == port;
  }
#endif /* OC_IPV4 */
  return ep->addr.ipv6.port == port;
}

TEST_F(TestObtDiscovery, UpdateEndpoints)
{
  oc_uuid_t uuid{};
  oc_gen_uuid(&uuid);
  oc_device_t *device = oc_obt_cache_device(&uuid, &endpoint_);
  ASSERT_NE(nullptr, device);

  oc::RepPool pool{};
  encodeLink(anchorForUUID(uuid), [](CborEncoder &eps_array) {
    encodeStringEp(eps_array, newEndpointAddress());
  });
  auto rep = pool.ParsePayload();
  ASSERT_NE(nullptr, rep.get());
  handleResponse(rep.get(), device);
  EXPECT_TRUE(endpointHasPort(device->endpoint, 12345));
}

TEST_F(TestObtDiscovery, NonStringEpIsSkipped)
{
  oc_uuid_t uuid{};
  oc_gen_uuid(&uuid);
  oc_device_t *device = oc_obt_cache_device(&uuid, &endpoint_);
  ASSERT_NE(nullptr, device);

  oc::RepPool pool{};
  encodeLink(anchorForUUID(uuid), [](CborEncoder &eps_array) {
    encodeIntEp(eps_array, 42);
    encodeStringEp(eps_array, newEndpointAddress());
  });
  auto rep = pool.ParsePayload();
  ASSERT_NE(nullptr, rep.get());
  handleResponse(rep.get(), device);
  // the integer is skipped, the string is used
  ASSERT_NE(nullptr, device->endpoint);
  EXPECT_TRUE(endpointHasPort(device->endpoint, 12345));
  EXPECT_EQ(nullptr, device->endpoint->next);
}

TEST_F(TestObtDiscovery, InvalidAnchorIsIgnored)
{
  oc_uuid_t uuid{};
  oc_gen_uuid(&uuid);
  oc_device_t *device = oc_obt_cache_device(&uuid, &endpoint_);
  ASSERT_NE(nullptr, device);
  const oc_endpoint_t *ep = device->endpoint;

  std::array<char, OC_UUID_LEN> uuid_str{};
  ASSERT_NE(-1, oc_uuid_to_str_v1(&uuid, uuid_str.data(), uuid_str.size()));
  for (const std::string &anchor : {
         std::string("x"),
         std::string("ocf:/"),
         std::string("ocf://"),
         std::string("ocf://*"),
         std::string("ocf://") + std::string(OC_UUID_LEN, '1'),
         std::string("http:/") + uuid_str.data(),
         std::string(uuid_str.data()),
       }) {
    oc::RepPool pool{};
    encodeLink(anchor, [](CborEncoder &eps_array) {
      encodeStringEp(eps_array, newEndpointAddress());
    });
    auto rep = pool.ParsePayload();
    ASSERT_NE(nullptr, rep.get());
    handleResponse(rep.get(), device);
    EXPECT_EQ(ep, device->endpoint) << "anchor: " << anchor;
  }
}

TEST_F(TestObtDiscovery, ResponseForOtherDeviceIsIgnored)
{
  oc_uuid_t uuid1{};
  oc_gen_uuid(&uuid1);
  oc_device_t *device1 = oc_obt_cache_device(&uuid1, &endpoint_);
  ASSERT_NE(nullptr, device1);
  const oc_endpoint_t *ep1 = device1->endpoint;
  oc_uuid_t uuid2{};
  oc_gen_uuid(&uuid2);
  oc_device_t *device2 = oc_obt_cache_device(&uuid2, &endpoint_);
  ASSERT_NE(nullptr, device2);
  const oc_endpoint_t *ep2 = device2->endpoint;

  // the response to the request for device1 has the anchor of device2
  oc::RepPool pool{};
  encodeLink(anchorForUUID(uuid2), [](CborEncoder &eps_array) {
    encodeStringEp(eps_array, newEndpointAddress());
  });
  auto rep = pool.ParsePayload();
  ASSERT_NE(nullptr, rep.get());
  handleResponse(rep.get(), device1);
  EXPECT_EQ(ep1, device1->endpoint);
  EXPECT_EQ(ep2, device2->endpoint);
}

TEST_F(TestObtDiscovery, MulticastResponseOfNotOwnedDeviceIsIgnored)
{
  oc_uuid_t uuid{};
  oc_gen_uuid(&uuid);
  oc_device_t *device = oc_obt_cache_device(&uuid, &endpoint_);
  ASSERT_NE(nullptr, device);
  const oc_endpoint_t *ep = device->endpoint;

  oc::RepPool pool{};
  encodeLink(anchorForUUID(uuid), [](CborEncoder &eps_array) {
    encodeStringEp(eps_array, newEndpointAddress());
  });
  auto rep = pool.ParsePayload();
  ASSERT_NE(nullptr, rep.get());
  handleResponse(rep.get(), nullptr, /*multicast*/ true);
  EXPECT_EQ(ep, device->endpoint);
  EXPECT_EQ(nullptr, oc_obt_get_owned_device_handle(&uuid));
}

TEST_F(TestObtDiscovery, ResponseForFreedDeviceIsIgnored)
{
  oc_uuid_t uuid{};
  oc_gen_uuid(&uuid);
  oc_device_t *device = oc_obt_cache_device(&uuid, &endpoint_);
  ASSERT_NE(nullptr, device);
  oc_obt_free_device(device);

  oc::RepPool pool{};
  encodeLink(anchorForUUID(uuid), [](CborEncoder &eps_array) {
    encodeStringEp(eps_array, newEndpointAddress());
  });
  auto rep = pool.ParsePayload();
  ASSERT_NE(nullptr, rep.get());
  // the device is freed: the response must not use it (detected by ASan)
  handleResponse(rep.get(), device);
  EXPECT_EQ(nullptr, oc_obt_get_cached_device_handle(&uuid));
}

static bool
isGetEndpointsRequestForDevice(const oc_client_cb_t *cb, const void *user_data)
{
  return oc_obt_is_get_endpoints_handler(cb->handler.response) &&
         cb->user_data == user_data;
}

static bool
isGetEndpointsRequestWithoutDevice(const oc_client_cb_t *cb, const void *)
{
  return oc_obt_is_get_endpoints_handler(cb->handler.response) &&
         cb->user_data == nullptr;
}

TEST_F(TestObtDiscovery, FreeDeviceDetachesPendingRequest)
{
  oc_uuid_t uuid{};
  oc_gen_uuid(&uuid);
  oc_device_t *device = oc_obt_cache_device(&uuid, &endpoint_);
  ASSERT_NE(nullptr, device);
  ASSERT_TRUE(oc_obt_request_endpoints(device));
  EXPECT_NE(nullptr, oc_client_cb_find_by_filter(isGetEndpointsRequestForDevice,
                                                 device));

  oc_obt_free_device(device);
  EXPECT_EQ(nullptr, oc_client_cb_find_by_filter(isGetEndpointsRequestForDevice,
                                                 device));
  EXPECT_NE(nullptr, oc_client_cb_find_by_filter(
                       isGetEndpointsRequestWithoutDevice, nullptr));

  // the response to the detached request is ignored
  oc::TestDevice::PoolEventsMsV1(200ms);
  EXPECT_EQ(nullptr, oc_client_cb_find_by_filter(
                       isGetEndpointsRequestWithoutDevice, nullptr));
}

TEST_F(TestObtDiscovery, NoValidEndpointsKeepsCurrentEndpoints)
{
  oc_uuid_t uuid{};
  oc_gen_uuid(&uuid);
  oc_device_t *device = oc_obt_cache_device(&uuid, &endpoint_);
  ASSERT_NE(nullptr, device);
  const oc_endpoint_t *ep = device->endpoint;

  oc::RepPool pool{};
  encodeLink(anchorForUUID(uuid),
             [](CborEncoder &eps_array) { encodeIntEp(eps_array, 42); });
  auto rep = pool.ParsePayload();
  ASSERT_NE(nullptr, rep.get());
  handleResponse(rep.get(), device);
  EXPECT_EQ(ep, device->endpoint);
}

TEST_F(TestObtDiscovery, ShutdownDetachesPendingRequest)
{
  oc_uuid_t uuid{};
  oc_gen_uuid(&uuid);
  oc_device_t *device = oc_obt_cache_device(&uuid, &endpoint_);
  ASSERT_NE(nullptr, device);
  ASSERT_TRUE(oc_obt_request_endpoints(device));

  oc_obt_shutdown();
  EXPECT_EQ(nullptr, oc_client_cb_find_by_filter(isGetEndpointsRequestForDevice,
                                                 device));
  const oc_client_cb_t *cb =
    oc_client_cb_find_by_filter(isGetEndpointsRequestWithoutDevice, nullptr);
  ASSERT_NE(nullptr, cb);

  // a new device with the same UUID (possibly at the same address) is not
  // updated by the response to the old request
  oc_device_t *new_device = oc_obt_cache_device(&uuid, &endpoint_);
  ASSERT_NE(nullptr, new_device);
  const oc_endpoint_t *ep = new_device->endpoint;
  oc::RepPool pool{};
  encodeLink(anchorForUUID(uuid), [](CborEncoder &eps_array) {
    encodeStringEp(eps_array, newEndpointAddress());
  });
  auto rep = pool.ParsePayload();
  ASSERT_NE(nullptr, rep.get());
  handleResponse(rep.get(), static_cast<oc_device_t *>(cb->user_data));
  EXPECT_EQ(ep, new_device->endpoint);

  // the real response to the detached request is ignored
  oc::TestDevice::PoolEventsMsV1(200ms);
  EXPECT_EQ(nullptr, oc_client_cb_find_by_filter(
                       isGetEndpointsRequestWithoutDevice, nullptr));
  EXPECT_EQ(ep, new_device->endpoint);
}

#endif /* OC_SECURITY && OC_CLIENT && OC_DYNAMIC_ALLOCATION && OC_TEST */
