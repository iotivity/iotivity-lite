/******************************************************************
 *
 * Copyright (c) 2023 plgd.dev s.r.o.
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

#include "api/oc_rep_decode_cbor_internal.h"
#include "api/oc_rep_decode_internal.h"
#include "api/oc_rep_encode_cbor_internal.h"
#include "api/oc_rep_internal.h"
#include "oc_config.h"
#include "oc_helpers.h"
#include "port/oc_log_internal.h"
#include "tests/gtest/RepPool.h"
#include "tests/gtest/Utility.h"

#include "gtest/gtest.h"

#include <array>
#include <string>
#include <vector>

class TestRepDecodeCbor : public testing::Test {
public:
  void SetUp() override
  {
    oc_rep_set_pool(&rep_objects_);
#ifndef OC_DYNAMIC_ALLOCATION
    memset(rep_objects_alloc_, 0, OC_MAX_NUM_REP_OBJECTS * sizeof(char));
    memset(rep_objects_pool_, 0, OC_MAX_NUM_REP_OBJECTS * sizeof(oc_rep_t));
#endif /* !OC_DYNAMIC_ALLOCATION */
  }

private:
#ifdef OC_DYNAMIC_ALLOCATION
  oc_memb rep_objects_{ sizeof(oc_rep_t), 0, nullptr, nullptr, nullptr };
#else  /* !OC_DYNAMIC_ALLOCATION */
  char rep_objects_alloc_[OC_MAX_NUM_REP_OBJECTS];
  oc_rep_t rep_objects_pool_[OC_MAX_NUM_REP_OBJECTS];
  oc_memb rep_objects_{ sizeof(oc_rep_t), OC_MAX_NUM_REP_OBJECTS,
                        rep_objects_alloc_, (void *)rep_objects_pool_,
                        nullptr };
#endif /* OC_DYNAMIC_ALLOCATION */
};

TEST_F(TestRepDecodeCbor, DecodeRootNull)
{
  CborEncoder encoder;
  std::array<uint8_t, 1024> buffer{};
  cbor_encoder_init(&encoder, &buffer[0], buffer.size(), 0);

  ASSERT_EQ(CborNoError, cbor_encode_null(&encoder));
  const uint8_t *payload = &buffer[0];
  size_t size = cbor_encoder_get_buffer_size(&encoder, &buffer[0]);
  oc_rep_parse_result_t result{};
  ASSERT_EQ(CborNoError, oc_rep_parse_cbor(payload, size, &result));
  EXPECT_EQ(OC_REP_PARSE_RESULT_NULL, result.type);
}

TEST_F(TestRepDecodeCbor, DecodeRootEmptyArray)
{
  CborEncoder encoder;
  std::array<uint8_t, 1024> buffer{};
  cbor_encoder_init(&encoder, &buffer[0], buffer.size(), 0);

  CborEncoder array;
  ASSERT_EQ(CborNoError,
            cbor_encoder_create_array(&encoder, &array, CborIndefiniteLength));
  ASSERT_EQ(CborNoError, cbor_encoder_close_container(&encoder, &array));
  const uint8_t *payload = &buffer[0];
  size_t size = cbor_encoder_get_buffer_size(&encoder, &buffer[0]);
  oc_rep_parse_result_t result{};
  ASSERT_EQ(CborNoError, oc_rep_parse_cbor(payload, size, &result));
  EXPECT_EQ(OC_REP_PARSE_RESULT_EMPTY_ARRAY, result.type);
}

TEST_F(TestRepDecodeCbor, DecodeRootEmptyObject)
{
  CborEncoder encoder;
  std::array<uint8_t, 1024> buffer{};
  cbor_encoder_init(&encoder, &buffer[0], buffer.size(), 0);

  CborEncoder object;
  ASSERT_EQ(CborNoError,
            cbor_encoder_create_map(&encoder, &object, CborIndefiniteLength));
  ASSERT_EQ(CborNoError, cbor_encoder_close_container(&encoder, &object));
  const uint8_t *payload = &buffer[0];
  size_t size = cbor_encoder_get_buffer_size(&encoder, &buffer[0]);
  oc_rep_parse_result_t result{};
  ASSERT_EQ(CborNoError, oc_rep_parse_cbor(payload, size, &result));
  EXPECT_EQ(OC_REP_PARSE_RESULT_REP, result.type);
  EXPECT_EQ(nullptr, result.rep);
}

static int
parseCbor(const std::vector<uint8_t> &data, oc_rep_parse_result_t *result)
{
  // parse a copy, so that a read behind the payload is detected by the
  // sanitizers
  std::vector<uint8_t> payload(data);
  int err = oc_rep_parse_cbor(payload.data(), payload.size(), result);
  if (err == CborNoError && result->type == OC_REP_PARSE_RESULT_REP) {
    oc_free_rep(result->rep);
    result->rep = nullptr;
  }
  return err;
}

TEST_F(TestRepDecodeCbor, DecodeRootArray)
{
  oc_rep_parse_result_t result{};
  // [{"a": 1}, {"b": 2}] encoded in CBOR
  EXPECT_EQ(
    CborNoError,
    parseCbor({ 0x82, 0xa1, 0x61, 'a', 0x01, 0xa1, 0x61, 'b', 0x02 }, &result));
  EXPECT_EQ(OC_REP_PARSE_RESULT_REP, result.type);
}

TEST_F(TestRepDecodeCbor, DecodeRootArray_Invalid)
{
  oc_rep_parse_result_t result{};
  // an object with an integer key
  EXPECT_NE(CborNoError, parseCbor({ 0x81, 0xa1, 0x01, 0x02 }, &result));
  // an item that is not an object
  EXPECT_NE(CborNoError, parseCbor({ 0x81, 0x01 }, &result));
  EXPECT_NE(CborNoError, parseCbor({ 0x82, 0xa0, 0x01 }, &result));
}

TEST_F(TestRepDecodeCbor, DecodeObjectArray_Invalid)
{
  oc_rep_parse_result_t result{};
  // {"a": [{1: 2}]} encoded in CBOR
  EXPECT_NE(CborNoError,
            parseCbor({ 0xa1, 0x61, 'a', 0x81, 0xa1, 0x01, 0x02 }, &result));
  // {"a": [{"b": 1}, {2: 3}]} encoded in CBOR
  EXPECT_NE(CborNoError, parseCbor({ 0xa1, 0x61, 'a', 0x82, 0xa1, 0x61, 'b',
                                     0x01, 0xa1, 0x02, 0x03 },
                                   &result));
}

TEST_F(TestRepDecodeCbor, DecodeArray_InvalidLength)
{
  oc_rep_parse_result_t result{};
  // {"a": array of 0x7fffffff integers} with a single item
  EXPECT_NE(CborNoError,
            parseCbor({ 0xa1, 0x61, 'a', 0x9a, 0x7f, 0xff, 0xff, 0xff, 0x01 },
                      &result));
  // {"a": array of 0x7fffffff strings} with a single item
  EXPECT_NE(CborNoError, parseCbor({ 0xa1, 0x61, 'a', 0x9a, 0x7f, 0xff, 0xff,
                                     0xff, 0x61, 'b' },
                                   &result));
  // {"a": array of 3 integers} with 2 items
  EXPECT_NE(CborNoError,
            parseCbor({ 0xa1, 0x61, 'a', 0x83, 0x01, 0x02 }, &result));
}

TEST_F(TestRepDecodeCbor, DecodeArray_MixedTypes)
{
  oc_rep_parse_result_t result{};
  // {"a": [true, 1]} encoded in CBOR
  EXPECT_NE(CborNoError,
            parseCbor({ 0xa1, 0x61, 'a', 0x82, 0xf5, 0x01 }, &result));
  // {"a": [1, [2]]} encoded in CBOR
  EXPECT_NE(CborNoError,
            parseCbor({ 0xa1, 0x61, 'a', 0x82, 0x01, 0x81, 0x02 }, &result));
  // {"a": ["b", 5]} encoded in CBOR
  EXPECT_NE(CborNoError,
            parseCbor({ 0xa1, 0x61, 'a', 0x82, 0x61, 'b', 0x05 }, &result));
  // {"a": ["b", h'01']} encoded in CBOR
  EXPECT_NE(
    CborNoError,
    parseCbor({ 0xa1, 0x61, 'a', 0x82, 0x61, 'b', 0x41, 0x01 }, &result));
  // {"a": [1.5, 1]} encoded in CBOR
  EXPECT_NE(
    CborNoError,
    parseCbor({ 0xa1, 0x61, 'a', 0x82, 0xf9, 0x3e, 0x00, 0x01 }, &result));
  // {"a": [1, 2]} is valid
  EXPECT_EQ(CborNoError,
            parseCbor({ 0xa1, 0x61, 'a', 0x82, 0x01, 0x02 }, &result));
}

static std::vector<uint8_t>
nestedObjects(size_t depth)
{
  // {"a": {"a": ... {"a": 1} ... }} encoded in CBOR
  std::vector<uint8_t> data{};
  for (size_t i = 0; i < depth; ++i) {
    data.insert(data.end(), { 0xa1, 0x61, 'a' });
  }
  data.push_back(0x01);
  return data;
}

static std::vector<uint8_t>
nestedArrays(size_t depth)
{
  // {"a": [{"a": [ ... {"a": 1} ... ]}]} encoded in CBOR
  std::vector<uint8_t> data{};
  for (size_t i = 0; i < depth; ++i) {
    data.insert(data.end(), { 0xa1, 0x61, 'a', 0x81 });
  }
  data.insert(data.end(), { 0xa1, 0x61, 'a', 0x01 });
  return data;
}

TEST_F(TestRepDecodeCbor, DecodeNested)
{
  oc_rep_parse_result_t result{};
  EXPECT_EQ(CborNoError,
            parseCbor(nestedObjects(OC_REP_MAX_NESTING_DEPTH), &result));
  EXPECT_EQ(CborErrorNestingTooDeep,
            parseCbor(nestedObjects(OC_REP_MAX_NESTING_DEPTH + 1), &result));
  EXPECT_EQ(CborErrorNestingTooDeep, parseCbor(nestedObjects(1000), &result));
  // an object of an array is another level of nesting:
  // nestedArrays(n) has 2 * n + 1 containers
  static_assert(OC_REP_MAX_NESTING_DEPTH % 2 == 0);
  EXPECT_EQ(CborNoError,
            parseCbor(nestedArrays(OC_REP_MAX_NESTING_DEPTH / 2 - 1), &result));
  EXPECT_EQ(CborErrorNestingTooDeep,
            parseCbor(nestedArrays(OC_REP_MAX_NESTING_DEPTH / 2), &result));
  EXPECT_EQ(CborErrorNestingTooDeep, parseCbor(nestedArrays(1000), &result));
}

TEST_F(TestRepDecodeCbor, DecodeNestedInArray)
{
  // {"a": [1, [[ ... [1] ... ]]]}: the items of an array are counted with the
  // nesting limit
  std::vector<uint8_t> data{ 0xa1, 0x61, 'a', 0x82, 0x01 };
  for (int i = 0; i < 1000; ++i) {
    data.push_back(0x81);
  }
  data.push_back(0x01);
  oc_rep_parse_result_t result{};
  EXPECT_EQ(CborErrorNestingTooDeep, parseCbor(data, &result));
}

#ifdef OC_DYNAMIC_ALLOCATION

TEST_F(TestRepDecodeCbor, DecodeLongList)
{
  // {"a0": 0, "a1": 1, ...} with many properties, the list is freed without
  // recursion
  std::vector<uint8_t> data{ 0xbf };
  for (int i = 0; i < 20000; ++i) {
    data.insert(data.end(), { 0x61, 'a', 0x01 });
  }
  data.push_back(0xff);
  oc_rep_parse_result_t result{};
  EXPECT_EQ(CborNoError, parseCbor(data, &result));
}

#endif /* OC_DYNAMIC_ALLOCATION */
