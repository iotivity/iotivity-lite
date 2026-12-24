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

#include "util/oc_features.h"

#ifdef OC_JSON_ENCODER

#include "api/oc_rep_decode_internal.h"
#include "api/oc_rep_decode_json_internal.h"
#include "api/oc_rep_encode_json_internal.h"
#include "api/oc_rep_internal.h"
#include "oc_helpers.h"
#include "port/oc_log_internal.h"
#include "tests/gtest/RepPool.h"
#include "tests/gtest/Utility.h"

#include "gtest/gtest.h"
#include <string>
#include <string_view>

class TestRepDecodeJson : public testing::Test {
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

static int
parseJsonToRep(const std::string &json, oc_rep_parse_result_t *result)
{
  auto jsonObj =
    oc::GetVector<uint8_t>(std::string("{\"json\": ") + json + "}", true);
  return oc_rep_parse_json(jsonObj.data(), jsonObj.size(), result);
}

static oc::oc_rep_unique_ptr
parseJson(const std::string &json)
{
  oc_rep_parse_result_t result{};
  EXPECT_EQ(CborNoError, parseJsonToRep(json, &result));
  return oc::oc_rep_unique_ptr(result.rep, &oc_free_rep);
}

TEST_F(TestRepDecodeJson, DecodeRootEmptyArray)
{
  std::string emptyArray = "[]";
  auto json = oc::GetVector<uint8_t>(emptyArray, true);
  oc_rep_parse_result_t result{};
  ASSERT_EQ(CborNoError, oc_rep_parse_json(json.data(), json.size(), &result));
  EXPECT_EQ(OC_REP_PARSE_RESULT_EMPTY_ARRAY, result.type);
}

TEST_F(TestRepDecodeJson, DecodeRootEmptyObject)
{
  std::string emptyObject = "{}";
  auto json = oc::GetVector<uint8_t>(emptyObject, true);
  oc_rep_parse_result_t result{};
  ASSERT_EQ(CborNoError, oc_rep_parse_json(json.data(), json.size(), &result));
  EXPECT_EQ(OC_REP_PARSE_RESULT_REP, result.type);
  EXPECT_EQ(nullptr, result.rep);
}

TEST_F(TestRepDecodeJson, DecodeNull)
{
  auto jsonRep = parseJson("null");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_NIL, jsonRep->type);
}

TEST_F(TestRepDecodeJson, DecodeBoolean)
{
  auto jsonRep = parseJson("true");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_BOOL, jsonRep->type);
  EXPECT_EQ(true, jsonRep->value.boolean);

  jsonRep = parseJson("false");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_BOOL, jsonRep->type);
  EXPECT_EQ(false, jsonRep->value.boolean);
}

TEST_F(TestRepDecodeJson, Decode_InvalidPrimitive)
{
  oc_rep_parse_result_t result{};
  ASSERT_NE(CborNoError, parseJsonToRep("", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("n", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("nil", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("NULL", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("nnull", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("nulll", &result));

  ASSERT_NE(CborNoError, parseJsonToRep("t", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("TRUE", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("ttrue", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("truee", &result));

  ASSERT_NE(CborNoError, parseJsonToRep("f", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("FALSE", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("ffalse", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("falsee", &result));
}

static int
parseRawJson(const std::string &json)
{
  auto data = oc::GetVector<uint8_t>(json, true);
  oc_rep_parse_result_t result{};
  int err = oc_rep_parse_json(data.data(), data.size(), &result);
  if (err == CborNoError && result.type == OC_REP_PARSE_RESULT_REP) {
    oc_free_rep(result.rep);
  }
  return err;
}

TEST_F(TestRepDecodeJson, DecodeObject_InvalidMembers)
{
  // a member without a value
  EXPECT_NE(CborNoError, parseRawJson(R"({"a": 1, "b"})"));
  EXPECT_NE(CborNoError, parseRawJson(R"({"x": {"a": 1, "b"}})"));
  // a member without a key
  EXPECT_NE(CborNoError, parseRawJson(R"({"x": 1, {"a": 1}})"));
  EXPECT_NE(CborNoError, parseRawJson(R"({"x": {"y": 1, {"a": 1}}})"));
  EXPECT_NE(CborNoError, parseRawJson(R"({"x": 1, [1, 2]})"));
  EXPECT_NE(CborNoError, parseRawJson(R"({"x": {"y": 1, [1, 2]}})"));
  // a root that is not an object or an array
  EXPECT_NE(CborNoError, parseRawJson(R"("abc")"));
  // valid objects
  EXPECT_EQ(CborNoError, parseRawJson(R"({"a": 1, "b": 2})"));
  EXPECT_EQ(CborNoError, parseRawJson(R"({"x": {"a": 1, "b": [1, 2]}})"));
}

TEST_F(TestRepDecodeJson, DecodeString)
{
  auto jsonRep = parseJson(R"("Hello World")");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_STRING, jsonRep->type);
  EXPECT_STREQ("Hello World", oc_string(jsonRep->value.string));
}

// {"json": []}
// empty array is parsed as null
TEST_F(TestRepDecodeJson, DecodeEmptyArray)
{
  auto jsonRep = parseJson("[]");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_NIL, jsonRep->type);
}

// arrays of nulls are not supported and are parsed as null
// {"json": [null, null, null]}
TEST_F(TestRepDecodeJson, DecodeNullArray)
{
  auto jsonRep = parseJson("[null, null, null]");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_NIL, jsonRep->type);
}

TEST_F(TestRepDecodeJson, DecodeNullArray_InvalidValues)
{
  oc_rep_parse_result_t result{};
  ASSERT_NE(CborNoError, parseJsonToRep("[null, true]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[null, false]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[null, 123]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[null, \"string\"]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[null, {}]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[null, []]", &result));
}

TEST_F(TestRepDecodeJson, DecodeBoolArray)
{
  auto jsonRep = parseJson("[true, true, false, true]");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_BOOL_ARRAY, jsonRep->type);
  ASSERT_EQ(4, oc_bool_array_size(jsonRep->value.array));
  EXPECT_TRUE(oc_bool_array(jsonRep->value.array)[0]);
  EXPECT_TRUE(oc_bool_array(jsonRep->value.array)[1]);
  EXPECT_FALSE(oc_bool_array(jsonRep->value.array)[2]);
  EXPECT_TRUE(oc_bool_array(jsonRep->value.array)[3]);
}

TEST_F(TestRepDecodeJson, DecodeBoolArray_InvalidValues)
{
  oc_rep_parse_result_t result{};
  ASSERT_NE(CborNoError, parseJsonToRep("[t]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[true, TRUE]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[true, truy]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[TRUE, true]", &result));

  ASSERT_NE(CborNoError, parseJsonToRep("[f]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[false, FALSE]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[false, falsy]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[FALSE, false]", &result));

  ASSERT_NE(CborNoError, parseJsonToRep("[true, null]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[true, 123]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[true, \"string\"]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[true, {}]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[true, []]", &result));
}

TEST_F(TestRepDecodeJson, DecodeIntArray)
{
  auto jsonRep = parseJson("[0, 42, -1337]");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_INT_ARRAY, jsonRep->type);
  ASSERT_EQ(3, oc_int_array_size(jsonRep->value.array));
  EXPECT_EQ(0, oc_int_array(jsonRep->value.array)[0]);
  EXPECT_EQ(42, oc_int_array(jsonRep->value.array)[1]);
  EXPECT_EQ(-1337, oc_int_array(jsonRep->value.array)[2]);
}

TEST_F(TestRepDecodeJson, DecodeIntArray_InvalidValues)
{
  oc_rep_parse_result_t result{};
  std::string intTooLarge = std::to_string(INT64_MAX) + "0";
  ASSERT_NE(CborNoError, parseJsonToRep("[" + intTooLarge + "]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[1, " + intTooLarge + "]", &result));

  std::string intTooSmall = std::to_string(INT64_MIN) + "0";
  ASSERT_NE(CborNoError, parseJsonToRep("[" + intTooSmall + "]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[1, " + intTooSmall + "]", &result));

  ASSERT_NE(CborNoError, parseJsonToRep("[1, null]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[1, true]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[1, \"string\"]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[1, {}]", &result));
  ASSERT_NE(CborNoError, parseJsonToRep("[1, []]", &result));
}

TEST_F(TestRepDecodeJson, DecodeStringArray)
{
  auto jsonRep = parseJson(R"(["This", "is", "a", "test"])");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_STRING_ARRAY, jsonRep->type);
  ASSERT_EQ(4, oc_string_array_get_allocated_size(jsonRep->value.array));
  EXPECT_STREQ("This", oc_string_array_get_item(jsonRep->value.array, 0));
  EXPECT_STREQ("is", oc_string_array_get_item(jsonRep->value.array, 1));
  EXPECT_STREQ("a", oc_string_array_get_item(jsonRep->value.array, 2));
  EXPECT_STREQ("test", oc_string_array_get_item(jsonRep->value.array, 3));
}

TEST_F(TestRepDecodeJson, DecodeStringArray_Truncate)
{
  // STRING_ARRAY_ITEM_MAX_LEN is the maximum length of a string array item
  // without null terminator
  auto tooLong = std::string(STRING_ARRAY_ITEM_MAX_LEN, 'a');
  auto jsonRep = parseJson("[\"" + tooLong + "\"]");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_STRING_ARRAY, jsonRep->type);
  ASSERT_EQ(1, oc_string_array_get_allocated_size(jsonRep->value.array));
  EXPECT_STREQ(std::string(STRING_ARRAY_ITEM_MAX_LEN - 1, 'a').c_str(),
               oc_string_array_get_item(jsonRep->value.array, 0));
}

TEST_F(TestRepDecodeJson, DecodeStringArray_InvalidValues)
{
  oc_rep_parse_result_t result{};
  ASSERT_NE(CborNoError, parseJsonToRep(R"(["str", null])", &result));
  ASSERT_NE(CborNoError, parseJsonToRep(R"(["str", true])", &result));
  ASSERT_NE(CborNoError, parseJsonToRep(R"(["str", 1])", &result));
  ASSERT_NE(CborNoError, parseJsonToRep(R"(["str", []])", &result));
  ASSERT_NE(CborNoError, parseJsonToRep(R"(["str", {}])", &result));
}

TEST_F(TestRepDecodeJson, DecodeArray_InvalidValues)
{
  // arrays of arrays are not supported
  oc_rep_parse_result_t result{};
  ASSERT_NE(CborNoError, parseJsonToRep(R"([[]])", &result));
  ASSERT_NE(CborNoError,
            parseJsonToRep(R"([[true, false], [true, false]])", &result));
}

TEST_F(TestRepDecodeJson, DecodeEmptyObject)
{
  auto jsonRep = parseJson("{}");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_OBJECT, jsonRep->type);
}

TEST_F(TestRepDecodeJson, DecodeEmptyKeyObject)
{
  auto jsonRep = parseJson(R"({"": null})");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_OBJECT, jsonRep->type);
}

TEST_F(TestRepDecodeJson, DecodeObjectWithPrimitiveValues)
{
  auto jsonRep = parseJson(
    R"({"null": null, "bool": true, "int": 42, "string": "Hello World"})");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_OBJECT, jsonRep->type);

  bool is_null = false;
  ASSERT_TRUE(oc_rep_is_null(jsonRep->value.object, "null", &is_null));
  EXPECT_TRUE(is_null);

  bool value = false;
  ASSERT_TRUE(oc_rep_get_bool(jsonRep->value.object, "bool", &value));
  EXPECT_TRUE(value);

  int64_t i = 0;
  ASSERT_TRUE(oc_rep_get_int(jsonRep->value.object, "int", &i));
  EXPECT_EQ(42, i);

  char *s = nullptr;
  size_t size = 0;
  ASSERT_TRUE(oc_rep_get_string(jsonRep->value.object, "string", &s, &size));
  ASSERT_EQ(std::string("Hello World").length(), size);
  EXPECT_STREQ("Hello World", s);
}

TEST_F(TestRepDecodeJson, DecodeObjectWithArrays)
{
  auto jsonRep = parseJson(
    R"({"intArray": [1, 42, 1337], "boolArray": [false,true,false,false], )"
    R"("stringArray": ["This", "is", "a", "test"]})");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_OBJECT, jsonRep->type);

  int64_t *intArray = nullptr;
  size_t size = 0;
  ASSERT_TRUE(
    oc_rep_get_int_array(jsonRep->value.object, "intArray", &intArray, &size));
  ASSERT_EQ(3, size);
  EXPECT_EQ(1, intArray[0]);
  EXPECT_EQ(42, intArray[1]);
  EXPECT_EQ(1337, intArray[2]);

  bool *boolArray = nullptr;
  size = 0;
  ASSERT_TRUE(oc_rep_get_bool_array(jsonRep->value.object, "boolArray",
                                    &boolArray, &size));
  ASSERT_EQ(4, size);
  EXPECT_FALSE(boolArray[0]);
  EXPECT_TRUE(boolArray[1]);
  EXPECT_FALSE(boolArray[2]);
  EXPECT_FALSE(boolArray[3]);

  oc_string_array_t str_array{};
  size = 0;
  ASSERT_TRUE(oc_rep_get_string_array(jsonRep->value.object, "stringArray",
                                      &str_array, &size));
  EXPECT_STREQ("This", oc_string_array_get_item(str_array, 0));
  EXPECT_STREQ("is", oc_string_array_get_item(str_array, 1));
  EXPECT_STREQ("a", oc_string_array_get_item(str_array, 2));
  EXPECT_STREQ("test", oc_string_array_get_item(str_array, 3));
}

TEST_F(TestRepDecodeJson, DecodeObjectWithObjects)
{
  auto jsonRep = parseJson(
    R"({"empty": {}, "first_layer": {"second_layer": {"first_value": 13, "second_value": ["Hello", "World"]}}})");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_OBJECT, jsonRep->type);

  oc_rep_t *empty = nullptr;
  ASSERT_TRUE(oc_rep_get_object(jsonRep->value.object, "empty", &empty));
  ASSERT_EQ(nullptr, empty);

  oc_rep_t *first_layer = nullptr;
  ASSERT_TRUE(
    oc_rep_get_object(jsonRep->value.object, "first_layer", &first_layer));
  ASSERT_NE(nullptr, first_layer);
  ASSERT_EQ(OC_REP_OBJECT, first_layer->type);

  int64_t i = 0;
  ASSERT_TRUE(oc_rep_get_int(first_layer->value.object, "first_value", &i));
  EXPECT_EQ(13, i);

  oc_string_array_t str_array{};
  size_t size = 0;
  ASSERT_TRUE(oc_rep_get_string_array(first_layer->value.object, "second_value",
                                      &str_array, &size));
  ASSERT_EQ(2, size);
  EXPECT_STREQ("Hello", oc_string_array_get_item(str_array, 0));
  EXPECT_STREQ("World", oc_string_array_get_item(str_array, 1));
}

TEST_F(TestRepDecodeJson, DecodeObject_InvalidKey)
{
  oc_rep_parse_result_t result{};
  ASSERT_NE(CborNoError, parseJsonToRep(R"({null: null})", &result));
  ASSERT_NE(CborNoError, parseJsonToRep(R"({true: false})", &result));
  ASSERT_NE(CborNoError, parseJsonToRep(R"({1: 2})", &result));
  ASSERT_NE(CborNoError, parseJsonToRep(R"({[]: []})", &result));
  ASSERT_NE(CborNoError, parseJsonToRep(R"({{}: {}})", &result));
}

TEST_F(TestRepDecodeJson, DecodeObjectArray)
{
  auto jsonRep = parseJson(
    R"([{"bool": false}, {"int": 1337}, {"stringArray": ["This", "is", "a", "test"]}])");
  ASSERT_NE(nullptr, jsonRep.get());
  ASSERT_EQ(OC_REP_OBJECT_ARRAY, jsonRep->type);

  oc_rep_t *boolObject = nullptr;
  oc_rep_t *intObject = nullptr;
  oc_rep_t *stringArrayObject = nullptr;
  for (oc_rep_t *objects = jsonRep->value.object_array; objects != nullptr;
       objects = objects->next) {
    oc_rep_t *obj = objects->value.object;
    if (std::string(oc_string(obj->name)) == "bool") {
      boolObject = obj;
      continue;
    }
    if (std::string(oc_string(obj->name)) == "int") {
      intObject = obj;
      continue;
    }
    if (std::string(oc_string(obj->name)) == "stringArray") {
      stringArrayObject = obj;
      continue;
    }
    ASSERT_FALSE(true) << "Unexpected object: " << oc_string(obj->name);
  }
  ASSERT_NE(nullptr, boolObject);
  ASSERT_NE(nullptr, intObject);
  ASSERT_NE(nullptr, stringArrayObject);

  bool value{};
  ASSERT_TRUE(oc_rep_get_bool(boolObject, "bool", &value));
  EXPECT_FALSE(value);

  int64_t i = 0;
  ASSERT_TRUE(oc_rep_get_int(intObject, "int", &i));
  EXPECT_EQ(1337, i);

  oc_string_array_t str_array{};
  size_t size = 0;
  ASSERT_TRUE(oc_rep_get_string_array(stringArrayObject, "stringArray",
                                      &str_array, &size));
  ASSERT_EQ(4, size);
  EXPECT_STREQ("This", oc_string_array_get_item(str_array, 0));
  EXPECT_STREQ("is", oc_string_array_get_item(str_array, 1));
  EXPECT_STREQ("a", oc_string_array_get_item(str_array, 2));
  EXPECT_STREQ("test", oc_string_array_get_item(str_array, 3));
}

TEST_F(TestRepDecodeJson, DecodeObjectArray_InvalidValues)
{
  oc_rep_parse_result_t result{};
  ASSERT_NE(CborNoError, parseJsonToRep(R"([{}, null])", &result));
  ASSERT_NE(CborNoError, parseJsonToRep(R"([{}, true])", &result));
  ASSERT_NE(CborNoError, parseJsonToRep(R"([{}, 1])", &result));
  ASSERT_NE(CborNoError, parseJsonToRep(R"([{}, "str"])", &result));
  ASSERT_NE(CborNoError, parseJsonToRep(R"([{}, []])", &result));
}

TEST_F(TestRepDecodeJson, Decode_InvalidJson)
{
  std::string json = R"({"json":: )";
  auto jsonObj = oc::GetVector<uint8_t>(json, true);
  oc_rep_parse_result_t result{};
  ASSERT_NE(CborNoError,
            oc_rep_parse_json(jsonObj.data(), jsonObj.size(), &result));
}

TEST_F(TestRepDecodeJson, DecodeRootObjectArray_InvalidKey)
{
  for (const char *json : {
         R"([{2:3}])",
         R"([{"a":1},{2:3}])",
         R"([{"a":[{2:3}]}])",
       }) {
    auto jsonObj = oc::GetVector<uint8_t>(json, true);
    oc_rep_parse_result_t result{};
    EXPECT_NE(CborNoError,
              oc_rep_parse_json(jsonObj.data(), jsonObj.size(), &result))
      << json;
  }
}

TEST_F(TestRepDecodeJson, DecodeRootArray_FailTrailingData)
{
  for (const char *json : {
         R"([]x)",
         R"([{}]x)",
       }) {
    auto jsonObj = oc::GetVector<uint8_t>(json, true);
    oc_rep_parse_result_t result{};
    int err = oc_rep_parse_json(jsonObj.data(), jsonObj.size(), &result);
    EXPECT_NE(CborNoError, err) << json;
    if (err == CborNoError && result.type == OC_REP_PARSE_RESULT_REP) {
      oc_free_rep(result.rep);
    }
  }
}

TEST_F(TestRepDecodeJson, DecodeNested)
{
  auto nested = [](size_t depth) {
    std::string json{};
    for (size_t i = 0; i < depth; ++i) {
      json += R"({"a":)";
    }
    json += "1";
    json += std::string(depth, '}');
    return json;
  };
  oc_rep_parse_result_t result{};
  auto json = oc::GetVector<uint8_t>(nested(OC_REP_MAX_NESTING_DEPTH), true);
  ASSERT_EQ(CborNoError, oc_rep_parse_json(json.data(), json.size(), &result));
  oc_free_rep(result.rep);
  json = oc::GetVector<uint8_t>(nested(OC_REP_MAX_NESTING_DEPTH + 1), true);
  EXPECT_EQ(CborErrorNestingTooDeep,
            oc_rep_parse_json(json.data(), json.size(), &result));
  json = oc::GetVector<uint8_t>(nested(1000), true);
  EXPECT_EQ(CborErrorNestingTooDeep,
            oc_rep_parse_json(json.data(), json.size(), &result));

  // an array is a level of nesting regardless of the type of its items
  auto nestedArray = [](size_t depth, std::string_view array) {
    std::string json{};
    for (size_t i = 0; i < depth; ++i) {
      json += R"({"a":)";
    }
    json += array;
    json += std::string(depth, '}');
    return json;
  };
  for (const char *array : { "[]", "[1]", "[true]", R"(["x"])", R"([{}])" }) {
    // the objects and the array are at the limit
    size_t objects = OC_REP_MAX_NESTING_DEPTH - 1;
    if (std::string(array) == R"([{}])") {
      --objects;
    }
    json = oc::GetVector<uint8_t>(nestedArray(objects, array), true);
    oc_rep_parse_result_t ok{};
    ASSERT_EQ(CborNoError, oc_rep_parse_json(json.data(), json.size(), &ok))
      << array;
    if (ok.type == OC_REP_PARSE_RESULT_REP) {
      oc_free_rep(ok.rep);
    }
    json = oc::GetVector<uint8_t>(nestedArray(objects + 1, array), true);
    EXPECT_EQ(CborErrorNestingTooDeep,
              oc_rep_parse_json(json.data(), json.size(), &result))
      << array;
  }
}

TEST_F(TestRepDecodeJson, DecodeMultipleRootValues_Fail)
{
  for (const char *json : {
         R"({} {})",
         R"({"a":1} {"b":2})",
         R"({} true)",
         R"({"a":1} "b")",
         R"([] 1)",
         R"([{"a":1}] [{"b":2}])",
         R"([{"a":1}] {"b":2})",
       }) {
    auto jsonObj = oc::GetVector<uint8_t>(json, true);
    oc_rep_parse_result_t result{};
    int err = oc_rep_parse_json(jsonObj.data(), jsonObj.size(), &result);
    EXPECT_NE(CborNoError, err) << json;
    if (err == CborNoError && result.type == OC_REP_PARSE_RESULT_REP) {
      oc_free_rep(result.rep);
    }
  }
}

#endif /* OC_JSON_ENCODER */
