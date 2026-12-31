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

#include "api/oc_rep_internal.h"
#include "oc_obt.h"
#include "oc_rep.h"
#include "oc_uuid.h"
#include "security/oc_cred_util_internal.h"
#include "security/oc_obt_internal.h"
#include "tests/gtest/RepPool.h"

#include "gtest/gtest.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <string>

namespace {

constexpr const char *kSubjectUUID = "01234567-89ab-4cde-8fab-0123456789ab";

// insert an item that is not an object at the head of the array with the key
void
prependIntItem(oc_rep_t *rep, const std::string &key)
{
  for (; rep != nullptr; rep = rep->next) {
    if (rep->type == OC_REP_OBJECT_ARRAY &&
        oc_string_is_cstr_equal(&rep->name, key.c_str(), key.length())) {
      break;
    }
  }
  ASSERT_NE(nullptr, rep);
  oc_rep_t *item = oc_alloc_rep();
  ASSERT_NE(nullptr, item);
  item->type = OC_REP_INT;
  item->value.integer = 42;
  item->next = rep->value.object_array;
  rep->value.object_array = item;
}

} // namespace

TEST(TestObtUUIDStr, Valid)
{
  EXPECT_TRUE(oc_obt_is_uuid_str(kSubjectUUID, strlen(kSubjectUUID)));
  const std::string upper = "01234567-89AB-4CDE-8FAB-0123456789AB";
  EXPECT_TRUE(oc_obt_is_uuid_str(upper.c_str(), upper.length()));
}

TEST(TestObtUUIDStr, Invalid)
{
  EXPECT_FALSE(oc_obt_is_uuid_str(nullptr, 36));
  // not a hexadecimal digit
  std::string invalid = "g1234567-89ab-4cde-8fab-0123456789ab";
  EXPECT_FALSE(oc_obt_is_uuid_str(invalid.c_str(), invalid.length()));
  // missing separator
  invalid = "0123456789ab-4cde-8fab-0123456789ab-";
  EXPECT_FALSE(oc_obt_is_uuid_str(invalid.c_str(), invalid.length()));
  // a suffix
  invalid = std::string(kSubjectUUID) + "-extra";
  EXPECT_FALSE(oc_obt_is_uuid_str(invalid.c_str(), invalid.length()));
  // too short
  EXPECT_FALSE(oc_obt_is_uuid_str(kSubjectUUID, strlen(kSubjectUUID) - 1));
  // the wildcard
  EXPECT_FALSE(oc_obt_is_uuid_str("*", 1));
}

static void
encodeWildcardResource(CborEncoder &resources_array)
{
  oc_rep_object_array_start_item(resources);
  oc_rep_set_text_string(resources, wc, "*");
  oc_rep_object_array_end_item(resources);
}

static void
encodeResources(CborEncoder &aclist2_map, bool withSecondResource)
{
  oc_rep_set_array(aclist2, resources);
  oc_rep_object_array_start_item(resources);
  oc_rep_set_text_string(resources, href, "/a");
  oc_rep_object_array_end_item(resources);
  if (withSecondResource) {
    encodeWildcardResource(resources_array);
  }
  oc_rep_close_array(aclist2, resources);
}

static void
encodeACE(CborEncoder &aclist2_array, bool withSecondResource)
{
  oc_rep_object_array_start_item(aclist2);
  oc_rep_set_int(aclist2, aceid, 1);
  oc_rep_set_int(aclist2, permission, OC_PERM_RETRIEVE | OC_PERM_UPDATE);
  oc_rep_set_object(aclist2, subject);
  oc_rep_set_text_string(subject, uuid, kSubjectUUID);
  oc_rep_close_object(aclist2, subject);
  encodeResources(aclist2_map, withSecondResource);
  oc_rep_object_array_end_item(aclist2);
}

static void
encodeACL(bool withSecondResource)
{
  oc_rep_start_root_object();
  oc_rep_set_text_string(root, rowneruuid, kSubjectUUID);
  oc_rep_set_array(root, aclist2);
  encodeACE(aclist2_array, withSecondResource);
  oc_rep_close_array(root, aclist2);
  oc_rep_end_root_object();
  ASSERT_EQ(CborNoError, oc_rep_get_cbor_errno());
}

TEST(TestObtDecode, ACL)
{
  oc::RepPool pool{};
  encodeACL(true);
  auto rep = pool.ParsePayload();
  ASSERT_NE(nullptr, rep.get());

  oc_sec_acl_t *acl = oc_obt_decode_acl(rep.get());
  ASSERT_NE(nullptr, acl);
  auto *ace = static_cast<oc_sec_ace_t *>(oc_list_head(acl->subjects));
  ASSERT_NE(nullptr, ace);
  EXPECT_EQ(nullptr, ace->next);
  EXPECT_EQ(1, ace->aceid);
  EXPECT_EQ(OC_PERM_RETRIEVE | OC_PERM_UPDATE, ace->permission);
  EXPECT_EQ(2, oc_list_length(ace->resources));
  oc_obt_free_acl(acl);
}

TEST(TestObtDecode, ACLSkipsItemsThatAreNotObjects)
{
  oc::RepPool pool{};
  encodeACL(false);
  auto rep = pool.ParsePayload();
  ASSERT_NE(nullptr, rep.get());
  // the parser accepts only objects in an array of objects, the decoder must
  // not rely on it
  prependIntItem(rep.get(), "aclist2");
  oc_rep_t *aclist2 = rep.get();
  while (aclist2 != nullptr && aclist2->type != OC_REP_OBJECT_ARRAY) {
    aclist2 = aclist2->next;
  }
  ASSERT_NE(nullptr, aclist2);
  prependIntItem(aclist2->value.object_array->next->value.object, "resources");

  oc_sec_acl_t *acl = oc_obt_decode_acl(rep.get());
  ASSERT_NE(nullptr, acl);
  auto *ace = static_cast<oc_sec_ace_t *>(oc_list_head(acl->subjects));
  ASSERT_NE(nullptr, ace);
  EXPECT_EQ(nullptr, ace->next);
  EXPECT_EQ(1, oc_list_length(ace->resources));
  oc_obt_free_acl(acl);
}

template<typename EncodeSubject>
static oc_sec_acl_t *
decodeSubject(const EncodeSubject &encodeSubject)
{
  oc::RepPool pool{};
  oc_rep_start_root_object();
  oc_rep_set_array(root, aclist2);
  oc_rep_object_array_start_item(aclist2);
  oc_rep_set_object(aclist2, subject);
  encodeSubject(subject_map);
  oc_rep_close_object(aclist2, subject);
  oc_rep_object_array_end_item(aclist2);
  oc_rep_close_array(root, aclist2);
  oc_rep_end_root_object();
  EXPECT_EQ(CborNoError, oc_rep_get_cbor_errno());
  auto rep = pool.ParsePayload();
  return rep ? oc_obt_decode_acl(rep.get()) : nullptr;
}

TEST(TestObtDecode, ACLSubjectUUIDReplacedByRole)
{
  oc_sec_acl_t *acl = decodeSubject([](CborEncoder &subject_map) {
    oc_rep_set_text_string(subject, uuid, kSubjectUUID);
    oc_rep_set_text_string(subject, authority, "authority");
  });
  ASSERT_NE(nullptr, acl);
  auto *ace = static_cast<oc_sec_ace_t *>(oc_list_head(acl->subjects));
  ASSERT_NE(nullptr, ace);
  EXPECT_EQ(OC_SUBJECT_ROLE, ace->subject_type);
  EXPECT_EQ(nullptr, oc_string(ace->subject.role.role));
  EXPECT_STREQ("authority", oc_string(ace->subject.role.authority));
  oc_obt_free_acl(acl);
}

TEST(TestObtDecode, ACLSubjectRoleReplacedByUUID)
{
  oc_sec_acl_t *acl = decodeSubject([](CborEncoder &subject_map) {
    oc_rep_set_text_string(subject, role, "role");
    oc_rep_set_text_string(subject, authority, "authority");
    oc_rep_set_text_string(subject, uuid, kSubjectUUID);
  });
  ASSERT_NE(nullptr, acl);
  auto *ace = static_cast<oc_sec_ace_t *>(oc_list_head(acl->subjects));
  ASSERT_NE(nullptr, ace);
  EXPECT_EQ(OC_SUBJECT_UUID, ace->subject_type);
  oc_uuid_t uuid{};
  oc_str_to_uuid(kSubjectUUID, &uuid);
  EXPECT_TRUE(oc_uuid_is_equal(uuid, ace->subject.uuid));
  oc_obt_free_acl(acl);
}

TEST(TestObtDecode, ACLSubjectRepeatedRole)
{
  oc_sec_acl_t *acl = decodeSubject([](CborEncoder &subject_map) {
    oc_rep_set_text_string(subject, role, "first");
    oc_rep_set_text_string(subject, role, "second");
  });
  ASSERT_NE(nullptr, acl);
  auto *ace = static_cast<oc_sec_ace_t *>(oc_list_head(acl->subjects));
  ASSERT_NE(nullptr, ace);
  EXPECT_EQ(OC_SUBJECT_ROLE, ace->subject_type);
  EXPECT_STREQ("second", oc_string(ace->subject.role.role));
  oc_obt_free_acl(acl);
}

TEST(TestObtDecode, ACLSubjectConnection)
{
  oc_sec_acl_t *acl = decodeSubject([](CborEncoder &subject_map) {
    oc_rep_set_text_string(subject, role, "role");
    oc_rep_set_text_string(subject, conntype, "anon-clear");
  });
  ASSERT_NE(nullptr, acl);
  auto *ace = static_cast<oc_sec_ace_t *>(oc_list_head(acl->subjects));
  ASSERT_NE(nullptr, ace);
  EXPECT_EQ(OC_SUBJECT_CONN, ace->subject_type);
  EXPECT_EQ(OC_CONN_ANON_CLEAR, ace->subject.conn);
  oc_obt_free_acl(acl);
}

TEST(TestObtDecode, ACLSubjectSkipsNonString)
{
  oc_sec_acl_t *acl = decodeSubject([](CborEncoder &subject_map) {
    oc_rep_set_text_string(subject, conntype, "auth-crypt");
    oc_rep_set_int(subject, uuid, 42);
  });
  ASSERT_NE(nullptr, acl);
  auto *ace = static_cast<oc_sec_ace_t *>(oc_list_head(acl->subjects));
  ASSERT_NE(nullptr, ace);
  EXPECT_EQ(OC_SUBJECT_CONN, ace->subject_type);
  EXPECT_EQ(OC_CONN_AUTH_CRYPT, ace->subject.conn);
  oc_obt_free_acl(acl);
}

static void
encodeCreds()
{
  oc_rep_start_root_object();
  oc_rep_set_text_string(root, rowneruuid, kSubjectUUID);
  oc_rep_set_array(root, creds);
  oc_rep_object_array_start_item(creds);
  oc_rep_set_int(creds, credid, 7);
  oc_rep_set_int(creds, credtype, OC_CREDTYPE_PSK);
  oc_rep_set_text_string(creds, subjectuuid, kSubjectUUID);
  oc_rep_set_object(creds, privatedata);
  oc_rep_set_text_string(privatedata, encoding, OC_ENCODING_RAW_STR);
  // the last one of repeated items is used
  oc_rep_set_text_string(privatedata, data, "first");
  oc_rep_set_text_string(privatedata, data, "second");
  oc_rep_close_object(creds, privatedata);
  oc_rep_object_array_end_item(creds);
  oc_rep_close_array(root, creds);
  oc_rep_end_root_object();
  ASSERT_EQ(CborNoError, oc_rep_get_cbor_errno());
}

TEST(TestObtDecode, CredsSkipsItemsThatAreNotObjects)
{
  oc::RepPool pool{};
  encodeCreds();
  auto rep = pool.ParsePayload();
  ASSERT_NE(nullptr, rep.get());
  prependIntItem(rep.get(), "creds");

  oc_sec_creds_t *creds = oc_obt_decode_creds(rep.get());
  ASSERT_NE(nullptr, creds);
  auto *cred = static_cast<oc_sec_cred_t *>(oc_list_head(creds->creds));
  ASSERT_NE(nullptr, cred);
  EXPECT_EQ(nullptr, cred->next);
  EXPECT_EQ(7, cred->credid);
  EXPECT_EQ(OC_CREDTYPE_PSK, cred->credtype);
  EXPECT_STREQ("second", oc_string(cred->privatedata.data));
  oc_obt_free_creds(creds);
}

static void
encodePublicData(CborEncoder &creds_map)
{
  oc_rep_set_object(creds, publicdata);
  oc_rep_set_text_string(publicdata, encoding, OC_ENCODING_PEM_STR);
  oc_rep_set_text_string(publicdata, data, "first");
  const std::array<uint8_t, 3> value{ 0x01, 0x02, 0x03 };
  oc_rep_set_byte_string(publicdata, data, value.data(), value.size());
  oc_rep_close_object(creds, publicdata);
}

static void
encodePrivateBytes(CborEncoder &creds_map)
{
  oc_rep_set_object(creds, privatedata);
  const std::array<uint8_t, 2> key{ 0x01, 0x02 };
  oc_rep_set_byte_string(privatedata, data, key.data(), key.size());
  oc_rep_close_object(creds, privatedata);
}

static void
encodeRoleID(CborEncoder &creds_map)
{
  oc_rep_set_object(creds, roleid);
  oc_rep_set_int(roleid, role, 42);
  oc_rep_set_text_string(roleid, role, "first");
  oc_rep_set_text_string(roleid, role, "second");
  oc_rep_set_text_string(roleid, authority, "authority");
  oc_rep_close_object(creds, roleid);
}

TEST(TestObtDecode, CredsDataAndRole)
{
  oc::RepPool pool{};
  oc_rep_start_root_object();
  oc_rep_set_array(root, creds);
  oc_rep_object_array_start_item(creds);
  encodePublicData(creds_map);
  encodePrivateBytes(creds_map);
  encodeRoleID(creds_map);
  oc_rep_object_array_end_item(creds);
  oc_rep_close_array(root, creds);
  oc_rep_end_root_object();
  ASSERT_EQ(CborNoError, oc_rep_get_cbor_errno());
  auto rep = pool.ParsePayload();
  ASSERT_NE(nullptr, rep.get());

  oc_sec_creds_t *creds = oc_obt_decode_creds(rep.get());
  ASSERT_NE(nullptr, creds);
  auto *cred = static_cast<oc_sec_cred_t *>(oc_list_head(creds->creds));
  ASSERT_NE(nullptr, cred);
  EXPECT_EQ(2, oc_string_len(cred->privatedata.data));
#ifdef OC_PKI
  EXPECT_EQ(OC_ENCODING_PEM, cred->publicdata.encoding);
  EXPECT_EQ(3, oc_string_len(cred->publicdata.data));
#endif /* OC_PKI */
  // the value that is not a string is skipped, the last string is used
  EXPECT_STREQ("second", oc_string(cred->role.role));
  EXPECT_STREQ("authority", oc_string(cred->role.authority));
  oc_obt_free_creds(creds);
}

TEST(TestObtDecode, Empty)
{
  oc::RepPool pool{};
  oc_rep_start_root_object();
  oc_rep_set_text_string(root, rowneruuid, kSubjectUUID);
  oc_rep_end_root_object();
  auto rep = pool.ParsePayload();
  ASSERT_NE(nullptr, rep.get());

  oc_sec_acl_t *acl = oc_obt_decode_acl(rep.get());
  ASSERT_NE(nullptr, acl);
  EXPECT_EQ(0, oc_list_length(acl->subjects));
  oc_obt_free_acl(acl);

  oc_sec_creds_t *creds = oc_obt_decode_creds(rep.get());
  ASSERT_NE(nullptr, creds);
  EXPECT_EQ(0, oc_list_length(creds->creds));
  oc_obt_free_creds(creds);
}

#endif /* OC_SECURITY && OC_CLIENT && OC_DYNAMIC_ALLOCATION && OC_TEST */
