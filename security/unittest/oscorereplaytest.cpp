/******************************************************************
 *
 * Copyright 2026 plgd.dev s.r.o. All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"),
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 ******************************************************************/

#include "oc_config.h"

#if defined(OC_SECURITY) && defined(OC_OSCORE)

#include "security/oc_oscore_context_internal.h"

#include "gtest/gtest.h"

TEST(TestOSCOREReplayWindow, Empty)
{
  oc_oscore_context_t ctx{};
  EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, 0));
  EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, 42));
}

TEST(TestOSCOREReplayWindow, Replay)
{
  oc_oscore_context_t ctx{};
  oc_oscore_replay_window_update(&ctx, 0);
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, 0));
  EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, 1));

  oc_oscore_replay_window_update(&ctx, 40);
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, 40));
  // reordered requests inside the window are accepted once
  EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, 39));
  oc_oscore_replay_window_update(&ctx, 39);
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, 39));
  // older than the window
  EXPECT_TRUE(
    oc_oscore_replay_window_check(&ctx, 40 - OSCORE_REPLAY_WINDOW_SIZE));
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, 0));
  EXPECT_FALSE(
    oc_oscore_replay_window_check(&ctx, 40 - OSCORE_REPLAY_WINDOW_SIZE + 1));
}

TEST(TestOSCOREReplayWindow, SlideWindow)
{
  oc_oscore_context_t ctx{};
  oc_oscore_replay_window_update(&ctx, 40);
  // many newer requests do not make the old request valid again
  for (uint64_t piv = 41; piv < 41 + 2 * OSCORE_REPLAY_WINDOW_SIZE; ++piv) {
    EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, piv));
    oc_oscore_replay_window_update(&ctx, piv);
    EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, 40));
  }
  // all requests in the window are remembered
  uint64_t highest = 40 + 2 * OSCORE_REPLAY_WINDOW_SIZE;
  for (uint64_t i = 0; i < OSCORE_REPLAY_WINDOW_SIZE; ++i) {
    EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, highest - i));
  }

  // a large jump clears the window
  oc_oscore_replay_window_update(&ctx, highest + 1000);
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, highest + 1000));
  EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, highest + 999));
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, highest));
}

TEST(TestOSCOREReplayWindow, CheckDoesNotUpdate)
{
  oc_oscore_context_t ctx{};
  oc_oscore_replay_window_update(&ctx, 40);
  // checks of requests that fail the verification do not change the window
  for (uint64_t piv = 41; piv < 41 + 2 * OSCORE_REPLAY_WINDOW_SIZE; ++piv) {
    EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, piv));
  }
  EXPECT_TRUE(oc_oscore_replay_window_check(&ctx, 40));
  EXPECT_FALSE(oc_oscore_replay_window_check(&ctx, 41));
}

#endif /* OC_SECURITY && OC_OSCORE */
