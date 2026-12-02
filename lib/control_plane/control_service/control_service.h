// Copyright 2026 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#pragma once

#include <stdbool.h>

#include "common/isd_as.h"

struct scion_split_segments {
	bool has_up;
	scion_ia up_src;
	scion_ia up_dst;
	bool has_core;
	scion_ia core_src;
	scion_ia core_dst;
	bool has_down;
	scion_ia down_src;
	scion_ia down_dst;
};

/*
 * Splits the lookup of the segments of a path into up, core and down segment lookups, see control_service.c.
 */
int scion_split_segments(
	scion_ia src, bool src_is_core, scion_ia dst, bool dst_is_core, struct scion_split_segments *split_seg);
