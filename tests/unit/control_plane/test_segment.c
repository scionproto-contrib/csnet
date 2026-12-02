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

#include <cmocka.h>
#include <stdlib.h>

#include "common/path_segment.h"
#include "control_plane/segment.h"
#include "test_segment.h"

static struct scion_path_segment *make_empty_segment(void)
{
	struct scion_path_segment *seg = calloc(1, sizeof(*seg));
	return seg;
}

static void test_free_pathseglist_internal(void **)
{
	struct scion_path_segment_list list;
	list.length = 2;
	list.list = malloc(list.length * sizeof(*list.list));
	list.list[0] = make_empty_segment();
	list.list[1] = make_empty_segment();

	scion_free_pathseglist_internal(&list);
}

static void test_pathsegment_list_byte_size(void **)
{
	struct scion_path_segment_list list;
	list.length = 2;
	list.list = malloc(list.length * sizeof(*list.list));
	list.list[0] = make_empty_segment();
	list.list[1] = make_empty_segment();

	size_t expected
		= sizeof(list) + list.length * sizeof(struct scion_path_segment *) + list.length * sizeof(*list.list[0]);
	assert_int_equal(scion_pathsegment_list_byte_size(&list), expected);

	scion_free_pathseglist_internal(&list);
}

int run_segment_tests(void)
{
	const struct CMUnitTest tests[] = {
		cmocka_unit_test(test_free_pathseglist_internal),
		cmocka_unit_test(test_pathsegment_list_byte_size),
	};

	return cmocka_run_group_tests(tests, NULL, NULL);
}
