/* Check the all-app UID predicate without kernel headers or a device. */
#include "../rs/third_party/rkp-mfr-auto-match/source/lkm/kernel/rkpvb_apps.h"

struct uid_case {
	unsigned int uid;
	int expected;
};

// Return a one-based failing case, or zero when every profile/range boundary passes.
int main(void)
{
	static const struct uid_case cases[] = {
		{ 0, 0 }, { 9999, 0 }, { 10000, 1 }, { 19999, 1 },
		{ 20000, 1 }, { 29999, 1 }, { 30000, 0 }, { 89999, 0 },
		{ 90000, 1 }, { 99999, 1 }, { 100000, 0 }, { 109999, 0 },
		{ 110000, 1 }, { 119999, 1 }, { 120000, 1 }, { 129999, 1 },
		{ 190000, 1 }, { 199999, 1 }, { 200000, 0 },
	};
	unsigned int i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
		if (rkpvb_all_app_uid(cases[i].uid) != cases[i].expected)
			return i + 1;
	return 0;
}
