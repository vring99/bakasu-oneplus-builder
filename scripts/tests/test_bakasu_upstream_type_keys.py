"""Verify the upstream exact-key form against the pinned native validator."""
import os
from pathlib import Path
import runpy
import tempfile
import unittest


NATIVE_SOURCE = os.environ.get("BAKASU_PRO_TEST_SOURCE")
ROOT = Path(__file__).resolve().parents[2]
SOURCE = r"""
struct st_susfs_sus_type_hlist {
    struct hlist_node node;
    u32 type_value;
};
int susfs_add_sus_type(const char *secctx, u32 type_value) {
    struct st_susfs_sus_type_hlist *new_entry, *tmp_entry;
    struct hlist_node *tmp_hlist_node;
    int err = 0;
    mutex_lock(&susfs_mutex_lock_sus_type);
    hash_for_each_possible_safe(SUS_TYPE_HLIST, tmp_entry, tmp_hlist_node, node, type_value) {
        if (tmp_entry->type_value == type_value) {
            SUSFS_LOGE("secctx '%s', type_value '%u', was added before already\n",
                secctx, type_value);
            err = -EINVAL;
            goto unlock;
        }
    }
    new_entry = kzalloc(sizeof(struct st_susfs_sus_type_hlist), GFP_KERNEL);
    if (!new_entry) {
        err = -ENOMEM;
        goto unlock;
    }
    new_entry->type_value = type_value;
    hash_add_rcu(SUS_TYPE_HLIST, &new_entry->node, type_value);
unlock:
    mutex_unlock(&susfs_mutex_lock_sus_type);
    return err;
}
bool susfs_is_sus_type_rcu(u32 type_value) {
    struct st_susfs_sus_type_hlist *entry = NULL;
    hash_for_each_possible_rcu(SUS_TYPE_HLIST, entry, node, type_value) {
        if (entry->type_value == type_value)
            return true;
    }
    return false;
}
"""


@unittest.skipUnless(NATIVE_SOURCE, "private source not supplied")
class UpstreamTypeKeysTests(unittest.TestCase):
    def test_only_equivalent_upstream_form_passes_without_writes(self):
        native = runpy.run_path(str(Path(NATIVE_SOURCE) / "scripts/susfs_type_keys.py"))
        repair = runpy.run_path(str(ROOT / "scripts/check_bakasu_susfs_type_keys.py"))["repair"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "susfs.c"
            path.write_bytes(SOURCE.encode())
            for check in (False, True):
                result = repair(native, path, check)
                self.assertEqual(result["status"], "already_fixed_upstream")
                self.assertEqual(result["sha256_before"], result["sha256_after"])
                self.assertEqual(path.read_bytes(), SOURCE.encode())
            for old, new in (("err = -EINVAL", "err = 0"),
                             ("if (entry->type_value == type_value)", "if (true)"),
                             ("new_entry->type_value = type_value", "new_entry->type_value = 0")):
                path.write_bytes(SOURCE.replace(old, new).encode())
                with self.assertRaises(native["UnsupportedSource"]):
                    repair(native, path, True)
