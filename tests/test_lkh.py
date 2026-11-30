"""Unit tests for Logical Key Hierarchy (LKH) O(log N) tree-based rekeying."""

import math
import random
import unittest

from src.lkh_tree import (
    LkhClient,
    LkhError,
    LkhTree,
    parse_rekey_package,
    serialise_rekey_package,
)


BRANCH = "factory/line3/motor"


class LkhTreeTests(unittest.TestCase):
    def test_lkh_tree_construction_and_path_keys(self):
        members = ["dev1", "dev2", "dev3", "dev4"]
        tree = LkhTree(BRANCH, members)
        self.assertEqual(tree.members, set(members))
        self.assertEqual(tree.key_version, 1)

        root_key = tree.get_root_key()
        self.assertEqual(len(root_key), 32)

        for m in members:
            path_keys = tree.get_path_keys(m)
            # For 4 members in balanced binary tree, depth is 2 (3 nodes on path: leaf, parent, root)
            self.assertEqual(len(path_keys), 3)
            self.assertIn(1, path_keys)
            self.assertEqual(path_keys[1], root_key)

    def test_lkh_rekey_logarithmic_package_size(self):
        for n in [4, 8, 16, 32]:
            members = [f"dev_{i}" for i in range(n)]
            tree = LkhTree(BRANCH, members)
            new_root, pkg = tree.revoke_member("dev_0")

            max_allowed = 2 * math.ceil(math.log2(n))
            self.assertLessEqual(len(pkg), max_allowed, f"LKH rekey messages {len(pkg)} exceeded bound {max_allowed} for N={n}")
            self.assertEqual(len(new_root), 32)

    def test_lkh_rekey_remaining_members_update_successfully(self):
        members = ["m0", "m1", "m2", "m3", "m4", "m5", "m6", "m7"]
        tree = LkhTree(BRANCH, members)
        clients = {m: LkhClient(m, BRANCH, tree.get_path_keys(m)) for m in members}

        orig_root = tree.get_root_key()
        for c in clients.values():
            self.assertEqual(c.root_key, orig_root)

        # Revoke m0
        new_root, pkg = tree.revoke_member("m0")
        self.assertNotEqual(new_root, orig_root)

        # All remaining members m1..m7 must update to new_root
        for m in members[1:]:
            res = clients[m].process_rekey_package(pkg, 2)
            self.assertEqual(res, new_root)
            self.assertEqual(clients[m].root_key, new_root)
            self.assertEqual(clients[m].key_version, 2)

    def test_lkh_revoked_member_cannot_decrypt(self):
        members = ["m0", "m1", "m2", "m3"]
        tree = LkhTree(BRANCH, members)
        clients = {m: LkhClient(m, BRANCH, tree.get_path_keys(m)) for m in members}

        new_root, pkg = tree.revoke_member("m0")

        with self.assertRaises(LkhError):
            clients["m0"].process_rekey_package(pkg, 2)

        # Revoked member still holds only old root key
        self.assertNotEqual(clients["m0"].root_key, new_root)

    def test_lkh_multiple_sequential_revocations(self):
        members = ["dev0", "dev1", "dev2", "dev3", "dev4"]
        tree = LkhTree(BRANCH, members)
        clients = {m: LkhClient(m, BRANCH, tree.get_path_keys(m)) for m in members}

        # Step 1: Revoke dev0
        root_v2, pkg_v2 = tree.revoke_member("dev0")
        for m in ["dev1", "dev2", "dev3", "dev4"]:
            self.assertEqual(clients[m].process_rekey_package(pkg_v2, 2), root_v2)

        # Step 2: Revoke dev1
        root_v3, pkg_v3 = tree.revoke_member("dev1")
        for m in ["dev2", "dev3", "dev4"]:
            self.assertEqual(clients[m].process_rekey_package(pkg_v3, 3), root_v3)

        # Both dev0 and dev1 fail
        with self.assertRaises(LkhError):
            clients["dev0"].process_rekey_package(pkg_v3, 3)
        with self.assertRaises(LkhError):
            clients["dev1"].process_rekey_package(pkg_v3, 3)

    def test_lkh_tampered_package_is_rejected(self):
        members = ["dev0", "dev1", "dev2", "dev3"]
        tree = LkhTree(BRANCH, members)
        client = LkhClient("dev1", BRANCH, tree.get_path_keys("dev1"))

        _, pkg = tree.revoke_member("dev0")

        # Tamper with the ciphertext of first item
        tampered_pkg = [dict(item) for item in pkg]
        tampered_pkg[0]["ciphertext"] = "YWJjZA=="  # corrupted base64

        with self.assertRaises(LkhError):
            client.process_rekey_package(tampered_pkg, 2)

    def test_lkh_serialization_round_trip(self):
        members = ["dev0", "dev1", "dev2", "dev3"]
        tree = LkhTree(BRANCH, members)
        _, pkg = tree.revoke_member("dev0")

        serialized = serialise_rekey_package(pkg)
        self.assertIsInstance(serialized, bytes)

        parsed = parse_rekey_package(serialized)
        self.assertEqual(parsed, pkg)

    def test_lkh_package_without_new_root_is_rejected(self):
        tree = LkhTree(BRANCH, [f"m{i}" for i in range(8)])
        clients = {m: LkhClient(m, BRANCH, tree.get_path_keys(m)) for m in tree.members}
        _, package = tree.revoke_member("m0")
        client = clients["m1"]
        before = dict(client.path_keys)
        partial = [item for item in package if item["target_node_id"] != 1]
        with self.assertRaises(LkhError):
            client.process_rekey_package(partial, tree.key_version)
        self.assertEqual((client.key_version, client.path_keys), (1, before))
        # the genuine package still applies afterwards
        self.assertEqual(client.process_rekey_package(package, tree.key_version), tree.get_root_key())

    def test_lkh_refresh_replaces_every_key(self):
        tree = LkhTree(BRANCH, ["a", "b", "c", "d"])
        before = {node_id: node.key for node_id, node in tree.nodes.items()}
        tree.refresh()
        self.assertEqual(tree.key_version, 2)
        self.assertFalse(set(before.values()) & {node.key for node in tree.nodes.values()})

    def _check_join(self, tree, clients, newcomer):
        old_root = tree.get_root_key()
        new_root, pkg, displaced = tree.add_member(newcomer)
        self.assertNotEqual(new_root, old_root)
        for member, client in clients.items():
            if member != displaced and member in tree.members:
                self.assertEqual(client.process_rekey_package(pkg, tree.key_version), new_root)
        for member in filter(None, (newcomer, displaced)):
            clients[member] = LkhClient(member, BRANCH, tree.get_path_keys(member), tree.key_version)
        self.assertEqual(clients[newcomer].root_key, new_root)
        return old_root, pkg

    def test_lkh_join_splits_leaf_and_gives_backward_secrecy(self):
        tree = LkhTree(BRANCH, ["a", "b", "c", "d"])
        clients = {m: LkhClient(m, BRANCH, tree.get_path_keys(m)) for m in tree.members}
        old_root, pkg = self._check_join(tree, clients, "e")
        self.assertNotIn(old_root, clients["e"].path_keys.values())
        self.assertEqual(set(tree.members), {"a", "b", "c", "d", "e"})

    def test_lkh_join_reuses_empty_leaf_and_revoked_member_stays_locked_out(self):
        tree = LkhTree(BRANCH, ["a", "b", "c", "d"])
        clients = {m: LkhClient(m, BRANCH, tree.get_path_keys(m)) for m in tree.members}
        gone = clients.pop("a")
        _, pkg = tree.revoke_member("a")
        for client in clients.values():
            client.process_rekey_package(pkg, tree.key_version)
        node_count = len(tree.nodes)
        _, join_pkg = self._check_join(tree, clients, "e")
        self.assertEqual(len(tree.nodes), node_count)
        with self.assertRaises(LkhError):
            gone.process_rekey_package(join_pkg, tree.key_version)

    def test_lkh_join_rejects_existing_member(self):
        tree = LkhTree(BRANCH, ["a", "b"])
        with self.assertRaises(LkhError):
            tree.add_member("a")

    def test_lkh_random_churn(self):
        rng = random.Random(7)
        for _ in range(40):
            tree = LkhTree(BRANCH, [f"m{i}" for i in range(rng.randint(2, 12))])
            clients = {m: LkhClient(m, BRANCH, tree.get_path_keys(m)) for m in tree.members}
            revoked = {}
            serial = 100
            for _ in range(60):
                if len(tree.members) > 2 and rng.random() < 0.5:
                    victim = rng.choice(sorted(tree.members))
                    revoked[victim] = clients.pop(victim)
                    root, pkg = tree.revoke_member(victim)
                    for client in clients.values():
                        self.assertEqual(client.process_rekey_package(pkg, tree.key_version), root)
                else:
                    if revoked and rng.random() < 0.4:
                        newcomer = rng.choice(sorted(revoked))
                        revoked.pop(newcomer)
                    else:
                        serial += 1
                        newcomer = f"m{serial}"
                    _, pkg = self._check_join(tree, clients, newcomer)
                for client in revoked.values():
                    with self.assertRaises(LkhError):
                        client.process_rekey_package(pkg, tree.key_version)
                for member, client in clients.items():
                    self.assertEqual(client.path_keys[1], tree.get_root_key())
                    for node_id, key in tree.get_path_keys(member).items():
                        self.assertEqual(client.path_keys[node_id], key)


if __name__ == "__main__":
    unittest.main()

