import importlib.util
import os
import pathlib
import plistlib
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "v2_launchd_topology_guard.py"
SPEC = importlib.util.spec_from_file_location("v2_launchd_topology_guard", SCRIPT)
assert SPEC and SPEC.loader
mod = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = mod
SPEC.loader.exec_module(mod)

GITHUB_HUB = "com.github.git-ksk.cumg-v2-hub"
GITHUB_AGENT = "com.github.git-ksk.cumg-v2-agent"
LEGACY_HUB = "com.profile-user.cumg-v2-hub"
LEGACY_AGENT = "com.profile-user.cumg-v2-agent"
DOMAIN = "gui/501"
V1 = "com.profile-user.computer-use-mcp-gateway"
RENAMED_HUB = "com.previous-user.cumg-v2-hub"
RENAMED_AGENT = "com.previous-user.cumg-v2-agent"
RENAMED_V1 = "com.previous-user.computer-use-mcp-gateway"
TEST_IDENTITY = mod.resolve_identity(
    DOMAIN, account_lookup=lambda uid: SimpleNamespace(pw_uid=uid, pw_name="profile-user", pw_dir="/home/profile-user"),
)


class FakeLaunchctl:
    def __init__(self, loaded=(), fail_disable=(), *, domain=DOMAIN, profiles=None, bad_inventory=False):
        self.loaded = set(loaded)
        self.disabled = set()
        self.fail_disable = set(fail_disable)
        self.calls = []
        self.domain = domain
        self.profiles = profiles or {}
        self.bad_inventory = bad_inventory

    def __call__(self, argv, *, stdout, stderr, check, timeout=None):
        self.calls.append(tuple(argv))
        action = argv[1]
        target = argv[2]
        label = target.split("/", 2)[-1]
        if action == "print":
            if target == self.domain:
                if self.bad_inventory:
                    return subprocess.CompletedProcess(argv, 0, b"unexpected launchctl format")
                rows = "".join(f"\t\t0 - {item}\n" for item in sorted(self.loaded))
                inventory = f"{self.domain} = {{\n\tservices = {{\n{rows}\t}}\n}}\n"
                return subprocess.CompletedProcess(argv, 0, inventory.encode())
            if label in self.loaded and label in self.profiles:
                plist, program = self.profiles[label]
                return subprocess.CompletedProcess(argv, 0, f"\tpath = {plist}\n\tprogram = {program}\n".encode())
            code = 0 if label in self.loaded else 113
        elif action == "bootout":
            if label in self.loaded:
                self.loaded.remove(label)
                code = 0
            else:
                code = 113
        elif action == "disable":
            if label in self.fail_disable:
                code = 1
            else:
                self.disabled.add(label)
                code = 0
        else:
            raise AssertionError(f"unexpected action {action}")
        return subprocess.CompletedProcess(argv, code)


class LaunchdTopologyGuardTests(unittest.TestCase):
    def inspect(self, fake, hub=GITHUB_HUB, agent=GITHUB_AGENT):
        return mod.inspect_topology(
            domain=DOMAIN,
            hub_label=hub,
            agent_label=agent,
            launchctl="/bin/launchctl",
            runner=fake, identity=TEST_IDENTITY,
        )

    def test_single_configured_family_is_accepted(self):
        fake = FakeLaunchctl((GITHUB_HUB, GITHUB_AGENT))
        topology = self.inspect(fake)
        self.assertEqual(topology.hub_loaded, (GITHUB_HUB,))
        self.assertEqual(topology.agent_loaded, (GITHUB_AGENT,))
        self.assertTrue(all(call[1] == "print" for call in fake.calls))

    def test_dual_hub_family_is_refused(self):
        fake = FakeLaunchctl((GITHUB_HUB, LEGACY_HUB, GITHUB_AGENT))
        with self.assertRaises(mod.GuardError) as raised:
            self.inspect(fake)
        self.assertEqual(raised.exception.reason, "conflicting_launchd_labels")
        self.assertIn("role=hub", raised.exception.details)
        self.assertNotIn(LEGACY_HUB, raised.exception.details)

    def test_dual_agent_family_is_refused(self):
        fake = FakeLaunchctl((GITHUB_HUB, GITHUB_AGENT, LEGACY_AGENT))
        with self.assertRaises(mod.GuardError) as raised:
            self.inspect(fake)
        self.assertEqual(raised.exception.reason, "conflicting_launchd_labels")
        self.assertIn("role=agent", raised.exception.details)
        self.assertNotIn(LEGACY_AGENT, raised.exception.details)

    def test_cross_role_mixed_family_is_refused(self):
        fake = FakeLaunchctl((GITHUB_HUB, LEGACY_AGENT))
        with self.assertRaisesRegex(mod.GuardError, "mixed_launchd_families"):
            self.inspect(fake)

    def test_configured_mixed_family_is_refused_even_when_unloaded(self):
        fake = FakeLaunchctl()
        with self.assertRaisesRegex(mod.GuardError, "configured_launchd_family_mismatch"):
            self.inspect(fake, hub=GITHUB_HUB, agent=LEGACY_AGENT)
        self.assertEqual(fake.calls, [])

    def test_retire_alternates_boots_out_and_disables_without_touching_configured_labels(self):
        fake = FakeLaunchctl((LEGACY_HUB, LEGACY_AGENT))
        retired = mod.retire_alternates(
            domain=DOMAIN,
            hub_label=GITHUB_HUB,
            agent_label=GITHUB_AGENT,
            launchctl="/bin/launchctl",
            runner=fake, identity=TEST_IDENTITY,
        )
        self.assertEqual(set(retired), {LEGACY_HUB, LEGACY_AGENT})
        self.assertEqual(fake.loaded, set())
        self.assertEqual(fake.disabled, {LEGACY_HUB, LEGACY_AGENT})
        flattened = "\n".join(" ".join(call) for call in fake.calls)
        self.assertNotIn(f"disable {DOMAIN}/{GITHUB_HUB}", flattened)
        self.assertNotIn(f"disable {DOMAIN}/{GITHUB_AGENT}", flattened)

    def test_retire_alternates_disables_unloaded_old_family_to_prevent_restart(self):
        fake = FakeLaunchctl()
        mod.retire_alternates(
            domain=DOMAIN,
            hub_label=LEGACY_HUB,
            agent_label=LEGACY_AGENT,
            launchctl="/bin/launchctl",
            runner=fake, identity=TEST_IDENTITY,
        )
        self.assertEqual(fake.disabled, {GITHUB_HUB, GITHUB_AGENT})


    def test_upgrade_sequence_retires_alternate_family_and_returns_to_one_configured_pair(self):
        fake = FakeLaunchctl((GITHUB_HUB, GITHUB_AGENT))
        initial = self.inspect(fake)
        self.assertEqual(initial.hub_loaded, (GITHUB_HUB,))
        self.assertEqual(initial.agent_loaded, (GITHUB_AGENT,))

        # Simulate the reviewed drain/unload boundary, then a stale alternate family becoming
        # loaded before the new configured pair starts. Retirement must contain it first.
        fake.loaded.clear()
        fake.loaded.update((LEGACY_HUB, LEGACY_AGENT))
        mod.retire_alternates(
            domain=DOMAIN,
            hub_label=GITHUB_HUB,
            agent_label=GITHUB_AGENT,
            launchctl="/bin/launchctl",
            runner=fake, identity=TEST_IDENTITY,
        )
        self.assertEqual(fake.loaded, set())
        self.assertEqual(fake.disabled, {LEGACY_HUB, LEGACY_AGENT})

        fake.loaded.update((GITHUB_HUB, GITHUB_AGENT))
        final = self.inspect(fake)
        self.assertEqual(final.hub_loaded, (GITHUB_HUB,))
        self.assertEqual(final.agent_loaded, (GITHUB_AGENT,))

    def test_retire_alternates_fails_closed_when_disable_fails(self):
        fake = FakeLaunchctl(fail_disable=(LEGACY_AGENT,))
        with self.assertRaisesRegex(mod.GuardError, "alternate_launchd_disable_failed"):
            mod.retire_alternates(
                domain=DOMAIN,
                hub_label=GITHUB_HUB,
                agent_label=GITHUB_AGENT,
                launchctl="/bin/launchctl",
                runner=fake, identity=TEST_IDENTITY,
            )

    def test_unrelated_loaded_services_do_not_enter_retirement(self):
        unrelated = "com.unrelated.notes"
        fake = FakeLaunchctl((unrelated, LEGACY_AGENT))
        mod.retire_alternates(
            domain=DOMAIN, hub_label=GITHUB_HUB, agent_label=GITHUB_AGENT,
            launchctl="/bin/launchctl", runner=fake, identity=TEST_IDENTITY,
        )
        self.assertIn(unrelated, fake.loaded)
        self.assertNotIn(unrelated, fake.disabled)

    def test_unverified_loaded_names_and_broken_inventory_refuse_before_mutation(self):
        for fake, reason in (
            (FakeLaunchctl((RENAMED_HUB,)), "unverified_legacy_launchd_service"),
            (FakeLaunchctl(bad_inventory=True), "launchd_inventory_unavailable"),
            (FakeLaunchctl((GITHUB_HUB, LEGACY_HUB)), "conflicting_launchd_labels"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(mod.GuardError, reason):
                mod.retire_alternates(
                    domain=DOMAIN, hub_label=GITHUB_HUB, agent_label=GITHUB_AGENT,
                    launchctl="/bin/launchctl", runner=fake, identity=TEST_IDENTITY,
                )
            self.assertTrue(all(call[1] == "print" for call in fake.calls))

    def test_v1_inventory_retains_all_writer_fences(self):
        with self.assertRaisesRegex(mod.GuardError, "unverified_legacy_launchd_service"):
            mod.reviewed_gateway_label(
                DOMAIN, "/bin/launchctl", runner=FakeLaunchctl((RENAMED_V1,)), identity=TEST_IDENTITY,
            )
        with self.assertRaisesRegex(mod.GuardError, "unverified_legacy_launchd_service"):
            mod.conflicting_loaded_services(
                DOMAIN, "/bin/launchctl", runner=FakeLaunchctl((RENAMED_AGENT,)), identity=TEST_IDENTITY,
            )
        for label in (V1, GITHUB_HUB, LEGACY_AGENT):
            self.assertTrue(mod.conflicting_loaded_services(
                DOMAIN, "/bin/launchctl", runner=FakeLaunchctl((label,)), identity=TEST_IDENTITY,
            ))
        self.assertFalse(mod.conflicting_loaded_services(
            DOMAIN, "/bin/launchctl", runner=FakeLaunchctl(), identity=TEST_IDENTITY,
        ))

    def test_invalid_label_and_domain_are_refused_before_launchctl(self):
        fake = FakeLaunchctl()
        with self.assertRaisesRegex(mod.GuardError, "invalid_launchd_label"):
            mod.inspect_topology(
                domain=DOMAIN,
                hub_label="bad label",
                agent_label=GITHUB_AGENT,
                launchctl="/bin/launchctl",
                runner=fake, identity=TEST_IDENTITY,
            )
        with self.assertRaisesRegex(mod.GuardError, "invalid_launchd_domain"):
            mod.inspect_topology(
                domain="system",
                hub_label=GITHUB_HUB,
                agent_label=GITHUB_AGENT,
                launchctl="/bin/launchctl",
                runner=fake, identity=TEST_IDENTITY,
            )
        self.assertEqual(fake.calls, [])


class RenamedAccountTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = pathlib.Path(tmp.name).resolve()
        self.profile_dir = self.home / "Library/LaunchAgents"
        self.profile_dir.mkdir(parents=True)
        self.uid = os.getuid()
        self.domain = f"gui/{self.uid}"
        if self.uid == 0:
            self.skipTest("temporary profiles must be owned by a nonroot GUI account")
        self.account = SimpleNamespace(pw_uid=self.uid, pw_name="profile-user", pw_dir=str(self.home))

    def make_profile(self, label, executable_name):
        executable = self.home / executable_name
        executable.write_text("fixture only")
        executable.chmod(0o700)
        profile = self.profile_dir / f"{label}.plist"
        profile.write_bytes(plistlib.dumps({"Label": label, "ProgramArguments": [str(executable)]}))
        profile.chmod(0o600)
        return str(profile), str(executable)

    def identity(self, **options):
        return mod.resolve_identity(self.domain, account_lookup=lambda uid: self.account, **options)

    def test_renamed_loaded_profiles_need_matching_local_override_and_identity(self):
        profiles = {
            RENAMED_HUB: self.make_profile(RENAMED_HUB, "cumg-v2-hub"),
            RENAMED_AGENT: self.make_profile(RENAMED_AGENT, "cumg-v2-agent"),
        }
        identity = self.identity(legacy_account="previous-user")
        for actual, reason in ((profiles, None), ({**profiles, RENAMED_AGENT: ("/foreign.plist", "/foreign")},
                                                     "legacy_launchd_loaded_profile_unverified")):
            fake = FakeLaunchctl(profiles, domain=self.domain, profiles=actual)
            args = dict(
                domain=self.domain, hub_label=GITHUB_HUB, agent_label=GITHUB_AGENT,
                launchctl="/bin/launchctl", runner=fake, identity=identity,
            )
            if reason:
                with self.assertRaisesRegex(mod.GuardError, reason):
                    mod.retire_alternates(**args)
                self.assertTrue(all(call[1] == "print" for call in fake.calls))
            else:
                retired = mod.retire_alternates(**args)
                self.assertTrue({RENAMED_HUB, RENAMED_AGENT}.issubset(retired))
                self.assertEqual(fake.loaded, set())

    def test_profile_mismatch_and_invalid_namespace_are_refused(self):
        self.make_profile(RENAMED_HUB, "cumg-v2-agent")
        for namespace, reason in (
            ("previous-user", "legacy_launchd_profile_unverified"),
            ("unknown-user", "legacy_launchd_profile_unverified"),
            ("../profile-user", "invalid_legacy_launchd_account"),
        ):
            with self.subTest(namespace=namespace), self.assertRaisesRegex(mod.GuardError, reason):
                self.identity(legacy_account=namespace)
        broken = SimpleNamespace(pw_name="profile-user", pw_uid=self.uid + 1, pw_dir=str(self.home))
        with self.assertRaisesRegex(mod.GuardError, "launchd_account_unavailable"):
            mod.resolve_identity(self.domain, account_lookup=lambda uid: broken)

    def test_v1_override_retains_old_new_conflict_and_rejects_wrong_role(self):
        profile = self.make_profile(RENAMED_V1, "computer-use-mcp-gateway")
        identity = self.identity(gateway_override=RENAMED_V1)
        fake = FakeLaunchctl((RENAMED_V1,), domain=self.domain, profiles={RENAMED_V1: profile})
        self.assertEqual(
            mod.reviewed_gateway_label(self.domain, "/bin/launchctl", runner=fake, identity=identity), RENAMED_V1,
        )
        fake.loaded.add(V1)
        with self.assertRaisesRegex(mod.GuardError, "conflicting_legacy_launchd_gateway"):
            mod.reviewed_gateway_label(self.domain, "/bin/launchctl", runner=fake, identity=identity)
        with self.assertRaisesRegex(mod.GuardError, "legacy_launchd_profile_unverified"):
            self.identity(gateway_override=RENAMED_HUB)


if __name__ == "__main__":
    unittest.main()
