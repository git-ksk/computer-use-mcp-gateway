import argparse
import importlib.util
import json
import plistlib
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "v2_artifact_install.py"
SPEC = importlib.util.spec_from_file_location("v2_artifact_install", SCRIPT)
mod = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
sys.modules[SPEC.name] = mod
SPEC.loader.exec_module(mod)


class ArtifactInstallTests(unittest.TestCase):
    CUMG = "a" * 40
    HANDOFF = "b" * 40

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cumg-artifact-install-")
        self.root = Path(self.temp.name)

    def tearDown(self):
        self.temp.cleanup()

    def executable(self, name: str) -> Path:
        path = self.root / name
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        path.chmod(0o755)
        return path

    def profile(self) -> Path:
        path = self.root / "profile.json"
        path.write_text(
            json.dumps({
                "schema_version": 1,
                "device_id": "mac-stable-01",
                "mcp_resource": "https://example.invalid/mcp",
                "trusted_proxy_issuer": "issuer.example",
                "trusted_proxy_subject": "operator-proxy",
                "expected_cua_version": "0.19.3",
                "cua_command": str(self.executable("cua-driver")),
                "handoff_runtime_command": str(self.executable("node")),
                "codesign_fingerprint": "A" * 40,
                "macos_team_id": "ABCDE12345",
            }),
            encoding="utf-8",
        )
        return path

    def provisioning(self) -> Path:
        root = self.root / "provisioning"
        (root / "secrets").mkdir(parents=True, mode=0o700)
        (root / "trust").mkdir(parents=True, mode=0o755)
        (root / "secrets").chmod(0o700)
        (root / "trust").chmod(0o755)
        for name in mod.SECRET_FILES:
            p = root / "secrets" / name
            p.write_text(f"secret-{name}\n", encoding="utf-8")
            p.chmod(0o600)
        for name in mod.TRUST_FILES:
            p = root / "trust" / name
            p.write_text(f"trust-{name}\n", encoding="utf-8")
            p.chmod(0o600)
        return root

    def bundle(self) -> Path:
        root = self.root / "bundle"
        (root / "bin").mkdir(parents=True)
        for name in mod.RUNTIME_BINARIES:
            p = root / "bin" / name
            p.write_text(f"#!/bin/sh\n# {name}\nexit 0\n", encoding="utf-8")
            p.chmod(0o755)
        launchd = root / "launchd"
        launchd.mkdir()
        source = Path(__file__).resolve().parents[2] / "packaging/launchd/single-mac"
        for filename in mod.PLISTS.values():
            shutil.copyfile(source / filename, launchd / filename)
        return root

    def runtime_source(self) -> Path:
        root = self.root / "runtime-source"
        (root / "handoff-root/dist").mkdir(parents=True)
        (root / "handoff-root/node_modules/werift").mkdir(parents=True)
        (root / "handoff-root/dist/index.js").write_text("export {};\n", encoding="utf-8")
        (root / "handoff-root/package.json").write_text('{"name":"handoff"}\n', encoding="utf-8")
        (root / "handoff-root/package-lock.json").write_text('{"lockfileVersion":3}\n', encoding="utf-8")
        (root / "handoff-root/node_modules/werift/package.json").write_text('{"name":"werift"}\n', encoding="utf-8")
        (root / "v2_handoff_runtime.mjs").write_text("export {};\n", encoding="utf-8")
        host = root / "takeover-webrtc-host"
        host.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        host.chmod(0o755)
        return root

    @staticmethod
    def manifest():
        return {
            "schema_version": 3,
            "package_version": "0.3.0",
            "source_commit": ArtifactInstallTests.CUMG,
            "platform": "macos",
            "architecture": "arm64",
            "hub_agent_schema_version": 6,
            "control_schema_version": 10,
            "capability_schema_version": 6,
            "paired_handoff_commit": ArtifactInstallTests.HANDOFF,
            "install_profile": "single-mac-artifact-v1",
            "files": [],
        }

    def args(self, bundle: Path, profile: Path, provisioning: Path):
        return argparse.Namespace(
            bundle_dir=str(bundle),
            profile=str(profile),
            provisioning_dir=str(provisioning),
            install_root=str(self.root / "installed"),
            run_root=str(self.root / "run"),
            launch_agent_dir=str(self.root / "LaunchAgents"),
            preflight_only=False,
        )

    def test_support_imports_do_not_write_bytecode_into_artifact(self):
        self.assertTrue(mod.sys.dont_write_bytecode)

    def test_profile_rejects_non_https_resource(self):
        profile = json.loads(self.profile().read_text())
        profile["mcp_resource"] = "http://example.invalid/mcp"
        path = self.root / "bad-profile.json"
        path.write_text(json.dumps(profile), encoding="utf-8")
        with self.assertRaises(mod.InstallError):
            mod.load_profile(path)

    def test_symlinked_provisioning_parent_fails_before_activation(self):
        bundle = self.bundle()
        profile = self.profile()
        provisioning = self.provisioning()
        real = provisioning / "real-secrets"
        (provisioning / "secrets").rename(real)
        (provisioning / "secrets").symlink_to(real, target_is_directory=True)
        with self.assertRaises(mod.InstallError):
            mod.verify_provisioning(provisioning)

    def test_group_writable_trust_parent_fails_before_activation(self):
        provisioning = self.provisioning()
        trust = provisioning / "trust"
        trust.chmod(0o770)
        with self.assertRaises(mod.InstallError):
            mod.verify_provisioning(provisioning)

    def test_secret_permissions_fail_before_activation(self):
        root = self.provisioning()
        (root / "secrets/hub.key").chmod(0o644)
        with self.assertRaises(mod.InstallError):
            mod.verify_provisioning(root)

    def test_audit_key_is_private_unique_and_never_replaced(self):
        roots = [self.root / "install-a", self.root / "install-b"]
        keys = []
        for root in roots:
            mod.provision_audit_key(root)
            path = root / "v2/secrets" / mod.AUDIT_KEY_NAME
            original = path.read_bytes()
            self.assertRegex(original, rb"^[0-9a-f]{64}\n$")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(mod.InstallError):
                mod.provision_audit_key(root)
            self.assertEqual(path.read_bytes(), original)
            keys.append(original)
        self.assertNotEqual(keys[0], keys[1])

    def test_audit_key_refuses_symlink(self):
        root = self.root / "install"
        directory = root / "v2/secrets"
        mod.private_dir(directory)
        target = self.root / "absent-target"
        (directory / mod.AUDIT_KEY_NAME).symlink_to(target)
        with self.assertRaises(mod.InstallError):
            mod.provision_audit_key(root)
        self.assertFalse(target.exists())

    def test_audit_key_publication_failure_refuses_install(self):
        root = self.root / "install"
        with mock.patch.object(mod.os, "fsync", side_effect=OSError("ENOSPC")):
            with self.assertRaisesRegex(mod.InstallError, "publication failed"):
                mod.provision_audit_key(root)

    def audit_upgrade_fixture(self):
        root = self.root.resolve() / "upgrade"
        for directory in (root, root / "v2", root / "v2/secrets"):
            mod.private_dir(directory)
        plist = self.root / "hub.plist"
        label = "com.github.git-ksk.cumg-v2-hub"
        data = {"Label": label, "EnvironmentVariables": {
            "CUMG_V2_HUB_STATE_DIR": str(root / "v2/state/hub"),
            "OTHER_SETTING": "preserved",
        }}
        plist.write_bytes(plistlib.dumps(data))
        plist.chmod(0o600)
        return root, plist, label

    def test_upgrade_provisions_and_reuses_key_without_rotation(self):
        root, plist, label = self.audit_upgrade_fixture()
        mod.prepare_audit_key_upgrade(root, plist, label)
        key = root / "v2/secrets" / mod.AUDIT_KEY_NAME
        original = key.read_bytes()
        rendered = plistlib.loads(plist.read_bytes())
        self.assertEqual(rendered["EnvironmentVariables"][mod.AUDIT_KEY_ENV], str(key))
        self.assertEqual(rendered["EnvironmentVariables"]["OTHER_SETTING"], "preserved")
        self.assertNotIn(original.strip(), plist.read_bytes())
        before = plist.read_bytes()
        mod.prepare_audit_key_upgrade(root, plist, label)
        self.assertEqual(key.read_bytes(), original)
        self.assertEqual(plist.read_bytes(), before)

    def test_upgrade_migrates_missing_status_roots_without_rotating_key(self):
        root, plist, label = self.audit_upgrade_fixture()
        run_root = self.root.resolve() / "run"
        mod.prepare_audit_key_upgrade(root, plist, label)
        key = root / "v2/secrets" / mod.AUDIT_KEY_NAME
        original = key.read_bytes()
        mod.prepare_audit_key_upgrade(root, plist, label, run_root)
        env = plistlib.loads(plist.read_bytes())["EnvironmentVariables"]
        self.assertEqual(env["CUMG_V2_STATUS_INSTALL_ROOT"], str(root))
        self.assertEqual(env["CUMG_V2_STATUS_RUN_ROOT"], str(run_root))
        self.assertEqual(key.read_bytes(), original)
        before = plist.read_bytes()
        mod.prepare_audit_key_upgrade(root, plist, label, run_root)
        self.assertEqual(plist.read_bytes(), before)
        with self.assertRaisesRegex(mod.InstallError, "status root mismatch"):
            mod.prepare_audit_key_upgrade(root, plist, label, self.root / "other")
        self.assertEqual(plist.read_bytes(), before)

    def test_upgrade_refuses_explicit_status_override_before_key_creation(self):
        root, plist, label = self.audit_upgrade_fixture()
        data = plistlib.loads(plist.read_bytes())
        data["ProgramArguments"] = ["v2_hub", "--status-run-root=/other"]
        plist.write_bytes(plistlib.dumps(data))
        before = plist.read_bytes()
        with self.assertRaisesRegex(mod.InstallError, "status root"):
            mod.prepare_audit_key_upgrade(root, plist, label, self.root.resolve() / "run")
        self.assertEqual(plist.read_bytes(), before)
        self.assertFalse((root / "v2/secrets" / mod.AUDIT_KEY_NAME).exists())

    def test_upgrade_supports_legacy_readable_install_root(self):
        root, plist, label = self.audit_upgrade_fixture()
        root.chmod(0o755)
        mod.prepare_audit_key_upgrade(root, plist, label)
        self.assertEqual(root.stat().st_mode & 0o777, 0o755)

    def test_upgrade_preserves_custom_key_and_refuses_ambiguous_cli_override(self):
        root, plist, label = self.audit_upgrade_fixture()
        key = root / "v2/secrets/custom.key"
        key.write_text("a" * 64)
        key.chmod(0o600)
        data = plistlib.loads(plist.read_bytes())
        data["EnvironmentVariables"][mod.AUDIT_KEY_ENV] = str(key)
        plist.write_bytes(plistlib.dumps(data))
        before = plist.read_bytes()
        mod.prepare_audit_key_upgrade(root, plist, label)
        self.assertEqual(plist.read_bytes(), before)
        self.assertFalse((root / "v2/secrets" / mod.AUDIT_KEY_NAME).exists())
        data["ProgramArguments"] = ["v2_hub", "--audit-fingerprint-secret-file=/other"]
        plist.write_bytes(plistlib.dumps(data))
        before = plist.read_bytes()
        with self.assertRaises(mod.InstallError):
            mod.prepare_audit_key_upgrade(root, plist, label)
        self.assertEqual(plist.read_bytes(), before)

    def test_upgrade_refuses_external_key_without_moving_or_rotating(self):
        root, plist, label = self.audit_upgrade_fixture()
        key = self.root / "external.key"
        key.write_text("a" * 64)
        key.chmod(0o600)
        data = plistlib.loads(plist.read_bytes())
        data["EnvironmentVariables"][mod.AUDIT_KEY_ENV] = str(key)
        plist.write_bytes(plistlib.dumps(data))
        before = plist.read_bytes()
        with self.assertRaisesRegex(mod.InstallError, "root-local"):
            mod.prepare_audit_key_upgrade(root, plist, label)
        self.assertEqual(plist.read_bytes(), before)
        self.assertEqual(key.read_text(), "a" * 64)

    def test_upgrade_reuses_key_after_interruption_before_plist_publication(self):
        root, plist, label = self.audit_upgrade_fixture()
        mod.provision_audit_key(root)
        key = root / "v2/secrets" / mod.AUDIT_KEY_NAME
        original = key.read_bytes()
        mod.prepare_audit_key_upgrade(root, plist, label)
        self.assertEqual(key.read_bytes(), original)

    def test_upgrade_refuses_invalid_existing_key_without_plist_change(self):
        root, plist, label = self.audit_upgrade_fixture()
        key = root / "v2/secrets" / mod.AUDIT_KEY_NAME
        key.write_text("short")
        key.chmod(0o600)
        before = plist.read_bytes()
        with self.assertRaises(mod.InstallError):
            mod.prepare_audit_key_upgrade(root, plist, label)
        self.assertEqual(plist.read_bytes(), before)
        self.assertEqual(key.read_text(), "short")

    def test_upgrade_refuses_wrong_profile(self):
        root, plist, label = self.audit_upgrade_fixture()
        before = plist.read_bytes()
        with self.assertRaises(mod.InstallError):
            mod.prepare_audit_key_upgrade(root, plist, "wrong")
        self.assertEqual(plist.read_bytes(), before)
        self.assertFalse((root / "v2/secrets" / mod.AUDIT_KEY_NAME).exists())

    def test_clean_install_starts_paired_services_then_doctor_and_status(self):
        bundle = self.bundle()
        profile = self.profile()
        provisioning = self.provisioning()
        runtime = self.runtime_source()
        calls = []

        def runner(argv, **kwargs):
            argv = [str(x) for x in argv]
            calls.append(argv)
            if argv[:2] == ["launchctl", "print"]:
                return subprocess.CompletedProcess(argv, 1, "", "")
            if argv and argv[0].endswith("/v2_maint") and "mutation-authority-init" in argv:
                authority = Path(argv[argv.index("--authority-dir") + 1])
                self.assertFalse(authority.exists(), "installer must not pre-create authority state")
                authority.mkdir(parents=True)
                return subprocess.CompletedProcess(argv, 0, "{}\n", "")
            if argv and argv[0].endswith("/v2_doctor"):
                return subprocess.CompletedProcess(argv, 0, '{"overall":"healthy"}\n', "")
            if argv and argv[0].endswith("/v2_status"):
                return subprocess.CompletedProcess(argv, 0, '{"overall":"healthy","next_action":"none"}\n', "")
            return subprocess.CompletedProcess(argv, 0, "", "")

        with mock.patch.object(mod.sys, "platform", "darwin"), \
             mock.patch.object(mod, "current_arch", return_value="arm64"), \
             mock.patch.object(mod, "verify_bundle", return_value=self.manifest()), \
             mock.patch.object(mod.payload, "extract", return_value=runtime), \
             mock.patch.object(mod.shutil, "which", return_value="/usr/bin/fake"), \
             mock.patch.object(mod.subprocess, "run", side_effect=runner), \
             mock.patch.object(mod.time, "sleep", return_value=None):
            mod.install(self.args(bundle, profile, provisioning))

        installed = self.root / "installed"
        self.assertTrue((installed / "runtime-manifest.json").is_file())
        runtime_manifest = json.loads((installed / "runtime-manifest.json").read_text())
        self.assertEqual(
            set(runtime_manifest),
            {
                "schema_version",
                "hub_agent_schema_version",
                "control_schema_version",
                "capability_schema_version",
                "source_commit",
                "package_version",
                "binaries",
            },
        )
        self.assertEqual(runtime_manifest["schema_version"], 4)
        self.assertEqual(runtime_manifest["source_commit"], self.CUMG)
        self.assertEqual(runtime_manifest["hub_agent_schema_version"], 6)
        self.assertEqual(runtime_manifest["control_schema_version"], 10)
        self.assertEqual(runtime_manifest["capability_schema_version"], 6)
        self.assertEqual({x["name"] for x in runtime_manifest["binaries"]}, set(mod.RUNTIME_BINARIES))
        audit_key = installed / "v2/secrets" / mod.AUDIT_KEY_NAME
        hub_plist = plistlib.loads(
            (self.root / "LaunchAgents" / mod.PLISTS["com.github.git-ksk.cumg-v2-hub"]).read_bytes()
        )
        self.assertEqual(
            hub_plist["EnvironmentVariables"]["CUMG_V2_AUDIT_FINGERPRINT_SECRET_FILE"],
            str(audit_key.resolve()),
        )
        self.assertNotIn(audit_key.read_bytes().strip(), plistlib.dumps(hub_plist))
        self.assertEqual(audit_key.stat().st_mode & 0o777, 0o600)
        self.assertTrue((installed / "mutation-authority").is_dir())
        ephemeral_parent = self.root / "run" / "agent-ephemeral"
        self.assertTrue(ephemeral_parent.is_dir())
        self.assertEqual(ephemeral_parent.stat().st_mode & 0o777, 0o700)
        agent_plist = (
            self.root / "LaunchAgents" / mod.PLISTS["com.github.git-ksk.cumg-v2-agent"]
        ).read_text(encoding="utf-8")
        self.assertIn(str(ephemeral_parent), agent_plist)
        self.assertIn("CUMG_V2_WORKSPACE_MUTATION_MODE", agent_plist)
        self.assertIn("<string>disabled</string>", agent_plist)
        self.assertNotIn("CUMG_V2_ALLOWED_WRITE_ROOTS", agent_plist)
        for filename in mod.PLISTS.values():
            plist_text = (self.root / "LaunchAgents" / filename).read_text(encoding="utf-8")
            for secret_name in mod.SECRET_FILES:
                self.assertNotIn(f"secret-{secret_name}", plist_text)

        bootstraps = [x for x in calls if x[:2] == ["launchctl", "bootstrap"]]
        self.assertEqual(
            [Path(x[-1]).stem for x in bootstraps],
            list(mod.LABELS),
        )
        doctor_index = next(i for i, x in enumerate(calls) if x and x[0].endswith("/v2_doctor"))
        status_index = next(i for i, x in enumerate(calls) if x and x[0].endswith("/v2_status"))
        last_bootstrap = max(i for i, x in enumerate(calls) if x[:2] == ["launchctl", "bootstrap"])
        self.assertLess(last_bootstrap, doctor_index)
        self.assertLess(doctor_index, status_index)
        self.assertTrue(any(x and x[0].endswith("/v2_maint") and "mutation-authority-init" in x for x in calls))

    def test_existing_install_refuses_before_launchd_bootstrap(self):
        bundle = self.bundle()
        profile = self.profile()
        provisioning = self.provisioning()
        installed = self.root / "installed"
        (installed / "bin").mkdir(parents=True)
        with mock.patch.object(mod.sys, "platform", "darwin"), \
             mock.patch.object(mod, "verify_bundle", return_value=self.manifest()), \
             mock.patch.object(mod.shutil, "which", return_value="/usr/bin/fake"), \
             self.assertRaises(mod.InstallError):
            mod.install(self.args(bundle, profile, provisioning))


if __name__ == "__main__":
    unittest.main()
