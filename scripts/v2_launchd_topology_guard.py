#!/usr/bin/env python3
"""Fail-closed single-Mac launchd family guard.

This helper knows only the mutually-exclusive Hub/Agent service labels used by reviewed CUMG
single-Mac deployments. It never reads CUMG payload/state, never edits plist files, and never
resolves quarantine/replay state.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import plistlib
import pwd
import re
import stat
import subprocess
import sys
from dataclasses import dataclass
from typing import Callable, Iterable, Sequence
from xml.parsers.expat import ExpatError

LABEL_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
DOMAIN_RE = re.compile(r"^(?:gui|user)/[0-9]{1,10}$")

ACCOUNT_RE = re.compile(r"^[A-Za-z0-9_-]{1,63}$")
CANONICAL_V2 = {
    "hub": "com.github.git-ksk.cumg-v2-hub",
    "agent": "com.github.git-ksk.cumg-v2-agent",
}
LEGACY_SUFFIXES = {
    "hub": "cumg-v2-hub",
    "agent": "cumg-v2-agent",
    "gateway": "computer-use-mcp-gateway",
}
ROLE_EXECUTABLES = {
    "hub": {"v2_hub", "cumg-v2-hub"},
    "agent": {"v2_agent", "cumg-v2-agent"},
    "gateway": {"computer-use-mcp-gateway"},
}
LEGACY_ENV = "CUMG_LEGACY_LAUNCHD_ACCOUNT"
V1_ENV = "CUMG_V1_GATEWAY_LABEL"
MAX_PLIST_BYTES = 1024 * 1024
MAX_DOMAIN_BYTES = 4 * 1024 * 1024

Runner = Callable[..., subprocess.CompletedProcess[bytes]]


class GuardError(RuntimeError):
    def __init__(self, reason: str, details: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.details = details


@dataclass(frozen=True)
class Topology:
    hub_loaded: tuple[str, ...]
    agent_loaded: tuple[str, ...]


def _validate_label(label: str) -> str:
    if not LABEL_RE.fullmatch(label):
        raise GuardError("invalid_launchd_label")
    return label


def _validate_domain(domain: str) -> str:
    if not DOMAIN_RE.fullmatch(domain):
        raise GuardError("invalid_launchd_domain")
    return domain


def _legacy_labels(account: str) -> dict[str, str]:
    if not ACCOUNT_RE.fullmatch(account):
        raise GuardError("invalid_legacy_launchd_account")
    return {role: f"com.{account}.{suffix}" for role, suffix in LEGACY_SUFFIXES.items()}


def _target_account(domain: str, account_lookup: Callable[[int], pwd.struct_passwd]):
    uid = int(_validate_domain(domain).split("/", 1)[1])
    if uid == 0:
        raise GuardError("launchd_account_unavailable")
    try:
        account = account_lookup(uid)
    except (KeyError, OSError) as exc:
        raise GuardError("launchd_account_unavailable") from exc
    if account.pw_uid != uid or not Path(account.pw_dir).is_absolute():
        raise GuardError("launchd_account_unavailable")
    return account


def _verified_profile(account, label: str, role: str) -> tuple[str, str] | None:
    """An override authorizes only its pinned role in the target account's own profile."""
    uid = account.pw_uid
    home = Path(account.pw_dir)
    profile = home / "Library/LaunchAgents" / f"{label}.plist"
    try:
        for directory in (home, home / "Library", profile.parent):
            info = directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
                raise GuardError("legacy_launchd_profile_unverified", f"role={role}")
        with os.fdopen(os.open(profile, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            info = os.fstat(stream.fileno())
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != uid
                or info.st_mode & 0o022
                or not 0 < info.st_size <= MAX_PLIST_BYTES
            ):
                raise GuardError("legacy_launchd_profile_unverified", f"role={role}")
            raw = stream.read(MAX_PLIST_BYTES + 1)
            if len(raw) > MAX_PLIST_BYTES:
                raise GuardError("legacy_launchd_profile_unverified", f"role={role}")
            data = plistlib.loads(raw)
    except FileNotFoundError:
        return None
    except (OSError, ValueError, TypeError, OverflowError, plistlib.InvalidFileException, ExpatError) as exc:
        raise GuardError("legacy_launchd_profile_unverified", f"role={role}") from exc
    if not isinstance(data, dict) or data.get("Label") != label:
        raise GuardError("legacy_launchd_profile_unverified", f"role={role}")
    args = data.get("ProgramArguments")
    program = data.get("Program", args[0] if isinstance(args, list) and args else None)
    if not isinstance(program, str):
        raise GuardError("legacy_launchd_profile_unverified", f"role={role}")
    executable = Path(program)
    try:
        if (
            not executable.is_absolute()
            or not executable.is_relative_to(home)
            or executable.resolve(strict=True) != executable
            or executable.name not in ROLE_EXECUTABLES[role]
        ):
            raise GuardError("legacy_launchd_profile_unverified", f"role={role}")
        info = executable.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != uid
            or info.st_mode & 0o022
            or not info.st_mode & stat.S_IXUSR
        ):
            raise GuardError("legacy_launchd_profile_unverified", f"role={role}")
    except (OSError, ValueError) as exc:
        raise GuardError("legacy_launchd_profile_unverified", f"role={role}") from exc
    return str(profile), str(executable)


@dataclass(frozen=True)
class ReviewedIdentity:
    families: tuple[dict[str, str], ...]
    gateway_label: str
    gateway_labels: tuple[str, ...]
    override_profiles: dict[str, tuple[str, str]]


def resolve_identity(
    domain: str,
    *,
    account_lookup: Callable[[int], pwd.struct_passwd] = pwd.getpwuid,
    legacy_account: str | None = None,
    gateway_override: str | None = None,
) -> ReviewedIdentity:
    account = _target_account(domain, account_lookup)
    registered = _legacy_labels(account.pw_name)
    families = [CANONICAL_V2, registered]
    gateways = [registered["gateway"]]
    profiles: dict[str, tuple[str, str]] = {}
    if legacy_account and legacy_account != account.pw_name:
        candidates = _legacy_labels(legacy_account)
        verified: dict[str, str] = {}
        for role, label in candidates.items():
            if (profile := _verified_profile(account, label, role)) is not None:
                verified[role] = label
                profiles[label] = profile
        if not verified:
            raise GuardError("legacy_launchd_profile_unverified")
        families.append(verified)
        if "gateway" in verified:
            gateways.append(verified["gateway"])
    if gateway_override and gateway_override != registered["gateway"]:
        _validate_label(gateway_override)
        if not re.fullmatch(r"com\.[A-Za-z0-9_-]{1,63}\.computer-use-mcp-gateway", gateway_override):
            raise GuardError("legacy_launchd_profile_unverified", "role=gateway")
        profile = _verified_profile(account, gateway_override, "gateway")
        if profile is None:
            raise GuardError("legacy_launchd_profile_unverified", "role=gateway")
        profiles[gateway_override] = profile
        if gateway_override not in gateways:
            gateways.append(gateway_override)
    return ReviewedIdentity(tuple(families), gateway_override or gateways[-1], tuple(gateways), profiles)


def _environment_identity(domain: str) -> ReviewedIdentity:
    return resolve_identity(
        domain,
        legacy_account=os.environ.get(LEGACY_ENV),
        gateway_override=os.environ.get(V1_ENV),
    )


def _family_for(identity: ReviewedIdentity, role: str, label: str) -> int | None:
    return next((i for i, labels in enumerate(identity.families) if labels.get(role) == label), None)


def _role_labels(identity: ReviewedIdentity, role: str, configured: str) -> tuple[str, ...]:
    labels = [configured]
    for family in identity.families:
        if (candidate := family.get(role)) and candidate not in labels:
            labels.append(candidate)
    return tuple(labels)


def _inventory(runner: Runner, launchctl: str, domain: str) -> set[str]:
    """Only the loaded-services table counts, not other launchctl diagnostic sections."""
    try:
        result = runner(
            [launchctl, "print", _validate_domain(domain)],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GuardError("launchd_inventory_unavailable") from exc
    if result.returncode != 0 or not isinstance(result.stdout, bytes) or len(result.stdout) > MAX_DOMAIN_BYTES:
        raise GuardError("launchd_inventory_unavailable")
    lines = iter(result.stdout.splitlines())
    if not any(line.strip() == b"services = {" for line in lines):
        raise GuardError("launchd_inventory_unavailable")
    labels: set[str] = set()
    for line in lines:
        if line.strip() == b"}":
            return labels
        fields = line.split()
        if len(fields) != 3:
            raise GuardError("launchd_inventory_unavailable")
        labels.add(fields[2].decode("utf-8", errors="replace"))
    raise GuardError("launchd_inventory_unavailable")


def _check_known_loaded(loaded: set[str], allowed: Iterable[str], roles: Iterable[str]) -> None:
    allowed = set(allowed)
    for role in roles:
        suffix = LEGACY_SUFFIXES[role]
        if any(
            label.startswith("com.") and label.endswith(f".{suffix}") and label not in allowed
            for label in loaded
        ):
            raise GuardError("unverified_legacy_launchd_service", f"role={role}")


def _verify_loaded_override(
    identity: ReviewedIdentity, runner: Runner, launchctl: str, domain: str, label: str, role: str,
) -> None:
    expected = identity.override_profiles.get(label)
    if expected is None:
        return
    try:
        result = runner(
            [launchctl, "print", f"{domain}/{label}"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GuardError("legacy_launchd_loaded_profile_unverified", f"role={role}") from exc
    if result.returncode or not isinstance(result.stdout, bytes) or len(result.stdout) > MAX_DOMAIN_BYTES:
        raise GuardError("legacy_launchd_loaded_profile_unverified", f"role={role}")
    # Read only top-level launchd keys to avoid matching similarly named nested properties.
    fields = {}
    for line in result.stdout.splitlines():
        for key in (b"path", b"program"):
            prefix = b"\t" + key + b" = "
            if line.startswith(prefix):
                if key in fields:
                    raise GuardError("legacy_launchd_loaded_profile_unverified", f"role={role}")
                fields[key] = os.fsdecode(line[len(prefix):])
    if (fields.get(b"path"), fields.get(b"program")) != expected:
        raise GuardError("legacy_launchd_loaded_profile_unverified", f"role={role}")


def reviewed_gateway_label(
    domain: str, launchctl: str, *, runner: Runner = subprocess.run,
    identity: ReviewedIdentity | None = None,
) -> str:
    identity = identity or _environment_identity(domain)
    loaded = _inventory(runner, launchctl, domain)
    _check_known_loaded(loaded, identity.gateway_labels, ("gateway",))
    if any(
        label != identity.gateway_label and (label in loaded or _loaded(runner, launchctl, domain, label))
        for label in identity.gateway_labels
    ):
        raise GuardError("conflicting_legacy_launchd_gateway", "role=gateway")
    selected = identity.gateway_label
    if selected in loaded or _loaded(runner, launchctl, domain, selected):
        _verify_loaded_override(identity, runner, launchctl, domain, selected, "gateway")
    return selected


def conflicting_loaded_services(
    domain: str, launchctl: str, *, additional_labels: Iterable[str] = (),
    runner: Runner = subprocess.run, identity: ReviewedIdentity | None = None,
) -> bool:
    identity = identity or _environment_identity(domain)
    loaded = _inventory(runner, launchctl, domain)
    labels = {*additional_labels, *identity.gateway_labels}
    for family in identity.families:
        labels.update(family.values())
    # A renamed/unverified writer still blocks backup/restore/activation; never act on its label.
    _check_known_loaded(loaded, labels, LEGACY_SUFFIXES)
    return bool(loaded & labels) or any(_loaded(runner, launchctl, domain, label) for label in sorted(labels))


def _run(runner: Runner, argv: Sequence[str]) -> subprocess.CompletedProcess[bytes]:
    return runner(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def _loaded(runner: Runner, launchctl: str, domain: str, label: str) -> bool:
    return _run(runner, [launchctl, "print", f"{domain}/{label}"]).returncode == 0


def inspect_topology(
    *,
    domain: str,
    hub_label: str,
    agent_label: str,
    launchctl: str,
    runner: Runner = subprocess.run,
    identity: ReviewedIdentity | None = None,
) -> Topology:
    domain = _validate_domain(domain)
    hub_label = _validate_label(hub_label)
    agent_label = _validate_label(agent_label)
    identity = identity or _environment_identity(domain)

    configured_hub_family = _family_for(identity, "hub", hub_label)
    configured_agent_family = _family_for(identity, "agent", agent_label)
    if configured_hub_family is None or configured_agent_family is None:
        raise GuardError("unverified_configured_launchd_family")
    if configured_hub_family != configured_agent_family:
        raise GuardError("configured_launchd_family_mismatch")

    loaded = _inventory(runner, launchctl, domain)
    hubs = _role_labels(identity, "hub", hub_label)
    agents = _role_labels(identity, "agent", agent_label)
    _check_known_loaded(loaded, (*hubs, *agents), ("hub", "agent"))
    hub_loaded = tuple(label for label in hubs if label in loaded or _loaded(runner, launchctl, domain, label))
    agent_loaded = tuple(label for label in agents if label in loaded or _loaded(runner, launchctl, domain, label))

    if len(hub_loaded) > 1:
        raise GuardError("conflicting_launchd_labels", "role=hub")
    if len(agent_loaded) > 1:
        raise GuardError("conflicting_launchd_labels", "role=agent")
    if hub_loaded and agent_loaded:
        if _family_for(identity, "hub", hub_loaded[0]) != _family_for(identity, "agent", agent_loaded[0]):
            raise GuardError("mixed_launchd_families")

    for role, labels in (("hub", hub_loaded), ("agent", agent_loaded)):
        for label in labels:
            _verify_loaded_override(identity, runner, launchctl, domain, label, role)
    return Topology(hub_loaded=hub_loaded, agent_loaded=agent_loaded)


def retire_alternates(
    *,
    domain: str,
    hub_label: str,
    agent_label: str,
    launchctl: str,
    runner: Runner = subprocess.run,
    identity: ReviewedIdentity | None = None,
) -> tuple[str, ...]:
    identity = identity or _environment_identity(domain)
    inspect_topology(
        domain=domain, hub_label=hub_label, agent_label=agent_label,
        launchctl=launchctl, runner=runner, identity=identity,
    )

    retired: list[str] = []
    for role, configured in (("hub", hub_label), ("agent", agent_label)):
        for label in _role_labels(identity, role, configured):
            if label == configured:
                continue
            target = f"{domain}/{label}"
            if _loaded(runner, launchctl, domain, label):
                _verify_loaded_override(identity, runner, launchctl, domain, label, role)
                bootout = _run(runner, [launchctl, "bootout", target])
                if bootout.returncode != 0 and _loaded(runner, launchctl, domain, label):
                    raise GuardError(
                        "alternate_launchd_bootout_failed",
                        f"role={role}",
                    )
            disable = _run(runner, [launchctl, "disable", target])
            if disable.returncode != 0:
                raise GuardError(
                    "alternate_launchd_disable_failed",
                    f"role={role}",
                )
            if _loaded(runner, launchctl, domain, label):
                raise GuardError(
                    "alternate_launchd_still_loaded",
                    f"role={role}",
                )
            retired.append(label)
    return tuple(retired)


def _validate_launchctl(path: str) -> str:
    if not os.path.isabs(path) or not os.path.isfile(path) or not os.access(path, os.X_OK):
        raise GuardError("launchctl_unavailable")
    return path


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="CUMG single-Mac launchd topology guard")
    parser.add_argument("mode", choices=("check", "retire-alternates", "legacy-gateway-label"))
    parser.add_argument("--domain", required=True)
    parser.add_argument("--hub-label")
    parser.add_argument("--agent-label")
    parser.add_argument("--launchctl", required=True)
    return parser


def main(argv: Iterable[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        launchctl = _validate_launchctl(args.launchctl)
        if args.mode == "legacy-gateway-label":
            # Machine-local caller captures this value; do not include it in diagnostics.
            print(reviewed_gateway_label(args.domain, launchctl))
            return 0
        if not args.hub_label or not args.agent_label:
            raise GuardError("configured_launchd_labels_required")
        if args.mode == "check":
            topology = inspect_topology(
                domain=args.domain,
                hub_label=args.hub_label,
                agent_label=args.agent_label,
                launchctl=launchctl,
            )
            hub = "loaded" if topology.hub_loaded else "none"
            agent = "loaded" if topology.agent_loaded else "none"
            print(f"LAUNCHD_TOPOLOGY_OK hub={hub} agent={agent}")
        else:
            retired = retire_alternates(
                domain=args.domain,
                hub_label=args.hub_label,
                agent_label=args.agent_label,
                launchctl=launchctl,
            )
            print(f"LAUNCHD_ALTERNATES_RETIRED count={len(retired)}")
        return 0
    except GuardError as error:
        suffix = f" {error.details}" if error.details else ""
        print(f"REFUSED reason={error.reason}{suffix}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
