"""GUI auto-login, dslocal, SetupAssistant bypass, and display preference provisioning."""

from __future__ import annotations

import hashlib
import os
import plistlib
import shutil
import uuid
from pathlib import Path
from typing import Optional

from .runtime import log, run_cmd

def _dump_plist(path: Path, obj: dict, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        plistlib.dump(obj, f, fmt=plistlib.FMT_BINARY)
    os.chmod(path, mode)


def provision_gui_data(
    stage_data: Path,
    stage_sys: Path,
    *,
    is_root: bool,
    workers: int,
    system_version_root: Optional[Path] = None,
) -> None:
    log("provisioning GUI auto-login (admin), dslocal, SetupAssistant bypass, and display prefs...")
    dslocal_dir = stage_data / "private/var/db/dslocal"
    if dslocal_dir.exists():
        run_cmd(["chmod", "-R", "u+rwX", str(dslocal_dir)], check=False, quiet=True)

    for d in (
        "private/var/db/dslocal/nodes/Default/users",
        "private/var/db/dslocal/nodes/Default/groups",
        "private/var/db/ConfigurationProfiles",
        "private/var/folders",
        "Library/Caches",
        "Library/Application Support",
        "Library/ColorSync",
        "Users/Shared",
        "Users/admin/Library/Containers",
        "Users/admin/Library/Group Containers",
        "Users/admin/Desktop",
        "Users/admin/Documents",
        "Users/admin/Downloads",
    ):
        (stage_data / d).mkdir(parents=True, exist_ok=True)

    for d in ("Users/Shared", "private/tmp", "private/var/tmp"):
        os.chmod(stage_data / d, 0o1777)

    ds_root = stage_data / "private/var/db/dslocal/nodes/Default"
    users_dir = ds_root / "users"
    groups_dir = ds_root / "groups"

    passwd_path = stage_data / "private/etc/passwd"
    if passwd_path.exists():
        for raw_line in passwd_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) < 7:
                continue
            uname, _, uid_s, gid_s, gecos, home, shell = parts[:7]
            upath = users_dir / f"{uname}.plist"
            if not upath.exists():
                uguid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"naios.sysuser.{uname}")).upper()
                _dump_plist(upath, {
                    "name": [uname],
                    "uid": [uid_s],
                    "gid": [gid_s],
                    "realname": [gecos or uname],
                    "home": [home or "/var/empty"],
                    "shell": [shell or "/usr/bin/false"],
                    "passwd": ["*"],
                    "generateduid": [uguid],
                })

    group_path = stage_data / "private/etc/group"
    if group_path.exists():
        for raw_line in group_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(":")
            if len(parts) < 4:
                continue
            gname, _, gid_s, members_s = parts[:4]
            gpath = groups_dir / f"{gname}.plist"
            if not gpath.exists():
                gguid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"naios.sysgroup.{gname}")).upper()
                rec: dict = {
                    "name": [gname],
                    "gid": [gid_s],
                    "passwd": ["*"],
                    "generateduid": [gguid],
                }
                members = [m for m in members_s.split(",") if m]
                if members:
                    rec["users"] = members
                _dump_plist(gpath, rec)

    name, pw, uid = "admin", "admin", 501
    salt, iters = os.urandom(32), 45000
    shadow = plistlib.dumps({
        "SALTED-SHA512-PBKDF2": {
            "entropy": hashlib.pbkdf2_hmac("sha512", pw.encode(), salt, iters, 128),
            "iterations": iters,
            "salt": salt,
        }
    }, fmt=plistlib.FMT_BINARY)
    admin_guid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"naios.user.{name}")).upper()
    _dump_plist(users_dir / f"{name}.plist", {
        "name": [name],
        "uid": [str(uid)],
        "gid": ["20"],
        "home": [f"/Users/{name}"],
        "shell": ["/bin/zsh"],
        "realname": ["naiOS Admin"],
        "generateduid": [admin_guid],
        "passwd": ["********"],
        "authentication_authority": [";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>"],
        "ShadowHashData": [shadow],
    })

    for gname, gid, gguid in (
        ("admin", 80, "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000050"),
        ("staff", 20, "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000014"),
    ):
        gp = groups_dir / f"{gname}.plist"
        if gp.exists():
            with open(gp, "rb") as f:
                g = plistlib.load(f)
        else:
            g = {"name": [gname], "gid": [str(gid)], "generateduid": [gguid]}
        g["users"] = sorted(set(g.get("users", [])) | {name})
        g["groupmembers"] = sorted(set(g.get("groupmembers", [])) | {admin_guid})
        _dump_plist(gp, g)

    # /private/etc/kcpassword (loginwindow XOR key)
    key = bytes([0x7D, 0x89, 0x52, 0x23, 0xD2, 0xBC, 0xDD, 0xEA, 0xA3, 0xB9, 0x1F])
    buf = pw.encode() + b"\0"
    buf += b"\0" * (-len(buf) % 12)
    kcp = stage_data / "private/etc/kcpassword"
    kcp.write_bytes(bytes(c ^ key[i % len(key)] for i, c in enumerate(buf)))
    os.chmod(kcp, 0o600)

    _dump_plist(stage_data / "Library/Preferences/com.apple.loginwindow.plist", {
        "autoLoginUser": name,
        "autoLoginUserUID": uid,
        "GuestEnabled": False,
        "lastUser": "loggedIn",
        "lastUserName": name,
        "DisableScreenLock": True,
        "DisableScreenLockImmediate": True,
        "TALLogoutSavesState": False,
        "LoginwindowLaunchesRelaunchApps": False,
    }, mode=0o644)

    screensaver_prefs = {
        "idleTime": 0,
        "loginWindowIdleTime": 0,
        "askForPassword": 0,
        "askForPasswordDelay": 0,
    }
    _dump_plist(stage_data / "Library/Preferences/com.apple.screensaver.plist", screensaver_prefs, mode=0o644)
    for mp_dir in (
        stage_data / "Library/Managed Preferences",
        stage_data / "Library/Managed Preferences" / name,
    ):
        mp_dir.mkdir(parents=True, exist_ok=True)
        _dump_plist(mp_dir / "com.apple.screensaver.plist", screensaver_prefs, mode=0o644)
        _dump_plist(mp_dir / "com.apple.loginwindow.plist", {
            "DisableScreenLock": True,
            "DisableScreenLockImmediate": True,
            "TALLogoutSavesState": False,
            "LoginwindowLaunchesRelaunchApps": False,
        }, mode=0o644)

    pm_dir = stage_data / "Library/Preferences/SystemConfiguration"
    pm_dir.mkdir(parents=True, exist_ok=True)
    _dump_plist(pm_dir / "com.apple.PowerManagement.plist", {
        "ActivePowerProfiles": {"AC Power": -1},
        "Custom Profile": {
            "AC Power": {
                "Disk Sleep Timer": 0,
                "Display Sleep Timer": 0,
                "System Sleep Timer": 0,
                "Hibernatemode": 0,
                "Standby Enabled": 0,
                "Sleep On Power Button": 0,
                "PowerNap": 0,
                "TTYSKEEPALIVE": 1,
            }
        },
    }, mode=0o644)

    _dump_plist(stage_data / "Library/Preferences/com.apple.keyboardtype.plist", {
        "keyboardtype": {"0-0-0": 40},
    }, mode=0o644)

    (stage_data / "private/var/db/.AppleSetupDone").write_bytes(b"")
    home = stage_data / "Users" / name
    for sub in ("Desktop", "Documents", "Downloads", "Library/Preferences", "Library/Caches", "Library/Application Support"):
        (home / sub).mkdir(parents=True, exist_ok=True)
    (home / ".skipbuddy").write_bytes(b"")

    sv_root = system_version_root or stage_sys
    sv_path = sv_root / "System/Library/CoreServices/SystemVersion.plist"
    ver, build = "27.0", "26B123"
    if sv_path.exists():
        with open(sv_path, "rb") as f:
            sv = plistlib.load(f)
        ver = sv.get("ProductVersion", ver)
        build = sv.get("ProductBuildVersion", build)

    seen: dict = {k: True for k in (
        "DidSeeCloudSetup", "DidSeePrivacy", "DidSeeSiriSetup", "DidSeeTouchIDSetup",
        "DidSeeScreenTime", "DidSeeAppearanceSetup", "DidSeeAccessibility",
        "DidSeeActivationLock", "DidSeeTermsOfAddress", "DidSeeIntelligence",
        "DidSeeApplePaySetup", "DidSeeAvatarSetup", "DidSeeiCloudLoginForStorageServices",
        "DidSeeSyncSetup", "DidSeeSyncSetup2", "DidSeeTrueTonePrivacy",
        "DidSeeWalletSetup", "SkipFirstLoginOptimization",
    )}
    for k in (
        "LastSeenCloudProductVersion", "LastSeenDiagnosticsProductVersion",
        "LastSeenSiriProductVersion", "LastSeenGlassTintUpsellProductVersion",
        "LastSeenIntelligenceProductVersion", "LastSeenSyncProductVersion",
        "LastSeeniCloudStorageServicesProductVersion",
        "LastSeenAgeRangeSelectionProductVersion",
        "LastPreLoginTasksPerformedVersion", "PreviousSystemVersion",
        "InitialSetupProductVersion", "LastLaunchedMiniBuddyForStorageServicesVersion",
    ):
        seen[k] = ver
    for k in (
        "LastSeenBuddyBuildVersion", "LastPreLoginTasksPerformedBuild",
        "PreviousBuildVersion", "InitialSetupBuildVersion",
    ):
        seen[k] = build
    seen.update({
        "MiniBuddyLaunchReason": 0,
        "MiniBuddyShouldLaunchToResumeSetup": False,
        "LastPrivacyBundleVersion": "2",
        "selectedFDEEscrowType": "DeclinedFDE",
        "InitialAccountOnMac": False,
    })
    _dump_plist(home / "Library/Preferences/com.apple.SetupAssistant.plist", seen, mode=0o644)
    _dump_plist(home / "Library/Preferences/com.apple.loginwindow.plist", {
        "MiniBuddyLaunch": False,
        "DisableScreenLock": True,
        "TALLogoutSavesState": False,
        "LoginwindowLaunchesRelaunchApps": False,
    }, mode=0o600)
    _dump_plist(home / "Library/Preferences/com.apple.screensaver.plist", {
        "idleTime": 0,
        "askForPassword": 0,
        "askForPasswordDelay": 0,
    }, mode=0o644)
    _dump_plist(home / "Library/Preferences/.GlobalPreferences.plist", {
        "NSDisabledDictationMenuItem": True,
        "NSDisabledCharacterPaletteMenuItem": True,
    }, mode=0o644)
    _dump_plist(home / "Library/Preferences/com.apple.HIToolbox.plist", {
        "AppleFnUsageType": 0,
    }, mode=0o644)
    _dump_plist(home / "Library/Preferences/com.apple.dock.plist", {
        "version": 1,
        "loc": "en_US:US",
        "persistent-apps": [
            {
                "tile-data": {
                    "file-data": {
                        "_CFURLString": "file:///System/Applications/Utilities/Terminal.app/",
                        "_CFURLStringType": 15,
                    },
                    "file-label": "Terminal",
                    "file-type": 41,
                },
                "tile-type": "file-tile",
            }
        ],
        "persistent-others": [],
        "recent-apps": [],
        "show-recents": False,
        "mod-count": 99,
    }, mode=0o644)

    empty_dir = stage_data / "private/var/empty"
    empty_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(empty_dir, 0o555)
    for sub in ("Library/Caches", "Library/Preferences", "Library/Logs"):
        (stage_data / "private/var/root" / sub).mkdir(parents=True, exist_ok=True)
    os.chmod(stage_data / "private/var/root", 0o750)
    (stage_data / "private/var/db/diagnostics").mkdir(parents=True, exist_ok=True)
    (stage_data / "Library/Logs/DiagnosticReports").mkdir(parents=True, exist_ok=True)

    pw_lines: list[str] = []
    if passwd_path.exists():
        pw_lines = passwd_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    existing_users = {l.split(":")[0] for l in pw_lines if l and not l.startswith("#") and ":" in l}
    if "_windowserver" not in existing_users:
        pw_lines.append("_windowserver:*:88:88:WindowServer:/var/empty:/usr/bin/false")
    if name not in existing_users:
        pw_lines.append(f"{name}:*:{uid}:20:naiOS Admin:/Users/{name}:/bin/zsh")
    passwd_path.write_text("\n".join(pw_lines) + "\n", encoding="utf-8")
    os.chmod(passwd_path, 0o644)

    mpw_lines: list[str] = []
    for l in pw_lines:
        if not l or l.startswith("#"):
            mpw_lines.append(l)
            continue
        parts = l.split(":")
        if len(parts) == 7:
            u, p, ui, gi, gecos, hm, sh = parts
            mpw_lines.append(f"{u}:{p}:{ui}:{gi}::0:0:{gecos}:{hm}:{sh}")
    mpw_file = stage_data / "private/etc/master.passwd"
    mpw_file.write_text("\n".join(mpw_lines) + "\n", encoding="utf-8")
    os.chmod(mpw_file, 0o600)

    sysctl_path = stage_data / "private/etc/sysctl.conf"
    with open(sysctl_path, "a", encoding="utf-8") as f:
        f.write("\nkern.memorystatus_highwater_enabled=0\n")

    log(f"provisioned GUI auto-login user '{name}' (uid={uid}, macOS {ver} {build})")

    if is_root:
        run_cmd(["chown", "-R", "501:20", str(stage_data / "Users/admin")], check=False, quiet=True)
        for p, mode in (
            (stage_data / "Users/Shared", 0o1777),
            (stage_data / "private/tmp", 0o1777),
            (stage_data / "private/var/tmp", 0o1777),
            (stage_data / "private/var/db/dslocal/nodes/Default", 0o700),
            (stage_data / "private/etc/kcpassword", 0o600),
            (stage_data / "private/etc/master.passwd", 0o600),
            (stage_data / "private/etc/sudoers", 0o440),
            (stage_data / "private/var/empty", 0o555),
            (stage_data / "private/var/root", 0o750),
        ):
            if p.exists():
                try:
                    os.chmod(p, mode)
                except OSError:
                    pass
        (stage_data / "private/var/db").mkdir(parents=True, exist_ok=True)
        (stage_data / "private/var/db/.naios-chown-done").touch()
