//! First-class Minimal GUI provisioning: `dslocal` users/groups, PBKDF2-HMAC-SHA512
//! `ShadowHashData`, `kcpassword` XOR auto-login, `SetupAssistant` bypass, and display/Dock prefs.

use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use plist::{Dictionary, Value};
use rand::RngCore;
use sha2::Sha512;
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;
use uuid::Uuid;

type HmacSha512 = Hmac<Sha512>;

/// Standard RFC 2898 PBKDF2-HMAC-SHA512 key derivation (compatible with macOS `SALTED-SHA512-PBKDF2`).
pub fn pbkdf2_hmac_sha512(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut block_idx: u32 = 1;
    while out.len() < out_len {
        let mut mac = HmacSha512::new_from_slice(password).expect("HMAC accepts any key length");
        mac.update(salt);
        mac.update(&block_idx.to_be_bytes());
        let mut u = mac.finalize().into_bytes();
        let mut t = u;
        for _ in 1..iterations {
            let mut m = HmacSha512::new_from_slice(password).expect("HMAC accepts any key length");
            m.update(&u);
            u = m.finalize().into_bytes();
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= *ui;
            }
        }
        let take = (out_len - out.len()).min(t.len());
        out.extend_from_slice(&t[..take]);
        block_idx += 1;
    }
    out
}

/// Encode macOS `/private/etc/kcpassword` using Apple's classic 11-byte repeating XOR key.
pub fn encode_kcpassword(password: &str) -> Vec<u8> {
    const KEY: [u8; 11] = [
        0x7D, 0x89, 0x52, 0x23, 0xD2, 0xBC, 0xDD, 0xEA, 0xA3, 0xB9, 0x1F,
    ];
    let mut buf = password.as_bytes().to_vec();
    buf.push(0);
    let rem = buf.len() % 12;
    if rem != 0 {
        buf.resize(buf.len() + (12 - rem), 0);
    }
    buf.iter()
        .enumerate()
        .map(|(i, &c)| c ^ KEY[i % KEY.len()])
        .collect()
}

fn dump_binary_plist(path: &Path, dict: &Dictionary, mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    plist::to_file_binary(path, &Value::Dictionary(dict.clone()))
        .with_context(|| format!("write binary plist '{}'", path.display()))?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    Ok(())
}

fn str_arr(items: &[&str]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|&s| Value::String(s.to_string()))
            .collect(),
    )
}

fn dict_from_pairs(pairs: Vec<(&str, Value)>) -> Dictionary {
    let mut d = Dictionary::new();
    for (k, v) in pairs {
        d.insert(k.to_string(), v);
    }
    d
}

/// Optional overrides for `provision_gui_data_with_opts`.
#[derive(Clone, Debug)]
pub struct GuiProvisionOpts<'a> {
    /// Whether to configure macOS automatic login (`autoLoginUser` + `/private/etc/kcpassword`).
    pub autologin: bool,
    /// App paths pinned in initial `com.apple.dock.plist` `persistent-apps`
    /// (e.g. `["/Applications/Ghostty.app"]`; empty slice `&[]` writes a clean empty Dock).
    pub dock_apps: &'a [String],
}

fn build_dock_tile(app_path: &str) -> Value {
    let trimmed = app_path.trim().trim_end_matches('/');
    let norm = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    let url = format!("file://{norm}/");
    let label = Path::new(&norm)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("App")
        .to_string();
    Value::Dictionary(dict_from_pairs(vec![
        (
            "tile-data",
            Value::Dictionary(dict_from_pairs(vec![
                (
                    "file-data",
                    Value::Dictionary(dict_from_pairs(vec![
                        ("_CFURLString", Value::String(url)),
                        ("_CFURLStringType", Value::Integer(15.into())),
                    ])),
                ),
                ("file-label", Value::String(label)),
                ("file-type", Value::Integer(41.into())),
            ])),
        ),
        ("tile-type", Value::String("file-tile".to_string())),
    ]))
}

/// Provision the default non-root admin user (`user` / `password`, uid 501, gid 20) onto
/// headless `core` (`stage_data`): `dslocal` user/group records with PBKDF2-HMAC-SHA512 password,
/// `/private/etc/{passwd,master.passwd,group}`, NOPASSWD sudoers, and `/Users/<user>/Library/{Preferences,Keychains}`.
pub fn provision_core_user(
    stage_data: &Path,
    user: &str,
    password: &str,
    is_root: bool,
) -> Result<()> {
    let dslocal_dir = stage_data.join("private/var/db/dslocal");
    if dslocal_dir.exists() {
        let _ = Command::new("chmod")
            .args(["-R", "u+rwX"])
            .arg(&dslocal_dir)
            .output();
    }

    let user_home_rel = format!("Users/{user}");
    for d in [
        "private/var/db/dslocal/nodes/Default/users",
        "private/var/db/dslocal/nodes/Default/groups",
        "private/etc/sudoers.d",
        "private/var/empty",
        "Users/Shared",
    ] {
        fs::create_dir_all(stage_data.join(d))?;
    }
    for sub in [
        "Library/Preferences",
        "Library/Keychains",
        "Library/Caches",
        "Library/Application Support",
    ] {
        fs::create_dir_all(stage_data.join(&user_home_rel).join(sub))?;
    }
    for d in ["Users/Shared", "private/tmp", "private/var/tmp"] {
        let p = stage_data.join(d);
        fs::create_dir_all(&p)?;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o1777));
    }
    let _ = fs::set_permissions(
        stage_data.join("private/var/empty"),
        fs::Permissions::from_mode(0o555),
    );

    let ds_root = stage_data.join("private/var/db/dslocal/nodes/Default");
    let users_dir = ds_root.join("users");
    let groups_dir = ds_root.join("groups");

    let uid: i64 = 501;
    let mut salt = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut salt);
    let iters: u32 = 45_000;
    let entropy = pbkdf2_hmac_sha512(password.as_bytes(), &salt, iters, 128);
    let inner_hash = dict_from_pairs(vec![
        ("entropy", Value::Data(entropy)),
        ("iterations", Value::Integer((iters as u64).into())),
        ("salt", Value::Data(salt.to_vec())),
    ]);
    let shadow_outer = dict_from_pairs(vec![(
        "SALTED-SHA512-PBKDF2",
        Value::Dictionary(inner_hash),
    )]);
    let mut shadow_bytes = Vec::new();
    plist::to_writer_binary(&mut shadow_bytes, &Value::Dictionary(shadow_outer))?;

    let admin_guid = Uuid::new_v5(
        &Uuid::NAMESPACE_DNS,
        format!("naios.user.{user}").as_bytes(),
    )
    .hyphenated()
    .to_string()
    .to_ascii_uppercase();
    let uid_str = uid.to_string();
    let home_str = format!("/Users/{user}");
    let user_dict = dict_from_pairs(vec![
        ("name", str_arr(&[user])),
        ("uid", str_arr(&[&uid_str])),
        ("gid", str_arr(&["20"])),
        ("home", str_arr(&[&home_str])),
        ("shell", str_arr(&["/bin/zsh"])),
        ("realname", str_arr(&["naiOS Admin"])),
        ("generateduid", str_arr(&[&admin_guid])),
        ("passwd", str_arr(&["********"])),
        (
            "authentication_authority",
            str_arr(&[";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>"]),
        ),
        (
            "ShadowHashData",
            Value::Array(vec![Value::Data(shadow_bytes)]),
        ),
    ]);
    dump_binary_plist(&users_dir.join(format!("{user}.plist")), &user_dict, 0o600)?;

    for (gname, gid, gguid) in [
        ("admin", "80", "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000050"),
        ("staff", "20", "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000014"),
    ] {
        let gp = groups_dir.join(format!("{gname}.plist"));
        let mut g = if gp.is_file() {
            plist::from_file::<_, Value>(&gp)
                .ok()
                .and_then(|v| v.into_dictionary())
                .unwrap_or_else(|| {
                    dict_from_pairs(vec![
                        ("name", str_arr(&[gname])),
                        ("gid", str_arr(&[gid])),
                        ("generateduid", str_arr(&[gguid])),
                    ])
                })
        } else {
            dict_from_pairs(vec![
                ("name", str_arr(&[gname])),
                ("gid", str_arr(&[gid])),
                ("generateduid", str_arr(&[gguid])),
            ])
        };
        let mut users_set: BTreeSet<String> = g
            .get("users")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_string().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        users_set.insert(user.to_string());
        g.insert(
            "users".to_string(),
            Value::Array(users_set.into_iter().map(Value::String).collect()),
        );
        let mut gm_set: BTreeSet<String> = g
            .get("groupmembers")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_string().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        gm_set.insert(admin_guid.clone());
        g.insert(
            "groupmembers".to_string(),
            Value::Array(gm_set.into_iter().map(Value::String).collect()),
        );
        dump_binary_plist(&gp, &g, 0o600)?;
    }

    // Ensure passwd & master.passwd also carry the user for tools reading flat files directly
    let passwd_path = stage_data.join("private/etc/passwd");
    let mut pw_lines: Vec<String> = if passwd_path.is_file() {
        fs::read_to_string(&passwd_path)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    };
    let existing: BTreeSet<String> = pw_lines
        .iter()
        .filter(|l| !l.is_empty() && !l.starts_with('#') && l.contains(':'))
        .map(|l| l.split(':').next().unwrap_or("").to_string())
        .collect();
    if !existing.contains(user) {
        pw_lines.push(format!(
            "{user}:*:{uid}:20:naiOS Admin:/Users/{user}:/bin/zsh"
        ));
        fs::write(&passwd_path, format!("{}\n", pw_lines.join("\n")))?;
        let _ = fs::set_permissions(&passwd_path, fs::Permissions::from_mode(0o644));
        let mpw_lines: Vec<String> = pw_lines
            .iter()
            .map(|l| {
                if l.is_empty() || l.starts_with('#') {
                    return l.clone();
                }
                let parts: Vec<&str> = l.split(':').collect();
                if parts.len() == 7 {
                    format!(
                        "{}:{}:{}:{}::0:0:{}:{}:{}",
                        parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
                    )
                } else {
                    l.clone()
                }
            })
            .collect();
        let mpw_file = stage_data.join("private/etc/master.passwd");
        fs::write(&mpw_file, format!("{}\n", mpw_lines.join("\n")))?;
        let _ = fs::set_permissions(&mpw_file, fs::Permissions::from_mode(0o600));
    }

    // Add NOPASSWD sudoers drop-in for the default user
    let sudoers_dropin = stage_data.join(format!("private/etc/sudoers.d/90-nai-{user}"));
    fs::write(&sudoers_dropin, format!("{user} ALL=(ALL) NOPASSWD: ALL\n"))?;
    let _ = fs::set_permissions(&sudoers_dropin, fs::Permissions::from_mode(0o440));

    if is_root {
        let home = stage_data.join(&user_home_rel);
        let _ = Command::new("chown")
            .args(["-R", "501:20"])
            .arg(&home)
            .output();
        let _ = fs::set_permissions(
            stage_data.join("private/var/db/dslocal/nodes/Default"),
            fs::Permissions::from_mode(0o700),
        );
    }
    Ok(())
}

/// Provision GUI auto-login (`user` / `password`, uid 501), `dslocal`, `SetupAssistant` bypass,
/// PowerManagement, and default Terminal Dock preferences onto `stage_data`.
pub fn provision_gui_data(
    stage_data: &Path,
    stage_sys: &Path,
    user: &str,
    password: &str,
    is_root: bool,
) -> Result<()> {
    let default_dock = vec![crate::profile::DEFAULT_DOCK_APP_TERMINAL.to_string()];
    provision_gui_data_with_opts(
        stage_data,
        stage_sys,
        user,
        password,
        is_root,
        &GuiProvisionOpts {
            autologin: true,
            dock_apps: &default_dock,
        },
    )
}

/// Provision GUI userland preferences with configurable `autologin` and `dock_apps`.
pub fn provision_gui_data_with_opts(
    stage_data: &Path,
    stage_sys: &Path,
    user: &str,
    password: &str,
    is_root: bool,
    opts: &GuiProvisionOpts<'_>,
) -> Result<()> {
    let dslocal_dir = stage_data.join("private/var/db/dslocal");
    if dslocal_dir.exists() {
        let _ = Command::new("chmod")
            .args(["-R", "u+rwX"])
            .arg(&dslocal_dir)
            .output();
    }

    let user_home_rel = format!("Users/{user}");
    for d in [
        "private/var/db/dslocal/nodes/Default/users",
        "private/var/db/dslocal/nodes/Default/groups",
        "private/var/db/ConfigurationProfiles",
        "private/var/folders",
        "Library/Caches",
        "Library/Application Support",
        "Library/ColorSync",
        "Users/Shared",
    ] {
        fs::create_dir_all(stage_data.join(d))?;
    }
    for sub in [
        "Library/Containers",
        "Library/Group Containers",
        "Library/Preferences",
        "Library/Keychains",
        "Library/Caches",
        "Library/Application Support",
        "Desktop",
        "Documents",
        "Downloads",
    ] {
        fs::create_dir_all(stage_data.join(&user_home_rel).join(sub))?;
    }
    for d in ["Users/Shared", "private/tmp", "private/var/tmp"] {
        let p = stage_data.join(d);
        fs::create_dir_all(&p)?;
        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o1777));
    }

    let ds_root = stage_data.join("private/var/db/dslocal/nodes/Default");
    let users_dir = ds_root.join("users");
    let groups_dir = ds_root.join("groups");

    // Seed system users from /private/etc/passwd
    let passwd_path = stage_data.join("private/etc/passwd");
    if passwd_path.is_file() {
        let text = fs::read_to_string(&passwd_path).unwrap_or_default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() < 7 {
                continue;
            }
            let (uname, uid_s, gid_s, gecos, home, shell) =
                (parts[0], parts[2], parts[3], parts[4], parts[5], parts[6]);
            let upath = users_dir.join(format!("{uname}.plist"));
            if !upath.exists() {
                let uguid = Uuid::new_v5(
                    &Uuid::NAMESPACE_DNS,
                    format!("naios.sysuser.{uname}").as_bytes(),
                )
                .hyphenated()
                .to_string()
                .to_ascii_uppercase();
                let d = dict_from_pairs(vec![
                    ("name", str_arr(&[uname])),
                    ("uid", str_arr(&[uid_s])),
                    ("gid", str_arr(&[gid_s])),
                    (
                        "realname",
                        str_arr(&[if gecos.is_empty() { uname } else { gecos }]),
                    ),
                    (
                        "home",
                        str_arr(&[if home.is_empty() { "/var/empty" } else { home }]),
                    ),
                    (
                        "shell",
                        str_arr(&[if shell.is_empty() {
                            "/usr/bin/false"
                        } else {
                            shell
                        }]),
                    ),
                    ("passwd", str_arr(&["*"])),
                    ("generateduid", str_arr(&[&uguid])),
                ]);
                dump_binary_plist(&upath, &d, 0o600)?;
            }
        }
    }

    // Seed system groups from /private/etc/group
    let group_path = stage_data.join("private/etc/group");
    if group_path.is_file() {
        let text = fs::read_to_string(&group_path).unwrap_or_default();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() < 4 {
                continue;
            }
            let (gname, gid_s, members_s) = (parts[0], parts[2], parts[3]);
            let gpath = groups_dir.join(format!("{gname}.plist"));
            if !gpath.exists() {
                let gguid = Uuid::new_v5(
                    &Uuid::NAMESPACE_DNS,
                    format!("naios.sysgroup.{gname}").as_bytes(),
                )
                .hyphenated()
                .to_string()
                .to_ascii_uppercase();
                let mut d = dict_from_pairs(vec![
                    ("name", str_arr(&[gname])),
                    ("gid", str_arr(&[gid_s])),
                    ("passwd", str_arr(&["*"])),
                    ("generateduid", str_arr(&[&gguid])),
                ]);
                let members: Vec<Value> = members_s
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(|s| Value::String(s.to_string()))
                    .collect();
                if !members.is_empty() {
                    d.insert("users".to_string(), Value::Array(members));
                }
                dump_binary_plist(&gpath, &d, 0o600)?;
            }
        }
    }

    // Create primary GUI auto-login admin user (uid 501)
    let uid: i64 = 501;
    let mut salt = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut salt);
    let iters: u32 = 45_000;
    let entropy = pbkdf2_hmac_sha512(password.as_bytes(), &salt, iters, 128);
    let inner_hash = dict_from_pairs(vec![
        ("entropy", Value::Data(entropy)),
        ("iterations", Value::Integer((iters as u64).into())),
        ("salt", Value::Data(salt.to_vec())),
    ]);
    let shadow_outer = dict_from_pairs(vec![(
        "SALTED-SHA512-PBKDF2",
        Value::Dictionary(inner_hash),
    )]);
    let mut shadow_bytes = Vec::new();
    plist::to_writer_binary(&mut shadow_bytes, &Value::Dictionary(shadow_outer))?;

    let admin_guid = Uuid::new_v5(
        &Uuid::NAMESPACE_DNS,
        format!("naios.user.{user}").as_bytes(),
    )
    .hyphenated()
    .to_string()
    .to_ascii_uppercase();
    let uid_str = uid.to_string();
    let home_str = format!("/Users/{user}");
    let user_dict = dict_from_pairs(vec![
        ("name", str_arr(&[user])),
        ("uid", str_arr(&[&uid_str])),
        ("gid", str_arr(&["20"])),
        ("home", str_arr(&[&home_str])),
        ("shell", str_arr(&["/bin/zsh"])),
        ("realname", str_arr(&["naiOS Admin"])),
        ("generateduid", str_arr(&[&admin_guid])),
        ("passwd", str_arr(&["********"])),
        (
            "authentication_authority",
            str_arr(&[";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>"]),
        ),
        (
            "ShadowHashData",
            Value::Array(vec![Value::Data(shadow_bytes)]),
        ),
    ]);
    dump_binary_plist(&users_dir.join(format!("{user}.plist")), &user_dict, 0o600)?;

    for (gname, gid, gguid) in [
        ("admin", "80", "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000050"),
        ("staff", "20", "ABCDEFAB-CDEF-ABCD-EFAB-CDEF00000014"),
    ] {
        let gp = groups_dir.join(format!("{gname}.plist"));
        let mut g = if gp.is_file() {
            plist::from_file::<_, Value>(&gp)
                .ok()
                .and_then(|v| v.into_dictionary())
                .unwrap_or_else(|| {
                    dict_from_pairs(vec![
                        ("name", str_arr(&[gname])),
                        ("gid", str_arr(&[gid])),
                        ("generateduid", str_arr(&[gguid])),
                    ])
                })
        } else {
            dict_from_pairs(vec![
                ("name", str_arr(&[gname])),
                ("gid", str_arr(&[gid])),
                ("generateduid", str_arr(&[gguid])),
            ])
        };
        let mut users_set: BTreeSet<String> = g
            .get("users")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_string().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        users_set.insert(user.to_string());
        g.insert(
            "users".to_string(),
            Value::Array(users_set.into_iter().map(Value::String).collect()),
        );
        let mut gm_set: BTreeSet<String> = g
            .get("groupmembers")
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_string().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        gm_set.insert(admin_guid.clone());
        g.insert(
            "groupmembers".to_string(),
            Value::Array(gm_set.into_iter().map(Value::String).collect()),
        );
        dump_binary_plist(&gp, &g, 0o600)?;
    }

    // /private/etc/kcpassword & LoginWindow (respecting opts.autologin)
    let mut lw_pairs = vec![
        ("GuestEnabled", Value::Boolean(false)),
        ("lastUser", Value::String("loggedIn".to_string())),
        ("lastUserName", Value::String(user.to_string())),
        ("DisableScreenLock", Value::Boolean(true)),
        ("DisableScreenLockImmediate", Value::Boolean(true)),
        ("TALLogoutSavesState", Value::Boolean(false)),
        ("LoginwindowLaunchesRelaunchApps", Value::Boolean(false)),
    ];
    if opts.autologin {
        let kcp = stage_data.join("private/etc/kcpassword");
        if let Some(p) = kcp.parent() {
            fs::create_dir_all(p)?;
        }
        fs::write(&kcp, encode_kcpassword(password))?;
        let _ = fs::set_permissions(&kcp, fs::Permissions::from_mode(0o600));
        lw_pairs.insert(0, ("autoLoginUserUID", Value::Integer(uid.into())));
        lw_pairs.insert(0, ("autoLoginUser", Value::String(user.to_string())));
    }
    let lw_dict = dict_from_pairs(lw_pairs);
    dump_binary_plist(
        &stage_data.join("Library/Preferences/com.apple.loginwindow.plist"),
        &lw_dict,
        0o644,
    )?;

    let ss_dict = dict_from_pairs(vec![
        ("idleTime", Value::Integer(0.into())),
        ("loginWindowIdleTime", Value::Integer(0.into())),
        ("askForPassword", Value::Integer(0.into())),
        ("askForPasswordDelay", Value::Integer(0.into())),
    ]);
    dump_binary_plist(
        &stage_data.join("Library/Preferences/com.apple.screensaver.plist"),
        &ss_dict,
        0o644,
    )?;
    for mp_dir in [
        stage_data.join("Library/Managed Preferences"),
        stage_data.join("Library/Managed Preferences").join(user),
    ] {
        fs::create_dir_all(&mp_dir)?;
        dump_binary_plist(&mp_dir.join("com.apple.screensaver.plist"), &ss_dict, 0o644)?;
        let managed_lw = dict_from_pairs(vec![
            ("DisableScreenLock", Value::Boolean(true)),
            ("DisableScreenLockImmediate", Value::Boolean(true)),
            ("TALLogoutSavesState", Value::Boolean(false)),
            ("LoginwindowLaunchesRelaunchApps", Value::Boolean(false)),
        ]);
        dump_binary_plist(
            &mp_dir.join("com.apple.loginwindow.plist"),
            &managed_lw,
            0o644,
        )?;
    }

    let pm_ac = dict_from_pairs(vec![
        ("Disk Sleep Timer", Value::Integer(0.into())),
        ("Display Sleep Timer", Value::Integer(0.into())),
        ("System Sleep Timer", Value::Integer(0.into())),
        ("Hibernatemode", Value::Integer(0.into())),
        ("Standby Enabled", Value::Integer(0.into())),
        ("Sleep On Power Button", Value::Integer(0.into())),
        ("PowerNap", Value::Integer(0.into())),
        ("TTYSKEEPALIVE", Value::Integer(1.into())),
    ]);
    let pm_dict = dict_from_pairs(vec![
        (
            "ActivePowerProfiles",
            Value::Dictionary(dict_from_pairs(vec![(
                "AC Power",
                Value::Integer((-1i64).into()),
            )])),
        ),
        (
            "Custom Profile",
            Value::Dictionary(dict_from_pairs(vec![(
                "AC Power",
                Value::Dictionary(pm_ac),
            )])),
        ),
    ]);
    dump_binary_plist(
        &stage_data.join("Library/Preferences/SystemConfiguration/com.apple.PowerManagement.plist"),
        &pm_dict,
        0o644,
    )?;

    let kb_dict = dict_from_pairs(vec![(
        "keyboardtype",
        Value::Dictionary(dict_from_pairs(vec![("0-0-0", Value::Integer(40.into()))])),
    )]);
    dump_binary_plist(
        &stage_data.join("Library/Preferences/com.apple.keyboardtype.plist"),
        &kb_dict,
        0o644,
    )?;

    fs::create_dir_all(stage_data.join("private/var/db"))?;
    fs::write(stage_data.join("private/var/db/.AppleSetupDone"), b"")?;
    let home = stage_data.join(&user_home_rel);
    fs::write(home.join(".skipbuddy"), b"")?;

    // Read ProductVersion & ProductBuildVersion from SystemVersion.plist
    let (mut ver, mut build) = ("26.5".to_string(), "25F71".to_string());
    let sv_path = stage_sys.join("System/Library/CoreServices/SystemVersion.plist");
    if sv_path.is_file() {
        if let Ok(Value::Dictionary(sv)) = plist::from_file::<_, Value>(&sv_path) {
            if let Some(v) = sv.get("ProductVersion").and_then(|x| x.as_string()) {
                ver = v.to_string();
            }
            if let Some(b) = sv.get("ProductBuildVersion").and_then(|x| x.as_string()) {
                build = b.to_string();
            }
        }
    }

    let mut seen = Dictionary::new();
    for k in [
        "DidSeeCloudSetup",
        "DidSeePrivacy",
        "DidSeeSiriSetup",
        "DidSeeTouchIDSetup",
        "DidSeeScreenTime",
        "DidSeeAppearanceSetup",
        "DidSeeAccessibility",
        "DidSeeActivationLock",
        "DidSeeTermsOfAddress",
        "DidSeeIntelligence",
        "DidSeeApplePaySetup",
        "DidSeeAvatarSetup",
        "DidSeeiCloudLoginForStorageServices",
        "DidSeeSyncSetup",
        "DidSeeSyncSetup2",
        "DidSeeTrueTonePrivacy",
        "DidSeeWalletSetup",
        "SkipFirstLoginOptimization",
    ] {
        seen.insert(k.to_string(), Value::Boolean(true));
    }
    for k in [
        "LastSeenCloudProductVersion",
        "LastSeenDiagnosticsProductVersion",
        "LastSeenSiriProductVersion",
        "LastSeenGlassTintUpsellProductVersion",
        "LastSeenIntelligenceProductVersion",
        "LastSeenSyncProductVersion",
        "LastSeeniCloudStorageServicesProductVersion",
        "LastSeenAgeRangeSelectionProductVersion",
        "LastPreLoginTasksPerformedVersion",
        "PreviousSystemVersion",
        "InitialSetupProductVersion",
        "LastLaunchedMiniBuddyForStorageServicesVersion",
    ] {
        seen.insert(k.to_string(), Value::String(ver.clone()));
    }
    for k in [
        "LastSeenBuddyBuildVersion",
        "LastPreLoginTasksPerformedBuild",
        "PreviousBuildVersion",
        "InitialSetupBuildVersion",
    ] {
        seen.insert(k.to_string(), Value::String(build.clone()));
    }
    seen.insert(
        "MiniBuddyLaunchReason".to_string(),
        Value::Integer(0.into()),
    );
    seen.insert(
        "MiniBuddyShouldLaunchToResumeSetup".to_string(),
        Value::Boolean(false),
    );
    seen.insert(
        "LastPrivacyBundleVersion".to_string(),
        Value::String("2".to_string()),
    );
    seen.insert(
        "selectedFDEEscrowType".to_string(),
        Value::String("DeclinedFDE".to_string()),
    );
    seen.insert("InitialAccountOnMac".to_string(), Value::Boolean(false));
    dump_binary_plist(
        &home.join("Library/Preferences/com.apple.SetupAssistant.plist"),
        &seen,
        0o644,
    )?;

    let user_lw = dict_from_pairs(vec![
        ("MiniBuddyLaunch", Value::Boolean(false)),
        ("DisableScreenLock", Value::Boolean(true)),
        ("TALLogoutSavesState", Value::Boolean(false)),
        ("LoginwindowLaunchesRelaunchApps", Value::Boolean(false)),
    ]);
    dump_binary_plist(
        &home.join("Library/Preferences/com.apple.loginwindow.plist"),
        &user_lw,
        0o600,
    )?;
    dump_binary_plist(
        &home.join("Library/Preferences/com.apple.screensaver.plist"),
        &dict_from_pairs(vec![
            ("idleTime", Value::Integer(0.into())),
            ("askForPassword", Value::Integer(0.into())),
            ("askForPasswordDelay", Value::Integer(0.into())),
        ]),
        0o644,
    )?;
    dump_binary_plist(
        &home.join("Library/Preferences/.GlobalPreferences.plist"),
        &dict_from_pairs(vec![
            ("NSDisabledDictationMenuItem", Value::Boolean(true)),
            ("NSDisabledCharacterPaletteMenuItem", Value::Boolean(true)),
        ]),
        0o644,
    )?;
    dump_binary_plist(
        &home.join("Library/Preferences/com.apple.HIToolbox.plist"),
        &dict_from_pairs(vec![("AppleFnUsageType", Value::Integer(0.into()))]),
        0o644,
    )?;

    let persistent_apps: Vec<Value> = opts.dock_apps.iter().map(|p| build_dock_tile(p)).collect();
    let mut dock_pairs = vec![
        ("version", Value::Integer(1.into())),
        ("loc", Value::String("en_US:US".to_string())),
        ("persistent-apps", Value::Array(persistent_apps)),
        ("persistent-others", Value::Array(vec![])),
        ("recent-apps", Value::Array(vec![])),
        ("show-recents", Value::Boolean(false)),
        ("mod-count", Value::Integer(99.into())),
    ];
    if opts.dock_apps.is_empty() {
        // Pure `gui-base` mode: keep `Dock.app` strictly as the invisible `com.apple.dock.server`
        // Spaces/WindowManager coordinator (required by macOS 26 WindowServer to drop the login
        // shield), while hiding the visual Dock bar completely offscreen.
        dock_pairs.push(("autohide", Value::Boolean(true)));
        dock_pairs.push(("autohide-delay", Value::Real(1000.0)));
        dock_pairs.push(("no-bouncing", Value::Boolean(true)));
    }
    dump_binary_plist(
        &home.join("Library/Preferences/com.apple.dock.plist"),
        &dict_from_pairs(dock_pairs),
        0o644,
    )?;

    let empty_dir = stage_data.join("private/var/empty");
    fs::create_dir_all(&empty_dir)?;
    let _ = fs::set_permissions(&empty_dir, fs::Permissions::from_mode(0o555));
    for sub in ["Library/Caches", "Library/Preferences", "Library/Logs"] {
        fs::create_dir_all(stage_data.join("private/var/root").join(sub))?;
    }
    let _ = fs::set_permissions(
        stage_data.join("private/var/root"),
        fs::Permissions::from_mode(0o750),
    );
    fs::create_dir_all(stage_data.join("private/var/db/diagnostics"))?;
    fs::create_dir_all(stage_data.join("Library/Logs/DiagnosticReports"))?;

    // Update passwd & master.passwd
    let mut pw_lines: Vec<String> = if passwd_path.is_file() {
        fs::read_to_string(&passwd_path)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    };
    let existing: BTreeSet<String> = pw_lines
        .iter()
        .filter(|l| !l.is_empty() && !l.starts_with('#') && l.contains(':'))
        .map(|l| l.split(':').next().unwrap_or("").to_string())
        .collect();
    if !existing.contains("_windowserver") {
        pw_lines.push("_windowserver:*:88:88:WindowServer:/var/empty:/usr/bin/false".to_string());
    }
    if !existing.contains(user) {
        pw_lines.push(format!(
            "{user}:*:{uid}:20:naiOS Admin:/Users/{user}:/bin/zsh"
        ));
    }
    fs::write(&passwd_path, format!("{}\n", pw_lines.join("\n")))?;
    let _ = fs::set_permissions(&passwd_path, fs::Permissions::from_mode(0o644));

    let mpw_lines: Vec<String> = pw_lines
        .iter()
        .map(|l| {
            if l.is_empty() || l.starts_with('#') {
                return l.clone();
            }
            let parts: Vec<&str> = l.split(':').collect();
            if parts.len() == 7 {
                format!(
                    "{}:{}:{}:{}::0:0:{}:{}:{}",
                    parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
                )
            } else {
                l.clone()
            }
        })
        .collect();
    let mpw_file = stage_data.join("private/etc/master.passwd");
    fs::write(&mpw_file, format!("{}\n", mpw_lines.join("\n")))?;
    let _ = fs::set_permissions(&mpw_file, fs::Permissions::from_mode(0o600));

    let sysctl_path = stage_data.join("private/etc/sysctl.conf");
    let mut sysctl = fs::read_to_string(&sysctl_path).unwrap_or_default();
    if !sysctl.contains("kern.memorystatus_highwater_enabled=0") {
        sysctl.push_str("\nkern.memorystatus_highwater_enabled=0\n");
        fs::write(&sysctl_path, sysctl)?;
    }

    if is_root {
        let _ = Command::new("chown")
            .args(["-R", "501:20"])
            .arg(&home)
            .output();
        for (rel, mode) in [
            ("Users/Shared", 0o1777u32),
            ("private/tmp", 0o1777),
            ("private/var/tmp", 0o1777),
            ("private/var/db/dslocal/nodes/Default", 0o700),
            ("private/etc/kcpassword", 0o600),
            ("private/etc/master.passwd", 0o600),
            ("private/etc/sudoers", 0o440),
            ("private/var/empty", 0o555),
            ("private/var/root", 0o750),
        ] {
            let p = stage_data.join(rel);
            if p.exists() {
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(mode));
            }
        }
        fs::write(stage_data.join("private/var/db/.naios-chown-done"), b"")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provision_gui_data_writes_valid_dslocal_kcpassword_and_setup_assistant() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let sys = tmp.path().join("sys");
        fs::create_dir_all(sys.join("System/Library/CoreServices")).unwrap();
        fs::create_dir_all(data.join("private/etc")).unwrap();
        fs::write(
            data.join("private/etc/passwd"),
            "root:*:0:0:System Administrator:/var/root:/bin/sh\n",
        )
        .unwrap();
        let sv = dict_from_pairs(vec![
            ("ProductVersion", Value::String("26.5".to_string())),
            ("ProductBuildVersion", Value::String("25F71".to_string())),
        ]);
        plist::to_file_xml(
            sys.join("System/Library/CoreServices/SystemVersion.plist"),
            &Value::Dictionary(sv),
        )
        .unwrap();

        provision_gui_data(&data, &sys, "admin", "admin", false).unwrap();

        // Check kcpassword length (multiple of 12) and non-plaintext
        let kcp = fs::read(data.join("private/etc/kcpassword")).unwrap();
        assert_eq!(kcp.len(), 12);
        assert_ne!(&kcp[..5], b"admin");

        // Check dslocal user plist has valid ShadowHashData binary plist
        let user_pl: Value =
            plist::from_file(data.join("private/var/db/dslocal/nodes/Default/users/admin.plist"))
                .unwrap();
        let ud = user_pl.as_dictionary().unwrap();
        let sh_data = ud["ShadowHashData"].as_array().unwrap()[0]
            .as_data()
            .unwrap();
        let sh_val: Value = plist::from_bytes(sh_data).unwrap();
        let pbkdf = sh_val.as_dictionary().unwrap()["SALTED-SHA512-PBKDF2"]
            .as_dictionary()
            .unwrap();
        assert_eq!(pbkdf["entropy"].as_data().unwrap().len(), 128);
        assert_eq!(pbkdf["salt"].as_data().unwrap().len(), 32);

        // Check SetupAssistant plist matches SystemVersion 26.5 / 25F71
        let sa: Value = plist::from_file(
            data.join("Users/admin/Library/Preferences/com.apple.SetupAssistant.plist"),
        )
        .unwrap();
        assert_eq!(
            sa.as_dictionary().unwrap()["LastSeenBuddyBuildVersion"].as_string(),
            Some("25F71")
        );
    }

    #[test]
    fn provision_gui_data_with_opts_supports_empty_gui_base_dock_and_custom_apps() {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        let sys = tmp.path().join("sys");
        fs::create_dir_all(sys.join("System/Library/CoreServices")).unwrap();
        fs::create_dir_all(data.join("private/etc")).unwrap();
        fs::write(
            data.join("private/etc/passwd"),
            "root:*:0:0:System Administrator:/var/root:/bin/sh\n",
        )
        .unwrap();

        // 1. Clean gui-base: empty dock_apps + autologin disabled
        provision_gui_data_with_opts(
            &data,
            &sys,
            "nai",
            "nai",
            false,
            &GuiProvisionOpts {
                autologin: false,
                dock_apps: &[],
            },
        )
        .unwrap();
        assert!(!data.join("private/etc/kcpassword").exists());
        let dock: Value =
            plist::from_file(data.join("Users/nai/Library/Preferences/com.apple.dock.plist"))
                .unwrap();
        assert!(dock.as_dictionary().unwrap()["persistent-apps"]
            .as_array()
            .unwrap()
            .is_empty());

        // 2. Custom Ghostty distro dock tile
        let apps = vec!["/Applications/Ghostty.app".to_string()];
        provision_gui_data_with_opts(
            &data,
            &sys,
            "nai",
            "nai",
            false,
            &GuiProvisionOpts {
                autologin: true,
                dock_apps: &apps,
            },
        )
        .unwrap();
        assert!(data.join("private/etc/kcpassword").is_file());
        let dock2: Value =
            plist::from_file(data.join("Users/nai/Library/Preferences/com.apple.dock.plist"))
                .unwrap();
        let pa = dock2.as_dictionary().unwrap()["persistent-apps"]
            .as_array()
            .unwrap();
        assert_eq!(pa.len(), 1);
        assert_eq!(
            pa[0].as_dictionary().unwrap()["tile-data"]
                .as_dictionary()
                .unwrap()["file-label"]
                .as_string(),
            Some("Ghostty")
        );
    }
}
