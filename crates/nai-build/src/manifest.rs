//! Hybrid OCI `manifest.json` + `config.json` + local image directory assembler (§4.2–4.4),
//! built directly on standard `oci-spec` (`ImageManifest`, `ImageConfiguration`, `Config`,
//! `RootFs`, `History`, `Descriptor`, `Digest`).

use crate::cache::{sha256_file, BlobStore};
use anyhow::{Context, Result};
use nai_oci::{
    NAI_ANNOTATION_DYLD_UUID, NAI_ANNOTATION_KERNEL_DIGEST, NAI_ANNOTATION_KERNEL_TYPE,
    NAI_ANNOTATION_OS_BUILD, NAI_ANNOTATION_OS_VERSION, NAI_ANNOTATION_STARTUP_MANIFEST_DIGEST,
    NAI_ANNOTATION_STORAGE_BLOCK_SIZE, NAI_ANNOTATION_STORAGE_PREFETCH, NAI_ANNOTATION_VARIANT,
    NAI_AUX_DISK_MEDIA_TYPE, NAI_CONFIG_MEDIA_TYPE, NAI_KERNEL_MEDIA_TYPE, NAI_LAYER_MEDIA_TYPE,
    NAI_STARTUP_MANIFEST_MEDIA_TYPE,
};
use nai_protocol::{
    Devices, DiskBackendKind, ImageBuildProvenance, ImageKind, ImageLineage, ImageRecommendConfig,
    ImageRecord, ImageRuntimeConfig, LayerRef, MachineType, RootfsFsKind,
};
use oci_spec::image::{
    Arch, ConfigBuilder, Descriptor, DescriptorBuilder, Digest as OciDigest, History,
    HistoryBuilder, ImageConfiguration, ImageConfigurationBuilder, ImageManifestBuilder, MediaType,
    Os, RootFsBuilder, SCHEMA_VERSION,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

/// One entry in OCI `config.json`'s `history` array.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OciHistoryEntry {
    pub created: String,
    pub created_by: String,
    #[serde(default)]
    pub empty_layer: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct NaiConfigExtension {
    schema_version: u32,
    #[serde(default)]
    compression: String,
    image_kind: ImageKind,
    rootfs_fs: RootfsFsKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    boot: Option<nai_protocol::ImageBoot>,
    #[serde(default, skip_serializing_if = "Devices::is_empty")]
    devices: Devices,
    virtual_size: u64,
    runtime_config: ImageRuntimeConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recommend: Option<ImageRecommendConfig>,
}

/// Standard `oci-spec` `ImageConfiguration` augmented with the `nai` extension block.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct NaiOciImageConfiguration {
    #[serde(flatten)]
    oci: ImageConfiguration,
    nai: NaiConfigExtension,
}

/// Complete inputs for assembling a built image on disk and producing its [`ImageRecord`].
pub struct AssembleImageInput {
    pub image_name: String,
    pub data_dir: PathBuf,
    pub image_kind: ImageKind,
    pub rootfs_fs: RootfsFsKind,
    pub machine_type: MachineType,
    pub devices: Devices,
    pub os_version: Option<String>,
    pub lineage: ImageLineage,
    pub kernel_path: Option<PathBuf>,
    pub virtual_size: u64,
    pub layer_refs: Vec<LayerRef>,
    pub aux_path: Option<PathBuf>,
    pub aux_digest: Option<String>,
    pub storage_block_size: Option<u64>,
    pub storage_prefetch: Option<String>,
    pub startup_manifest_path: Option<PathBuf>,
    pub startup_manifest_digest: Option<String>,
    pub boot_args: Option<String>,
    pub ecid: Option<u64>,
    pub runtime_config: ImageRuntimeConfig,
    pub recommend: Option<ImageRecommendConfig>,
    pub history: Vec<OciHistoryEntry>,
    pub build_provenance: Option<ImageBuildProvenance>,
    pub warm_snapshot_id: Option<String>,
}

pub struct AssembledImage {
    pub record: ImageRecord,
    pub manifest_digest: String,
    pub manifest_path: PathBuf,
    pub config_path: PathBuf,
}

/// Sanitize a tag/image name into a safe single directory segment under `<data_dir>/images/`.
pub fn safe_image_dir_name(image_name: &str) -> String {
    image_name
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' => c,
            _ => '_',
        })
        .collect()
}

/// Format an RFC-3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn utc_rfc3339_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Write `oci-spec`-validated `config.json` & `manifest.json`, local blob symlinks, and return
/// the finalized [`ImageRecord`].
pub fn assemble_image(input: AssembleImageInput) -> Result<AssembledImage> {
    input
        .image_kind
        .validate_boot(
            input.machine_type,
            input.kernel_path.as_ref().is_some_and(|p| p.is_file()),
            input.aux_path.is_some(),
            input.ecid,
            input.boot_args.as_deref(),
            &input.devices,
        )
        .map_err(anyhow::Error::msg)?;
    let blob_store = BlobStore::new(&input.data_dir);
    let dir_name = safe_image_dir_name(&input.image_name);
    let image_dir = input.data_dir.join("images").join(&dir_name);
    std::fs::create_dir_all(&image_dir)
        .with_context(|| format!("create image dir '{}'", image_dir.display()))?;

    // Clean any stale numbered layer symlinks before writing new ones.
    if let Ok(entries) = std::fs::read_dir(&image_dir) {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let s = fname.to_string_lossy();
            if s.ends_with(".obd") || s.ends_with(".zstd.obd") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    let mut manifest_layers: Vec<Descriptor> = Vec::new();
    let mut diff_ids: Vec<String> = Vec::new();
    let mut local_layer_paths: Vec<PathBuf> = Vec::new();
    let mut canonical_layer_refs: Vec<LayerRef> = Vec::new();

    for (idx, lref) in input.layer_refs.iter().enumerate() {
        match lref {
            LayerRef::Local {
                path,
                digest,
                size_bytes,
            } => {
                let target_blob = if path.is_file() {
                    path.clone()
                } else if let Some(ref d) = digest {
                    blob_store.blob_path(d)?
                } else {
                    path.clone()
                };
                let (resolved_digest, resolved_size) = match (digest.clone(), *size_bytes) {
                    (Some(d), Some(sz)) => (d, sz),
                    (Some(d), None) => {
                        let sz = std::fs::metadata(&target_blob)
                            .map(|m| m.len())
                            .unwrap_or(0);
                        (d, sz)
                    }
                    (None, _) => sha256_file(&target_blob)?,
                };
                let short = resolved_digest
                    .strip_prefix("sha256:")
                    .unwrap_or(&resolved_digest)
                    .chars()
                    .take(12)
                    .collect::<String>();
                let codec = nai_oci::LayerEncoding::detect(&target_blob)?;
                let link_name = format!("{idx:02}-{short}.{}.obd", codec.name());
                let link_path = image_dir.join(&link_name);
                let _ = std::fs::remove_file(&link_path);
                #[cfg(unix)]
                {
                    std::os::unix::fs::symlink(&target_blob, &link_path).with_context(|| {
                        format!(
                            "symlink layer '{}' -> '{}'",
                            link_path.display(),
                            target_blob.display()
                        )
                    })?;
                }
                local_layer_paths.push(link_path);
                canonical_layer_refs.push(LayerRef::Local {
                    path: target_blob,
                    digest: Some(resolved_digest.clone()),
                    size_bytes: Some(resolved_size),
                });
                diff_ids.push(resolved_digest.clone());

                let oci_dig = OciDigest::from_str(&resolved_digest)
                    .with_context(|| format!("invalid OCI layer digest '{resolved_digest}'"))?;
                let desc = DescriptorBuilder::default()
                    .media_type(MediaType::from(codec.media_type()))
                    .digest(oci_dig)
                    .size(resolved_size)
                    .annotations(HashMap::from([
                        ("org.opencontainers.image.title".to_owned(), link_name),
                        ("io.nai.layer.role".to_owned(), "overlaybd".to_owned()),
                    ]))
                    .build()
                    .context("build OCI local layer descriptor")?;
                manifest_layers.push(desc);
            }
            LayerRef::External {
                oci_ref,
                digest,
                size_bytes,
                media_type,
                title,
            } => {
                // External layers are NEVER symlinked into images/<name>/ — they remain lazy remote!
                let mut annotations = HashMap::new();
                annotations.insert("io.nai.layer.role".to_owned(), "overlaybd".to_owned());
                annotations.insert("org.naios.layer.oci-ref".to_string(), oci_ref.clone());
                if let Some(ref t) = title {
                    annotations.insert("org.opencontainers.image.title".to_string(), t.clone());
                }
                let oci_dig = OciDigest::from_str(digest)
                    .with_context(|| format!("invalid OCI external layer digest '{digest}'"))?;
                let desc = DescriptorBuilder::default()
                    .media_type(MediaType::from(
                        media_type.as_deref().unwrap_or(NAI_LAYER_MEDIA_TYPE),
                    ))
                    .digest(oci_dig)
                    .size(*size_bytes)
                    .annotations(annotations)
                    .build()
                    .context("build OCI external layer descriptor")?;
                manifest_layers.push(desc);
                diff_ids.push(digest.clone());
                canonical_layer_refs.push(lref.clone());
            }
        }
    }

    // Handle aux.img via content-addressed BlobStore symlink (deduplicated across tags & builds;
    // supports both inherited base `aux.img` and `--capture-aux` NVRAM/LocalPolicy edits).
    let mut final_aux_path: Option<PathBuf> = None;
    let mut final_aux_digest: Option<String> = None;
    if let Some(ref src_aux) = input.aux_path {
        if src_aux.is_file() {
            let (aux_sha, aux_sz, aux_blob) =
                blob_store.ingest_copy_or_existing(src_aux, input.aux_digest.as_deref())?;
            let dst_aux = image_dir.join("aux.img");
            if dst_aux.exists() || dst_aux.symlink_metadata().is_ok() {
                let _ = std::fs::remove_file(&dst_aux);
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&aux_blob, &dst_aux).with_context(|| {
                    format!(
                        "symlink aux.img '{}' -> '{}'",
                        dst_aux.display(),
                        aux_blob.display()
                    )
                })?;
            }
            #[cfg(not(unix))]
            {
                std::fs::copy(&aux_blob, &dst_aux)?;
            }
            final_aux_path = Some(dst_aux);
            final_aux_digest = Some(aux_sha.clone());
            let mut aux_ann = HashMap::new();
            aux_ann.insert(
                "org.opencontainers.image.title".to_string(),
                "aux.img".to_string(),
            );
            aux_ann.insert("io.nai.layer.role".to_string(), "aux-disk".to_string());
            let oci_dig = OciDigest::from_str(&aux_sha)?;
            let desc = DescriptorBuilder::default()
                .media_type(MediaType::from(NAI_AUX_DISK_MEDIA_TYPE))
                .digest(oci_dig)
                .size(aux_sz)
                .annotations(aux_ann)
                .build()
                .context("build OCI aux layer descriptor")?;
            manifest_layers.push(desc);
        }
    }

    // Handle optional detached `kernelcache.im4p` via content-addressed BlobStore symlink
    // (`io.nai.layer.role = "kernel"`, decoupled from Layer 0 Preboot).
    let mut final_kernel_path: Option<PathBuf> = None;
    let mut final_lineage = input.lineage.clone();
    if final_lineage.os_version.is_none() {
        final_lineage.os_version = input.os_version.clone();
    }
    if let Some(ref src_kernel) = input.kernel_path {
        if src_kernel.is_file() {
            let (k_sha, k_sz, k_blob) = blob_store
                .ingest_copy_or_existing(src_kernel, final_lineage.kernel_digest.as_deref())?;
            let dst_k = image_dir.join("kernelcache.im4p");
            if dst_k.exists() || dst_k.symlink_metadata().is_ok() {
                let _ = std::fs::remove_file(&dst_k);
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&k_blob, &dst_k).with_context(|| {
                    format!(
                        "symlink kernelcache.im4p '{}' -> '{}'",
                        dst_k.display(),
                        k_blob.display()
                    )
                })?;
            }
            #[cfg(not(unix))]
            {
                std::fs::copy(&k_blob, &dst_k)?;
            }
            final_kernel_path = Some(dst_k);
            final_lineage.kernel_digest = Some(k_sha.clone());
            if final_lineage.kernel_type.is_none() {
                final_lineage.kernel_type = Some("naios-xnu".to_string());
            }
            let mut k_ann = HashMap::new();
            k_ann.insert(
                "org.opencontainers.image.title".to_string(),
                "kernelcache.im4p".to_string(),
            );
            k_ann.insert("io.nai.layer.role".to_string(), "kernel".to_string());
            let oci_dig = OciDigest::from_str(&k_sha)?;
            let k_desc = DescriptorBuilder::default()
                .media_type(MediaType::from(NAI_KERNEL_MEDIA_TYPE))
                .digest(oci_dig)
                .size(k_sz)
                .annotations(k_ann)
                .build()
                .context("build OCI kernel layer descriptor")?;
            manifest_layers.push(k_desc);
        }
    }

    // Inherit Startup Manifest via content-addressed BlobStore symlink (identical delete-safe
    // deduplication pattern as `aux.img` so removing the parent base image never breaks children).
    let mut final_sm_path: Option<PathBuf> = None;
    let mut final_sm_digest: Option<String> = None;
    if let Some(ref src_sm) = input.startup_manifest_path {
        if src_sm.is_file() {
            let (sm_sha, sm_sz, sm_blob) = blob_store
                .ingest_copy_or_existing(src_sm, input.startup_manifest_digest.as_deref())?;
            let dst_sm = image_dir.join("startup-manifest.json");
            if dst_sm.exists() || dst_sm.symlink_metadata().is_ok() {
                let _ = std::fs::remove_file(&dst_sm);
            }
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(&sm_blob, &dst_sm).with_context(|| {
                    format!(
                        "symlink startup-manifest.json '{}' -> '{}'",
                        dst_sm.display(),
                        sm_blob.display()
                    )
                })?;
            }
            #[cfg(not(unix))]
            {
                std::fs::copy(&sm_blob, &dst_sm)?;
            }
            final_sm_path = Some(dst_sm);
            final_sm_digest = Some(sm_sha.clone());
            let mut sm_ann = HashMap::new();
            sm_ann.insert(
                "org.opencontainers.image.title".to_string(),
                "startup-manifest.json".to_string(),
            );
            sm_ann.insert(
                "io.nai.layer.role".to_string(),
                "startup-manifest".to_string(),
            );
            let oci_dig = OciDigest::from_str(&sm_sha)?;
            let desc = DescriptorBuilder::default()
                .media_type(MediaType::from(NAI_STARTUP_MANIFEST_MEDIA_TYPE))
                .digest(oci_dig)
                .size(sm_sz)
                .annotations(sm_ann)
                .build()
                .context("build OCI startup-manifest layer descriptor")?;
            manifest_layers.push(desc);
        }
    }

    // Build standard `oci-spec` Config + ImageConfiguration
    let mut cfg_builder = ConfigBuilder::default();
    if let Some(ref user) = input.runtime_config.user {
        cfg_builder = cfg_builder.user(user.clone());
    }
    if !input.runtime_config.exposed_ports.is_empty() {
        let ports: Vec<String> = input
            .runtime_config
            .exposed_ports
            .iter()
            .map(|p| {
                if p.contains('/') {
                    p.clone()
                } else {
                    format!("{p}/tcp")
                }
            })
            .collect();
        cfg_builder = cfg_builder.exposed_ports(ports);
    }
    if !input.runtime_config.env.is_empty() {
        let env_list: Vec<String> = input
            .runtime_config
            .env
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        cfg_builder = cfg_builder.env(env_list);
    }
    if !input.runtime_config.entrypoint.is_empty() {
        cfg_builder = cfg_builder.entrypoint(input.runtime_config.entrypoint.clone());
    }
    if !input.runtime_config.cmd.is_empty() {
        cfg_builder = cfg_builder.cmd(input.runtime_config.cmd.clone());
    }
    cfg_builder = cfg_builder.working_dir(
        input
            .runtime_config
            .workdir
            .clone()
            .unwrap_or_else(|| "/".to_string()),
    );
    if !input.runtime_config.labels.is_empty() {
        let labels_map: HashMap<String, String> = input
            .runtime_config
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        cfg_builder = cfg_builder.labels(labels_map);
    }
    if !input.runtime_config.volumes.is_empty() {
        cfg_builder = cfg_builder.volumes(input.runtime_config.volumes.clone());
    }
    let oci_cfg = cfg_builder.build().context("build oci-spec Config")?;

    let rootfs = RootFsBuilder::default()
        .typ("layers")
        .diff_ids(diff_ids)
        .build()
        .context("build oci-spec RootFs")?;

    let oci_history: Vec<History> = input
        .history
        .iter()
        .map(|h| {
            HistoryBuilder::default()
                .created(h.created.clone())
                .created_by(h.created_by.clone())
                .empty_layer(h.empty_layer)
                .build()
        })
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("build oci-spec History")?;

    let created = utc_rfc3339_now();
    let mut oci_img_cfg = ImageConfigurationBuilder::default()
        .created(created.clone())
        .architecture(Arch::ARM64)
        .os(Os::from(input.machine_type.os()))
        .config(oci_cfg)
        .rootfs(rootfs)
        .history(oci_history)
        .build()
        .context("build oci-spec ImageConfiguration")?;
    // Keep the optional OCI field in sync with the image record and manifest annotation.
    oci_img_cfg.set_os_version(final_lineage.os_version.clone());

    let full_config = NaiOciImageConfiguration {
        oci: oci_img_cfg,
        nai: NaiConfigExtension {
            schema_version: 2,
            compression: nai_oci::image_compression(
                manifest_layers
                    .iter()
                    .take(input.layer_refs.len())
                    .map(|d| d.media_type().as_ref()),
            )
            .to_owned(),
            image_kind: input.image_kind,
            rootfs_fs: input.rootfs_fs,
            boot: (input.image_kind != ImageKind::DataDisk).then(|| nai_protocol::ImageBoot {
                machine: input.machine_type,
                kernel: final_lineage.kernel_digest.clone(),
                args: input.boot_args.clone(),
                ecid: input.ecid,
            }),
            devices: input.devices.clone(),
            virtual_size: input.virtual_size,
            runtime_config: input.runtime_config.clone(),
            recommend: input.recommend.clone().filter(|r| !r.is_empty()),
        },
    };
    let config_bytes = serde_json::to_vec_pretty(&full_config)?;
    let config_digest = format!("sha256:{}", hex::encode(Sha256::digest(&config_bytes)));
    let config_path = image_dir.join("config.json");
    std::fs::write(&config_path, &config_bytes)?;

    // Build standard `oci-spec` ImageManifest
    let config_desc = DescriptorBuilder::default()
        .media_type(MediaType::from(NAI_CONFIG_MEDIA_TYPE))
        .digest(OciDigest::from_str(&config_digest)?)
        .size(config_bytes.len() as u64)
        .build()
        .context("build oci-spec config Descriptor")?;

    let mut annotations: HashMap<String, String> = HashMap::new();
    annotations.insert("org.opencontainers.image.created".to_string(), created);
    annotations.insert(
        "org.naios.image.kind".to_string(),
        serde_json::to_string(&input.image_kind)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string(),
    );
    annotations.insert(
        "org.naios.image.rootfs-fs".to_string(),
        serde_json::to_string(&input.rootfs_fs)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string(),
    );
    annotations.insert(
        "org.naios.image.boot-contract".to_string(),
        serde_json::to_string(&input.machine_type)
            .unwrap_or_default()
            .trim_matches('"')
            .to_string(),
    );
    annotations.insert(
        "org.naios.image.virtual-size".to_string(),
        input.virtual_size.to_string(),
    );
    if let Some(ref ba) = input.boot_args {
        annotations.insert("org.naios.boot-args".to_string(), ba.clone());
    }
    if let Some(ecid) = input.ecid {
        annotations.insert("org.naios.ecid".to_string(), ecid.to_string());
    }
    if let Some(bs) = input.storage_block_size {
        annotations.insert(
            NAI_ANNOTATION_STORAGE_BLOCK_SIZE.to_string(),
            bs.to_string(),
        );
    }
    if let Some(ref sm_dig) = final_sm_digest {
        annotations.insert(
            NAI_ANNOTATION_STARTUP_MANIFEST_DIGEST.to_string(),
            sm_dig.clone(),
        );
    }
    let effective_prefetch = input.storage_prefetch.clone().or_else(|| {
        final_sm_digest
            .as_ref()
            .map(|_| "startup-manifest".to_string())
    });
    if let Some(ref pref) = effective_prefetch {
        annotations.insert(NAI_ANNOTATION_STORAGE_PREFETCH.to_string(), pref.clone());
    }
    if let Some(ref v) = final_lineage.os_version {
        annotations.insert(NAI_ANNOTATION_OS_VERSION.to_string(), v.clone());
    }
    if let Some(ref v) = final_lineage.os_build {
        annotations.insert(NAI_ANNOTATION_OS_BUILD.to_string(), v.clone());
    }
    if let Some(ref v) = final_lineage.dyld_uuid {
        annotations.insert(NAI_ANNOTATION_DYLD_UUID.to_string(), v.clone());
    }
    if let Some(ref v) = final_lineage.variant {
        annotations.insert(NAI_ANNOTATION_VARIANT.to_string(), v.clone());
    }
    if let Some(ref v) = final_lineage.kernel_type {
        annotations.insert(NAI_ANNOTATION_KERNEL_TYPE.to_string(), v.clone());
    }
    if let Some(ref v) = final_lineage.kernel_digest {
        annotations.insert(NAI_ANNOTATION_KERNEL_DIGEST.to_string(), v.clone());
    }

    let manifest = ImageManifestBuilder::default()
        .schema_version(SCHEMA_VERSION)
        .media_type(MediaType::ImageManifest)
        .config(config_desc)
        .layers(manifest_layers)
        .annotations(annotations)
        .build()
        .context("build oci-spec ImageManifest")?;

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    let manifest_digest = format!("sha256:{}", hex::encode(Sha256::digest(&manifest_bytes)));
    let manifest_path = image_dir.join("manifest.json");
    std::fs::write(&manifest_path, &manifest_bytes)?;

    let created_unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    let root_path = local_layer_paths
        .first()
        .cloned()
        .unwrap_or_else(|| manifest_path.clone());

    let record = ImageRecord {
        content_version: None,
        name: input.image_name,
        backend: DiskBackendKind::OverlayBd,
        root_path,
        layers: local_layer_paths,
        layer_refs: canonical_layer_refs,
        aux_path: final_aux_path,
        aux_digest: final_aux_digest,
        storage_block_size: input.storage_block_size,
        storage_prefetch: effective_prefetch,
        startup_manifest_path: final_sm_path,
        startup_manifest_digest: final_sm_digest,
        ecid: input.ecid,
        kernel_path: final_kernel_path,
        lineage: final_lineage,
        boot_args: input.boot_args,
        oci_reference: None,
        oci_digest: Some(manifest_digest.clone()),
        devices: input.devices.clone(),
        kind: input.image_kind,
        rootfs_fs: input.rootfs_fs,
        machine_type: input.machine_type,
        runtime_config: input.runtime_config,
        recommend: input.recommend.filter(|r| !r.is_empty()),
        warm_snapshot_id: input.warm_snapshot_id,
        build_provenance: input.build_provenance,
        virtual_size: input.virtual_size,
        created_at_unix_ms: created_unix_ms,
    };

    Ok(AssembledImage {
        record,
        manifest_digest,
        manifest_path,
        config_path,
    })
}

/// Default media type for newly sealed OverlayBD layers.
pub fn default_obd_layer_media_type() -> String {
    NAI_LAYER_MEDIA_TYPE.to_string()
}
