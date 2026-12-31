use super::{NAI_LAYER_MEDIA_TYPE, NAI_LZ4_LAYER_MEDIA_TYPE, NAI_RAW_LAYER_MEDIA_TYPE};
use anyhow::{bail, Context, Result};
use std::{collections::BTreeMap, io::Read, path::Path};
use tempfile::NamedTempFile;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerEncoding {
    Raw,
    Lz4,
    Zstd,
}

impl LayerEncoding {
    pub fn name(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Lz4 => "lz4",
            Self::Zstd => "zstd",
        }
    }
    pub fn media_type(self) -> &'static str {
        match self {
            Self::Raw => NAI_RAW_LAYER_MEDIA_TYPE,
            Self::Lz4 => NAI_LZ4_LAYER_MEDIA_TYPE,
            Self::Zstd => NAI_LAYER_MEDIA_TYPE,
        }
    }
    pub(crate) fn from_media(mt: &str) -> Self {
        match mt {
            NAI_RAW_LAYER_MEDIA_TYPE => Self::Raw,
            NAI_LZ4_LAYER_MEDIA_TYPE => Self::Lz4,
            _ => Self::Zstd,
        }
    }
    /// Blob paths are usually content addresses. Older links also used .zstd.obd for every codec.
    pub fn detect(path: &Path) -> Result<Self> {
        let mut file =
            std::fs::File::open(path).with_context(|| format!("open layer {}", path.display()))?;
        let mut header = [0u8; 77];
        file.read_exact(&mut header[..8])
            .with_context(|| format!("read layer header {}", path.display()))?;
        match &header[..8] {
            b"LSMT\0\x01\x02\0" => Ok(Self::Raw),
            b"ZFile\0\x01\0" => {
                // ZFile v1 places CompressOptions at offset 72, after the fixed header.
                file.read_exact(&mut header[8..])?;
                match header[76] {
                    1 => Ok(Self::Lz4),
                    2 => Ok(Self::Zstd),
                    algo => bail!("unsupported ZFile codec {algo} in {}", path.display()),
                }
            }
            _ => bail!("unrecognized OverlayBD layer header in {}", path.display()),
        }
    }
}

pub(crate) async fn prepare_upload(path: &Path, data_dir: &Path) -> Result<Option<NamedTempFile>> {
    if LayerEncoding::detect(path)? != LayerEncoding::Raw {
        return Ok(None);
    }
    #[cfg(target_os = "macos")]
    {
        let dir = data_dir.join("staging");
        std::fs::create_dir_all(&dir)?;
        let tmp = NamedTempFile::new_in(dir)?;
        nai_storage::export_raw_layer_zstd(path, tmp.path())
            .await
            .with_context(|| format!("export Raw OverlayBD layer {}", path.display()))?;
        Ok(Some(tmp))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = data_dir;
        bail!("Raw layer export requires a macOS builder; use naiv build --push")
    }
}

/// Summarize disk descriptors only, excluding auxiliary and kernel blobs.
pub fn image_compression<'a>(media: impl Iterator<Item = &'a str>) -> &'static str {
    let mut names = media.map(|mt| match mt {
        NAI_LAYER_MEDIA_TYPE => "zstd",
        NAI_LZ4_LAYER_MEDIA_TYPE => "lz4",
        NAI_RAW_LAYER_MEDIA_TYPE => "raw",
        _ => "unknown",
    });
    let first = names.next().unwrap_or("zstd");
    if names.all(|n| n == first) {
        first
    } else {
        "mixed"
    }
}

// Startup ranges are virtual disk offsets, so only the layer identities change.
pub(crate) fn remap_startup_digests(
    bytes: Vec<u8>,
    rewritten: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    if rewritten.is_empty() {
        return Ok(bytes);
    }
    let mut sm: serde_json::Value = serde_json::from_slice(&bytes)?;
    if let Some(ids) = sm.get_mut("layer_digests").and_then(|v| v.as_array_mut()) {
        for id in ids {
            if let Some(new) = id.as_str().and_then(|old| rewritten.get(old)) {
                *id = serde_json::Value::String(new.clone());
            }
        }
    }
    Ok(serde_json::to_vec(&sm)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_remap_preserves_ranges_and_parent() {
        let sm = br#"{"layer_digests":["base","local"],"ranges":[[512,1024]]}"#;
        let updated = remap_startup_digests(
            sm.to_vec(),
            &BTreeMap::from([("local".into(), "published".into())]),
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&updated).unwrap();
        assert_eq!(
            value["layer_digests"],
            serde_json::json!(["base", "published"])
        );
        assert_eq!(value["ranges"], serde_json::json!([[512, 1024]]));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_layers_reuse_compressed_and_stage_only_raw() -> Result<()> {
        use nai_storage::{BlockBackend, OverlayBdBackend};
        let tmp = tempfile::tempdir()?;
        let disk = tmp.path().join("source");
        let data = vec![43u8; 1024 * 1024];
        std::fs::write(&disk, &data)?;
        for codec in [LayerEncoding::Raw, LayerEncoding::Lz4, LayerEncoding::Zstd] {
            let source = tmp.path().join(format!("{}.zstd.obd", codec.name()));
            nai_storage::import_raw_to_layer(&disk, &source, codec.name())?;
            let before = std::fs::read(&source)?;
            assert_eq!(LayerEncoding::detect(&source)?, codec);
            let stage = prepare_upload(&source, tmp.path()).await?;
            assert_eq!(stage.is_some(), codec == LayerEncoding::Raw);
            if let Some(temp) = stage {
                let exported = temp.path().to_path_buf();
                assert_eq!(LayerEncoding::detect(&exported)?, LayerEncoding::Zstd);
                let reader =
                    OverlayBdBackend::open_read_only(std::slice::from_ref(&exported), 512, None)?;
                let mut actual = vec![0; data.len()];
                reader.read_at(0, &mut actual)?;
                assert_eq!(data, actual);
                drop(reader);
                drop(temp);
                assert!(!exported.exists());
            }
            assert_eq!(before, std::fs::read(&source)?);
        }
        Ok(())
    }
}
