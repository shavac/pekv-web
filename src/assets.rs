//! Multi-tenant sandboxed media asset store with binary magic-byte validation,
//! storage quotas, atomic index persistence, and HTTP `Range` (`206 Partial Content`) streaming.

#![allow(missing_docs, clippy::pedantic)]

use crate::error::WebApiError as PluginApiError;
use axum::body::Body;
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
use tokio_util::io::ReaderStream;

fn now_unix_ms() -> u64 {
    u64::try_from(crate::config::now_unix_ms()).unwrap_or(0)
}

const RESERVED_ASSET_OWNER_IDS: &[&str] = &["ws", "api", "sdk", "admin"];
const MAX_ASSET_OWNER_ID_LEN: usize = 64;

fn is_valid_plugin_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_ASSET_OWNER_ID_LEN
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && !RESERVED_ASSET_OWNER_IDS
            .iter()
            .any(|reserved| reserved.eq_ignore_ascii_case(id))
}

/// Maximum accepted image width or height in pixels to prevent decompression-bomb dimensions.
pub const ASSET_MAX_DIMENSION: u32 = 16_384;

/// Internal metadata index file stored inside each plugin's asset sandbox directory.
const INDEX_FILE_NAME: &str = "_index.json";

/// Monotonic nonce combined with timestamp for collision-free server-generated asset IDs.
static ASSET_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Optional storage quotas for plugin-uploaded assets (`0` = unlimited).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AssetQuotaConfig {
    /// Maximum size in bytes for a single uploaded file (`0` = unlimited).
    pub max_file_bytes: u64,
    /// Maximum total bytes across all uploaded files for one plugin (`0` = unlimited).
    pub max_plugin_bytes: u64,
    /// Maximum number of uploaded files for one plugin (`0` = unlimited).
    pub max_plugin_count: usize,
}

#[derive(Clone, Copy)]
struct AssetFormatSpec {
    name: &'static str,
    extension: &'static str,
    mime: &'static str,
    is_video: bool,
}

const ASSET_FORMAT_SPECS: [AssetFormatSpec; 8] = [
    AssetFormatSpec {
        name: "png",
        extension: "png",
        mime: "image/png",
        is_video: false,
    },
    AssetFormatSpec {
        name: "apng",
        extension: "png",
        mime: "image/png",
        is_video: false,
    },
    AssetFormatSpec {
        name: "jpg",
        extension: "jpg",
        mime: "image/jpeg",
        is_video: false,
    },
    AssetFormatSpec {
        name: "webp",
        extension: "webp",
        mime: "image/webp",
        is_video: false,
    },
    AssetFormatSpec {
        name: "gif",
        extension: "gif",
        mime: "image/gif",
        is_video: false,
    },
    AssetFormatSpec {
        name: "mp4",
        extension: "mp4",
        mime: "video/mp4",
        is_video: true,
    },
    AssetFormatSpec {
        name: "webm",
        extension: "webm",
        mime: "video/webm",
        is_video: true,
    },
    AssetFormatSpec {
        name: "mov",
        extension: "mov",
        mime: "video/quicktime",
        is_video: true,
    },
];

/// Supported image & animation formats verified strictly by binary magic bytes and headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageFormat {
    Png = 0,
    Apng = 1,
    Jpeg = 2,
    Webp = 3,
    Gif = 4,
}

impl ImageFormat {
    const fn spec(self) -> &'static AssetFormatSpec {
        &ASSET_FORMAT_SPECS[self as usize]
    }

    /// Canonical lowercase format identifier returned in API metadata.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.spec().name
    }

    /// Canonical filename extension used on disk.
    ///
    /// APNG files are stored with `.png` and served as `image/png` so every browser,
    /// OBS CEF, WebView2, and WebKitGTK engine decodes the `acTL` animation natively.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        self.spec().extension
    }

    /// Safe `Content-Type` header derived solely from the verified binary format.
    #[must_use]
    pub const fn mime_type(self) -> &'static str {
        self.spec().mime
    }
}

/// Supported image, animation, and browser-native video formats verified strictly by magic bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetFormat {
    Png = 0,
    Apng = 1,
    Jpeg = 2,
    Webp = 3,
    Gif = 4,
    Mp4 = 5,
    Webm = 6,
    Mov = 7,
}

impl AssetFormat {
    const fn spec(self) -> &'static AssetFormatSpec {
        &ASSET_FORMAT_SPECS[self as usize]
    }

    /// Canonical lowercase format identifier returned in API metadata.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.spec().name
    }

    /// Canonical filename extension used on disk.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        self.spec().extension
    }

    /// Safe `Content-Type` header derived solely from the verified binary format.
    #[must_use]
    pub const fn mime_type(self) -> &'static str {
        self.spec().mime
    }

    #[must_use]
    pub const fn is_video(self) -> bool {
        self.spec().is_video
    }
}

impl From<ImageFormat> for AssetFormat {
    fn from(fmt: ImageFormat) -> Self {
        match fmt {
            ImageFormat::Png => Self::Png,
            ImageFormat::Apng => Self::Apng,
            ImageFormat::Jpeg => Self::Jpeg,
            ImageFormat::Webp => Self::Webp,
            ImageFormat::Gif => Self::Gif,
        }
    }
}

/// Verified image or video metadata parsed directly from raw file bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetMeta {
    pub format: AssetFormat,
    pub width: u32,
    pub height: u32,
    pub animated: bool,
}

/// Verified image metadata parsed directly from raw file bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageMeta {
    pub format: ImageFormat,
    pub width: u32,
    pub height: u32,
    pub animated: bool,
}

/// Persisted metadata for a single user-uploaded asset stored inside `_index.json`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct StoredAssetRecord {
    id: String,
    filename: String,
    name: String,
    format: String,
    mime: String,
    size: u64,
    width: u32,
    height: u32,
    animated: bool,
    created_at: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct StoredAssetIndex {
    #[serde(default)]
    assets: Vec<StoredAssetRecord>,
}

/// Public DTO representing an asset belonging to the calling plugin (`upload` or bundled `preset`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetItemDto {
    pub id: String,
    pub name: String,
    pub url: String,
    pub source: String,
    pub readonly: bool,
    pub format: String,
    pub mime: String,
    pub size: u64,
    pub width: u32,
    pub height: u32,
    pub animated: bool,
    pub created_at: u64,
}

/// Quota and current usage summary for a plugin's uploaded asset sandbox (`0` = unlimited).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetQuotaDto {
    pub used_bytes: u64,
    pub max_total_bytes: u64,
    pub max_file_bytes: u64,
    pub count: usize,
    pub max_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetListResponse {
    pub plugin_id: String,
    pub assets: Vec<AssetItemDto>,
    pub quota: AssetQuotaDto,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetUploadResponse {
    pub asset: AssetItemDto,
    pub quota: AssetQuotaDto,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetDeleteResponse {
    pub deleted: bool,
    pub id: String,
    pub quota: AssetQuotaDto,
}

/// Validate a server-generated uploaded asset ID (`u_<digits>_<hex>`).
#[must_use]
pub fn is_valid_uploaded_asset_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("u_") else {
        return false;
    };
    let Some((ts, nonce)) = rest.split_once('_') else {
        return false;
    };
    !ts.is_empty()
        && ts.len() <= 20
        && ts.bytes().all(|b| b.is_ascii_digit())
        && (4..=16).contains(&nonce.len())
        && nonce
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate a server-generated uploaded filename (`u_<digits>_<hex>.<ext>`).
///
/// Strictly rejects path separators, `..`, dotfiles, `_index.json`, and unsupported extensions.
#[must_use]
pub fn is_valid_uploaded_filename(filename: &str) -> bool {
    mime_for_uploaded_filename(filename).is_some()
}

/// Derive safe `Content-Type` from a strictly validated uploaded filename extension.
#[must_use]
pub fn mime_for_uploaded_filename(filename: &str) -> Option<&'static str> {
    let (stem, ext) = filename.rsplit_once('.')?;
    if !is_valid_uploaded_asset_id(stem) {
        return None;
    }
    ASSET_FORMAT_SPECS
        .iter()
        .find_map(|spec| (spec.extension == ext).then_some(spec.mime))
}

/// Sanitize an optional user-supplied display name (never used as an on-disk path).
fn sanitize_display_name(raw: Option<&str>, fallback: &str) -> String {
    let Some(raw) = raw else {
        return fallback.to_string();
    };
    // Strip any path prefix if a client sent a full path
    let leaf = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let cleaned: String = leaf
        .chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .chars()
        .take(120)
        .collect();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

/// Inspect raw binary bytes to verify that they constitute a structurally valid
/// PNG, APNG, JPEG, GIF, or WebP image.
///
/// Rejects SVG, HTML, polyglot trailing garbage (for PNG), forged headers without
/// valid dimension frames, zero/oversized dimensions, and truncated streams.
pub fn inspect_image_bytes(bytes: &[u8]) -> Result<ImageMeta, PluginApiError> {
    if bytes.is_empty() {
        return Err(PluginApiError::invalid_argument(
            "Uploaded asset payload cannot be empty",
        ));
    }

    let mime = infer::get(bytes).map(|t| t.mime_type());
    let base_format = match mime {
        Some("image/png") => ImageFormat::Png,
        Some("image/jpeg") => ImageFormat::Jpeg,
        Some("image/gif") => ImageFormat::Gif,
        Some("image/webp") => ImageFormat::Webp,
        _ => {
            return Err(PluginApiError::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "UNSUPPORTED_MEDIA_TYPE",
                "Only valid PNG, APNG, JPG, WebP, and GIF image files are allowed",
            ));
        }
    };

    let size = imagesize::blob_size(bytes)
        .map_err(|_| invalid_image("Failed to parse image dimensions"))?;
    let (width, height) = (
        u32::try_from(size.width).unwrap_or(0),
        u32::try_from(size.height).unwrap_or(0),
    );
    validate_dimensions(width, height)?;

    let (format, animated) = match base_format {
        ImageFormat::Png => {
            let is_apng = verify_png_structure_and_apng(bytes)?;
            (
                if is_apng {
                    ImageFormat::Apng
                } else {
                    ImageFormat::Png
                },
                is_apng,
            )
        }
        ImageFormat::Jpeg => {
            verify_jpeg_structure(bytes)?;
            (ImageFormat::Jpeg, false)
        }
        ImageFormat::Gif => (ImageFormat::Gif, verify_gif_structure_and_animated(bytes)?),
        ImageFormat::Webp => (
            ImageFormat::Webp,
            verify_webp_structure_and_animated(bytes)?,
        ),
        ImageFormat::Apng => unreachable!(),
    };

    Ok(ImageMeta {
        format,
        width,
        height,
        animated,
    })
}

/// Inspect raw binary bytes to verify that they constitute a structurally valid
/// image (PNG, APNG, JPEG, WebP, GIF) or browser-native video (MP4, WebM, MOV).
pub fn inspect_asset_bytes(bytes: &[u8]) -> Result<AssetMeta, PluginApiError> {
    if bytes.is_empty() {
        return Err(PluginApiError::invalid_argument(
            "Uploaded asset payload cannot be empty",
        ));
    }

    match infer::get(bytes).map(|t| t.mime_type()) {
        Some("image/png" | "image/jpeg" | "image/gif" | "image/webp") => {
            let img = inspect_image_bytes(bytes)?;
            Ok(AssetMeta {
                format: img.format.into(),
                width: img.width,
                height: img.height,
                animated: img.animated,
            })
        }
        Some("video/mp4") => {
            verify_isobmff_structure(bytes)?;
            Ok(AssetMeta {
                format: AssetFormat::Mp4,
                width: 0,
                height: 0,
                animated: true,
            })
        }
        Some("video/quicktime") => {
            verify_isobmff_structure(bytes)?;
            Ok(AssetMeta {
                format: AssetFormat::Mov,
                width: 0,
                height: 0,
                animated: true,
            })
        }
        Some("video/webm" | "video/x-matroska") => {
            if is_webm_ebml(bytes) {
                Ok(AssetMeta {
                    format: AssetFormat::Webm,
                    width: 0,
                    height: 0,
                    animated: true,
                })
            } else {
                Err(PluginApiError::new(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "UNSUPPORTED_MEDIA_TYPE",
                    "Only valid PNG, APNG, JPG, WebP, GIF, MP4, WebM, and MOV files are allowed",
                ))
            }
        }
        _ if is_webm_ebml(bytes) => Ok(AssetMeta {
            format: AssetFormat::Webm,
            width: 0,
            height: 0,
            animated: true,
        }),
        _ => Err(PluginApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "UNSUPPORTED_MEDIA_TYPE",
            "Only valid PNG, APNG, JPG, WebP, GIF, MP4, WebM, and MOV files are allowed",
        )),
    }
}

fn invalid_video(msg: impl Into<String>) -> PluginApiError {
    PluginApiError::new(StatusCode::BAD_REQUEST, "INVALID_VIDEO", msg)
}

fn verify_isobmff_structure(bytes: &[u8]) -> Result<(), PluginApiError> {
    if bytes.len() < 12 {
        return Err(invalid_video("Truncated MP4/MOV container header"));
    }
    let mut offset = 0usize;
    let mut box_count = 0usize;
    while offset < bytes.len() {
        if offset + 8 > bytes.len() {
            return Err(invalid_video("Truncated MP4/MOV box header"));
        }
        let Ok(size_arr) = bytes[offset..offset + 4].try_into() else {
            return Err(invalid_video("Truncated MP4/MOV box header"));
        };
        let raw_size = u32::from_be_bytes(size_arr) as u64;
        let box_size = match raw_size {
            0 => (bytes.len() - offset) as u64,
            1 => {
                if offset + 16 > bytes.len() {
                    return Err(invalid_video("Truncated MP4/MOV extended box size"));
                }
                let Ok(ext_arr) = bytes[offset + 8..offset + 16].try_into() else {
                    return Err(invalid_video("Truncated MP4/MOV extended box size"));
                };
                let ext = u64::from_be_bytes(ext_arr);
                if ext < 16 {
                    return Err(invalid_video("Invalid MP4/MOV extended box size"));
                }
                ext
            }
            s if s >= 8 => s,
            _ => return Err(invalid_video("Invalid MP4/MOV box size")),
        };
        let end = offset
            .checked_add(
                usize::try_from(box_size)
                    .map_err(|_| invalid_video("MP4/MOV box size overflow"))?,
            )
            .ok_or_else(|| invalid_video("MP4/MOV box offset overflow"))?;
        if end > bytes.len() {
            return Err(invalid_video("Truncated MP4/MOV box payload"));
        }
        box_count += 1;
        offset = end;
    }
    if box_count == 0 {
        return Err(invalid_video("Empty MP4/MOV container"));
    }
    Ok(())
}

fn is_webm_ebml(bytes: &[u8]) -> bool {
    if bytes.len() < 16 || bytes[0..4] != [0x1A, 0x45, 0xDF, 0xA3] {
        return false;
    }
    let probe_len = bytes.len().min(128);
    bytes[..probe_len].windows(4).any(|w| w == b"webm")
}

fn validate_dimensions(width: u32, height: u32) -> Result<(), PluginApiError> {
    if width == 0 || height == 0 || width > ASSET_MAX_DIMENSION || height > ASSET_MAX_DIMENSION {
        return Err(PluginApiError::new(
            StatusCode::BAD_REQUEST,
            "INVALID_IMAGE",
            format!(
                "Image dimensions {}x{} are out of supported range (1..={})",
                width, height, ASSET_MAX_DIMENSION
            ),
        ));
    }
    Ok(())
}

fn invalid_image(msg: impl Into<String>) -> PluginApiError {
    PluginApiError::new(StatusCode::BAD_REQUEST, "INVALID_IMAGE", msg)
}

fn verify_png_structure_and_apng(bytes: &[u8]) -> Result<bool, PluginApiError> {
    let mut offset = 8usize;
    let (mut saw_ihdr, mut saw_idat, mut saw_iend, mut is_apng) = (false, false, false, false);
    while offset + 12 <= bytes.len() {
        let Ok(len_arr) = bytes[offset..offset + 4].try_into() else {
            break;
        };
        let len = u32::from_be_bytes(len_arr) as usize;
        let kind = &bytes[offset + 4..offset + 8];
        let end = offset
            .checked_add(12)
            .and_then(|v| v.checked_add(len))
            .ok_or_else(|| invalid_image("Corrupt PNG chunk length"))?;
        if end > bytes.len() {
            return Err(invalid_image("Truncated PNG chunk"));
        }
        match kind {
            b"IHDR" => saw_ihdr = len == 13,
            b"acTL" if !saw_idat && len == 8 => is_apng = true,
            b"IDAT" => saw_idat = true,
            b"IEND" => {
                if len != 0 || end != bytes.len() {
                    return Err(invalid_image("PNG contains unexpected trailing data"));
                }
                saw_iend = true;
                break;
            }
            _ => {}
        }
        offset = end;
    }
    if !saw_ihdr || !saw_idat || !saw_iend {
        return Err(invalid_image("Incomplete PNG structure"));
    }
    Ok(is_apng)
}

fn verify_jpeg_structure(bytes: &[u8]) -> Result<(), PluginApiError> {
    let mut i = 2usize;
    while i + 1 < bytes.len() {
        if bytes[i] != 0xFF {
            return Err(invalid_image("Corrupt JPEG marker stream"));
        }
        while i < bytes.len() && bytes[i] == 0xFF {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let marker = bytes[i];
        i += 1;
        if marker == 0xD9 {
            return Err(invalid_image("JPEG missing SOS"));
        }
        if marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }
        if i + 2 > bytes.len() {
            return Err(invalid_image("Truncated JPEG segment"));
        }
        let seg_len = u16::from_be_bytes([bytes[i], bytes[i + 1]]) as usize;
        if seg_len < 2 || i + seg_len > bytes.len() {
            return Err(invalid_image("Invalid JPEG segment length"));
        }
        if marker == 0xDA {
            return if bytes[i + seg_len..].windows(2).any(|w| w == [0xFF, 0xD9]) {
                Ok(())
            } else {
                Err(invalid_image("JPEG missing EOI marker"))
            };
        }
        i += seg_len;
    }
    Err(invalid_image("Incomplete JPEG stream"))
}

fn verify_gif_structure_and_animated(bytes: &[u8]) -> Result<bool, PluginApiError> {
    if bytes.len() < 14 || *bytes.last().unwrap_or(&0) != 0x3B {
        return Err(invalid_image("Truncated or invalid GIF trailer"));
    }
    let mut i = 13usize;
    if (bytes[10] & 0x80) != 0 {
        i += 3 * (1usize << ((bytes[10] & 0x07) + 1));
    }
    let mut frames = 0u32;
    let skip_sub_blocks = |mut pos: usize| -> Result<usize, PluginApiError> {
        loop {
            let sz = *bytes
                .get(pos)
                .ok_or_else(|| invalid_image("Truncated GIF sub-block"))?
                as usize;
            pos += 1;
            if sz == 0 {
                return Ok(pos);
            }
            pos = pos
                .checked_add(sz)
                .filter(|&p| p <= bytes.len())
                .ok_or_else(|| invalid_image("Truncated GIF sub-block"))?;
        }
    };
    while i < bytes.len() {
        match bytes[i] {
            0x3B => {
                return if frames >= 1 {
                    Ok(frames > 1)
                } else {
                    Err(invalid_image("GIF has no image frames"))
                };
            }
            0x21 => {
                i = skip_sub_blocks(i + 2)?;
            }
            0x2C => {
                if i + 10 > bytes.len() {
                    return Err(invalid_image("Truncated GIF image descriptor"));
                }
                let packed = bytes[i + 9];
                i += 10;
                if (packed & 0x80) != 0 {
                    i += 3 * (1usize << ((packed & 0x07) + 1));
                }
                if i >= bytes.len() {
                    return Err(invalid_image("Truncated GIF LZW data"));
                }
                i = skip_sub_blocks(i + 1)?;
                frames += 1;
            }
            _ => return Err(invalid_image("Corrupt GIF block")),
        }
    }
    Err(invalid_image("GIF missing trailer"))
}

fn verify_webp_structure_and_animated(bytes: &[u8]) -> Result<bool, PluginApiError> {
    if bytes.len() < 20 {
        return Err(invalid_image("Truncated WebP header"));
    }
    let Ok(riff_arr) = bytes[4..8].try_into() else {
        return Err(invalid_image("Truncated WebP RIFF header"));
    };
    let riff_size = u32::from_le_bytes(riff_arr) as usize;
    if riff_size + 8 > bytes.len() {
        return Err(invalid_image("Truncated WebP RIFF container"));
    }
    let animated = &bytes[12..16] == b"VP8X" && bytes.len() >= 30 && (bytes[20] & 0x02) != 0;
    Ok(animated)
}

fn atomic_write(target: &Path, bytes: &[u8], label: &str) -> Result<(), PluginApiError> {
    use std::io::Write;
    let parent = target
        .parent()
        .ok_or_else(|| PluginApiError::internal(format!("Invalid {label} target path")))?;
    fs::create_dir_all(parent).map_err(|e| {
        PluginApiError::internal(format!("Failed to create plugin asset directory: {e}"))
    })?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| PluginApiError::internal(format!("Failed to create temp {label}: {e}")))?;
    tmp.write_all(bytes)
        .map_err(|e| PluginApiError::internal(format!("Failed to write {label}: {e}")))?;
    tmp.persist(target)
        .map_err(|e| PluginApiError::internal(format!("Failed to commit {label}: {}", e.error)))?;
    Ok(())
}

/// Persistent, per-plugin isolated asset store rooted outside `static/html/` (default `var/assets/`).
pub struct AssetStore {
    root_dir: PathBuf,
    quota: AssetQuotaConfig,
    plugin_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl std::fmt::Debug for AssetStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssetStore")
            .field("root_dir", &self.root_dir)
            .field("quota", &self.quota)
            .finish_non_exhaustive()
    }
}

impl AssetStore {
    #[must_use]
    pub fn new(root_dir: PathBuf, quota: AssetQuotaConfig) -> Self {
        Self {
            root_dir,
            quota,
            plugin_locks: Mutex::new(HashMap::new()),
        }
    }

    fn plugin_lock(&self, plugin_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self.plugin_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(plugin_id.to_string())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn plugin_dir(&self, plugin_id: &str) -> Result<PathBuf, PluginApiError> {
        if !is_valid_plugin_id(plugin_id) {
            return Err(PluginApiError::invalid_argument(format!(
                "Invalid plugin_id '{}'",
                plugin_id
            )));
        }
        Ok(self.root_dir.join(plugin_id))
    }

    fn load_or_rebuild_index(&self, plugin_dir: &Path) -> StoredAssetIndex {
        if !plugin_dir.is_dir() {
            return StoredAssetIndex::default();
        }
        let index_path = plugin_dir.join(INDEX_FILE_NAME);
        let mut by_filename: HashMap<String, StoredAssetRecord> = fs::read_to_string(&index_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<StoredAssetIndex>(&raw).ok())
            .into_iter()
            .flat_map(|parsed| parsed.assets)
            .filter(|r| {
                is_valid_uploaded_asset_id(&r.id) && is_valid_uploaded_filename(&r.filename)
            })
            .map(|r| (r.filename.clone(), r))
            .collect();

        // Reconcile against actual files on disk (self-healing if _index.json is missing/stale)
        let Ok(entries) = fs::read_dir(plugin_dir) else {
            return StoredAssetIndex::default();
        };
        let (mut dirty, mut seen_count) = (false, 0usize);
        let mut verified: Vec<StoredAssetRecord> = entries
            .flatten()
            .filter_map(|entry| {
                if !entry.file_type().ok()?.is_file() {
                    return None;
                }
                let fname = entry.file_name().to_str()?.to_string();
                if !is_valid_uploaded_filename(&fname) {
                    return None;
                }
                let meta = entry.metadata().ok()?;
                seen_count += 1;

                if let Some(mut rec) = by_filename.remove(&fname) {
                    if rec.size != meta.len() {
                        rec.size = meta.len();
                        dirty = true;
                    }
                    return Some(rec);
                }
                let bytes = fs::read(entry.path()).ok()?;
                let asset = inspect_asset_bytes(&bytes).ok()?;
                let stem = fname.rsplit_once('.').map_or(fname.as_str(), |(s, _)| s);
                dirty = true;
                Some(StoredAssetRecord {
                    id: stem.to_string(),
                    filename: fname.clone(),
                    name: fname,
                    format: asset.format.as_str().to_string(),
                    mime: asset.format.mime_type().to_string(),
                    size: bytes.len() as u64,
                    width: asset.width,
                    height: asset.height,
                    animated: asset.animated,
                    created_at: now_unix_ms(),
                })
            })
            .collect();

        if !by_filename.is_empty() || (seen_count == 0 && index_path.is_file()) {
            dirty = true;
        }
        verified.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| b.id.cmp(&a.id))
        });

        let index = StoredAssetIndex { assets: verified };
        if dirty {
            let _ = Self::write_index_atomic(plugin_dir, &index);
        }
        index
    }

    fn write_index_atomic(
        plugin_dir: &Path,
        index: &StoredAssetIndex,
    ) -> Result<(), PluginApiError> {
        let json = serde_json::to_vec_pretty(index).map_err(|e| {
            PluginApiError::internal(format!("Failed to serialize asset index: {e}"))
        })?;
        atomic_write(&plugin_dir.join(INDEX_FILE_NAME), &json, "asset index")
    }

    fn build_quota_dto(&self, index: &StoredAssetIndex) -> AssetQuotaDto {
        let used_bytes: u64 = index.assets.iter().map(|r| r.size).sum();
        AssetQuotaDto {
            used_bytes,
            max_total_bytes: self.quota.max_plugin_bytes,
            max_file_bytes: self.quota.max_file_bytes,
            count: index.assets.len(),
            max_count: self.quota.max_plugin_count,
        }
    }

    fn record_to_dto(rec: &StoredAssetRecord) -> AssetItemDto {
        AssetItemDto {
            id: rec.id.clone(),
            name: rec.name.clone(),
            url: format!("./_assets/{}", rec.filename),
            source: "upload".to_string(),
            readonly: false,
            format: rec.format.clone(),
            mime: rec.mime.clone(),
            size: rec.size,
            width: rec.width,
            height: rec.height,
            animated: rec.animated,
            created_at: rec.created_at,
        }
    }

    /// List all uploaded assets (persistent) and bundled read-only preset assets for `plugin_id`.
    pub async fn list_assets(
        &self,
        plugin_id: &str,
        html_dir: &Path,
        plugin_name: &str,
    ) -> Result<AssetListResponse, PluginApiError> {
        let plugin_dir = self.plugin_dir(plugin_id)?;
        let lock = self.plugin_lock(plugin_id);
        let _guard = lock.lock().await;

        let index = self.load_or_rebuild_index(&plugin_dir);
        let quota = self.build_quota_dto(&index);

        let mut assets: Vec<AssetItemDto> = index.assets.iter().map(Self::record_to_dto).collect();
        let presets = scan_bundled_preset_assets(html_dir, plugin_name);
        assets.extend(presets);

        Ok(AssetListResponse {
            plugin_id: plugin_id.to_string(),
            assets,
            quota,
        })
    }

    /// Validate and persist a newly uploaded image into `var/assets/<plugin_id>/`.
    pub async fn save_upload(
        &self,
        plugin_id: &str,
        bytes: &[u8],
        raw_display_name: Option<&str>,
    ) -> Result<AssetUploadResponse, PluginApiError> {
        let plugin_dir = self.plugin_dir(plugin_id)?;
        if bytes.is_empty() {
            return Err(PluginApiError::invalid_argument(
                "Uploaded asset payload cannot be empty",
            ));
        }
        if self.quota.max_file_bytes > 0 && bytes.len() as u64 > self.quota.max_file_bytes {
            return Err(PluginApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "PAYLOAD_TOO_LARGE",
                format!(
                    "Asset exceeds single-file limit ({} bytes > {} bytes)",
                    bytes.len(),
                    self.quota.max_file_bytes
                ),
            ));
        }

        let asset_meta = inspect_asset_bytes(bytes)?;
        let lock = self.plugin_lock(plugin_id);
        let _guard = lock.lock().await;

        let mut index = self.load_or_rebuild_index(&plugin_dir);
        let current_bytes: u64 = index.assets.iter().map(|r| r.size).sum();

        if self.quota.max_plugin_count > 0 && index.assets.len() >= self.quota.max_plugin_count {
            return Err(PluginApiError::new(
                StatusCode::CONFLICT,
                "QUOTA_EXCEEDED",
                format!(
                    "Plugin asset count limit reached ({}/{})",
                    index.assets.len(),
                    self.quota.max_plugin_count
                ),
            ));
        }
        if self.quota.max_plugin_bytes > 0
            && current_bytes.saturating_add(bytes.len() as u64) > self.quota.max_plugin_bytes
        {
            return Err(PluginApiError::new(
                StatusCode::CONFLICT,
                "QUOTA_EXCEEDED",
                format!(
                    "Plugin asset storage quota exceeded ({} + {} > {} bytes)",
                    current_bytes,
                    bytes.len(),
                    self.quota.max_plugin_bytes
                ),
            ));
        }

        let ts = now_unix_ms();
        let seq = ASSET_ID_SEQ.fetch_add(1, Ordering::Relaxed);
        let id = format!("u_{ts}_{seq:08x}");
        let filename = format!("{id}.{}", asset_meta.format.extension());
        let display_name = sanitize_display_name(raw_display_name, &filename);

        atomic_write(&plugin_dir.join(&filename), bytes, "uploaded asset file")?;

        let record = StoredAssetRecord {
            id,
            filename,
            name: display_name,
            format: asset_meta.format.as_str().to_string(),
            mime: asset_meta.format.mime_type().to_string(),
            size: bytes.len() as u64,
            width: asset_meta.width,
            height: asset_meta.height,
            animated: asset_meta.animated,
            created_at: ts,
        };
        let dto = Self::record_to_dto(&record);
        index.assets.insert(0, record);
        Self::write_index_atomic(&plugin_dir, &index)?;
        let quota = self.build_quota_dto(&index);

        Ok(AssetUploadResponse { asset: dto, quota })
    }

    /// Delete a single uploaded asset belonging to `plugin_id`. Bundled `preset:*` assets are rejected.
    pub async fn delete_upload(
        &self,
        plugin_id: &str,
        asset_id: &str,
    ) -> Result<AssetDeleteResponse, PluginApiError> {
        let plugin_dir = self.plugin_dir(plugin_id)?;
        if asset_id.starts_with("preset:") {
            return Err(PluginApiError::new(
                StatusCode::FORBIDDEN,
                "READONLY_ASSET",
                "Bundled preset assets are read-only and cannot be deleted",
            ));
        }
        if !is_valid_uploaded_asset_id(asset_id) {
            return Err(PluginApiError::invalid_argument(format!(
                "Invalid asset id '{}'",
                asset_id
            )));
        }

        let lock = self.plugin_lock(plugin_id);
        let _guard = lock.lock().await;

        let mut index = self.load_or_rebuild_index(&plugin_dir);
        let Some(pos) = index.assets.iter().position(|r| r.id == asset_id) else {
            let quota = self.build_quota_dto(&index);
            return Ok(AssetDeleteResponse {
                deleted: false,
                id: asset_id.to_string(),
                quota,
            });
        };

        let removed = index.assets.remove(pos);
        if is_valid_uploaded_filename(&removed.filename) {
            let file_path = plugin_dir.join(&removed.filename);
            if let Err(e) = fs::remove_file(&file_path)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(PluginApiError::internal(format!(
                    "Failed to remove asset file: {}",
                    e
                )));
            }
        }
        Self::write_index_atomic(&plugin_dir, &index)?;
        let quota = self.build_quota_dto(&index);

        Ok(AssetDeleteResponse {
            deleted: true,
            id: asset_id.to_string(),
            quota,
        })
    }

    /// Safely resolve an uploaded asset path strictly confined to `var/assets/<plugin_id>/`.
    pub async fn resolve_upload_path(
        &self,
        plugin_id: &str,
        filename: &str,
    ) -> Option<(PathBuf, &'static str)> {
        if !is_valid_plugin_id(plugin_id) {
            return None;
        }
        let mime = mime_for_uploaded_filename(filename)?;
        let plugin_dir = self.root_dir.join(plugin_id);
        let candidate = plugin_dir.join(filename);
        let canonical_base = tokio::fs::canonicalize(&plugin_dir).await.ok()?;
        let canonical_target = tokio::fs::canonicalize(&candidate).await.ok()?;
        let meta = tokio::fs::metadata(&canonical_target).await.ok()?;
        (canonical_target.starts_with(&canonical_base) && meta.is_file())
            .then_some((canonical_target, mime))
    }
}

/// Scan read-only bundled preset images under `static/html/<plugin_name>/assets/`.
///
/// Only non-symlink regular files that pass binary magic-byte validation are included.
#[must_use]
pub fn scan_bundled_preset_assets(html_dir: &Path, plugin_name: &str) -> Vec<AssetItemDto> {
    let Ok(entries) = fs::read_dir(html_dir.join(plugin_name).join("assets")) else {
        return Vec::new();
    };
    let mut presets: Vec<AssetItemDto> = entries
        .flatten()
        .filter_map(|entry| {
            let ft = entry.file_type().ok()?;
            // Never follow symlinks when scanning bundled presets
            if !ft.is_file() || ft.is_symlink() {
                return None;
            }
            let fname = entry.file_name().to_str()?.to_string();
            if fname.starts_with('.') || fname.contains(['/', '\\']) {
                return None;
            }
            let bytes = fs::read(entry.path()).ok()?;
            let asset = inspect_asset_bytes(&bytes).ok()?;
            Some(AssetItemDto {
                id: format!("preset:{fname}"),
                url: format!("./assets/{fname}"),
                name: fname,
                source: "preset".to_string(),
                readonly: true,
                format: asset.format.as_str().to_string(),
                mime: asset.format.mime_type().to_string(),
                size: bytes.len() as u64,
                width: asset.width,
                height: asset.height,
                animated: asset.animated,
                created_at: 0,
            })
        })
        .collect();
    presets.sort_by(|a, b| a.name.cmp(&b.name));
    presets
}

/// Parse a single HTTP `Range: bytes=...` header against `file_len`.
///
/// Returns `None` for missing/multi-range/non-bytes headers (caller serves full 200),
/// `Some(Ok((start, end_inclusive)))` for a satisfiable range, or `Some(Err(()))` for 416.
fn parse_byte_range(raw: &str, file_len: u64) -> Option<Result<(u64, u64), ()>> {
    let spec = raw.trim().strip_prefix("bytes=")?.trim();
    if spec.is_empty() || spec.contains(',') {
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    let (start_str, end_str) = (start_str.trim(), end_str.trim());
    if file_len == 0 {
        return Some(Err(()));
    }
    if start_str.is_empty() {
        let suffix: u64 = end_str.parse().ok()?;
        if suffix == 0 {
            return Some(Err(()));
        }
        let start = file_len.saturating_sub(suffix);
        return Some(Ok((start, file_len - 1)));
    }
    let start: u64 = start_str.parse().ok()?;
    if start >= file_len {
        return Some(Err(()));
    }
    let end = if end_str.is_empty() {
        file_len - 1
    } else {
        let parsed: u64 = end_str.parse().ok()?;
        if parsed < start {
            return Some(Err(()));
        }
        parsed.min(file_len - 1)
    };
    Some(Ok((start, end)))
}

/// Stream a file from disk with HTTP `Range` (`206 Partial Content`) support.
pub async fn serve_path_with_range(
    path: &Path,
    mime: &'static str,
    req_headers: &HeaderMap,
    extra_headers: &[(header::HeaderName, HeaderValue)],
) -> Response {
    let Ok(mut file) = tokio::fs::File::open(path).await else {
        return (StatusCode::NOT_FOUND, "Asset not found").into_response();
    };
    let Ok(meta) = file.metadata().await else {
        return (StatusCode::NOT_FOUND, "Asset not found").into_response();
    };
    let file_len = meta.len();

    let range_result = req_headers
        .get(header::RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| parse_byte_range(raw, file_len));

    match range_result {
        Some(Err(())) => {
            let mut res = (StatusCode::RANGE_NOT_SATISFIABLE, Body::empty()).into_response();
            let hdrs = res.headers_mut();
            hdrs.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{file_len}")) {
                hdrs.insert(header::CONTENT_RANGE, cr);
            }
            for (k, v) in extra_headers {
                hdrs.insert(k.clone(), v.clone());
            }
            res
        }
        Some(Ok((start, end))) => {
            if file.seek(SeekFrom::Start(start)).await.is_err() {
                return (StatusCode::INTERNAL_SERVER_ERROR, "Seek failed").into_response();
            }
            let chunk_len = end - start + 1;
            let stream = ReaderStream::new(file.take(chunk_len));
            let mut res = (StatusCode::PARTIAL_CONTENT, Body::from_stream(stream)).into_response();
            let hdrs = res.headers_mut();
            hdrs.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
            hdrs.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Ok(cr) = HeaderValue::from_str(&format!("bytes {start}-{end}/{file_len}")) {
                hdrs.insert(header::CONTENT_RANGE, cr);
            }
            if let Ok(cl) = HeaderValue::from_str(&chunk_len.to_string()) {
                hdrs.insert(header::CONTENT_LENGTH, cl);
            }
            for (k, v) in extra_headers {
                hdrs.insert(k.clone(), v.clone());
            }
            res
        }
        None => {
            let stream = ReaderStream::new(file);
            let mut res = (StatusCode::OK, Body::from_stream(stream)).into_response();
            let hdrs = res.headers_mut();
            hdrs.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
            hdrs.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if let Ok(cl) = HeaderValue::from_str(&file_len.to_string()) {
                hdrs.insert(header::CONTENT_LENGTH, cl);
            }
            for (k, v) in extra_headers {
                hdrs.insert(k.clone(), v.clone());
            }
            res
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    struct TempDirGuard(tempfile::TempDir);
    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            let dir = tempfile::Builder::new()
                .prefix(&format!("pekv_web_{prefix}_"))
                .tempdir()
                .expect("create tempdir");
            Self(dir)
        }
        fn join(&self, name: &str) -> PathBuf {
            self.0.path().join(name)
        }
    }
    impl AsRef<Path> for TempDirGuard {
        fn as_ref(&self) -> &Path {
            self.0.path()
        }
    }

    fn push_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(data);
        out.extend_from_slice(&[0, 0, 0, 0]);
    }

    fn minimal_png(width: u32, height: u32, with_actl: bool) -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        push_png_chunk(&mut out, b"IHDR", &ihdr);
        if with_actl {
            push_png_chunk(&mut out, b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0]);
        }
        push_png_chunk(&mut out, b"IDAT", &[0x78, 0x9C, 0x03, 0x00]);
        push_png_chunk(&mut out, b"IEND", &[]);
        out
    }

    fn minimal_jpeg(width: u16, height: u16) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08];
        out.extend_from_slice(&height.to_be_bytes());
        out.extend_from_slice(&width.to_be_bytes());
        out.extend_from_slice(&[0x01, 0x01, 0x11, 0x00]);
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00]);
        out.extend_from_slice(&[0x00, 0xFF, 0xD9]);
        out
    }

    fn minimal_gif(width: u16, height: u16, frames: usize) -> Vec<u8> {
        let mut out = b"GIF89a".to_vec();
        out.extend_from_slice(&width.to_le_bytes());
        out.extend_from_slice(&height.to_le_bytes());
        out.extend_from_slice(&[0x00, 0x00, 0x00]);
        for _ in 0..frames {
            out.extend_from_slice(&[0x2C, 0, 0, 0, 0]);
            out.extend_from_slice(&width.to_le_bytes());
            out.extend_from_slice(&height.to_le_bytes());
            out.extend_from_slice(&[0x00, 0x02, 0x02, 0x4C, 0x01, 0x00]);
        }
        out.push(0x3B);
        out
    }

    fn minimal_webp_vp8x(width: u32, height: u32, animated: bool) -> Vec<u8> {
        let (w, h) = (width - 1, height - 1);
        let payload = [
            if animated { 0x02 } else { 0 },
            0,
            0,
            0,
            (w & 0xFF) as u8,
            ((w >> 8) & 0xFF) as u8,
            ((w >> 16) & 0xFF) as u8,
            (h & 0xFF) as u8,
            ((h >> 8) & 0xFF) as u8,
            ((h >> 16) & 0xFF) as u8,
        ];
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&((4 + 8 + payload.len()) as u32).to_le_bytes());
        out.extend_from_slice(b"WEBPVP8X");
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&payload);
        out
    }

    #[test]
    fn test_inspect_image_bytes_valid_formats_and_anti_spoofing() {
        let valid_cases = [
            (
                minimal_png(640, 360, false),
                ImageFormat::Png,
                640,
                360,
                false,
            ),
            (
                minimal_png(128, 128, true),
                ImageFormat::Apng,
                128,
                128,
                true,
            ),
            (
                minimal_jpeg(1920, 1080),
                ImageFormat::Jpeg,
                1920,
                1080,
                false,
            ),
            (minimal_gif(32, 32, 1), ImageFormat::Gif, 32, 32, false),
            (minimal_gif(64, 48, 2), ImageFormat::Gif, 64, 48, true),
            (
                minimal_webp_vp8x(800, 600, true),
                ImageFormat::Webp,
                800,
                600,
                true,
            ),
        ];
        for (bytes, format, width, height, animated) in valid_cases {
            let meta = inspect_image_bytes(&bytes).unwrap();
            assert_eq!(
                meta,
                ImageMeta {
                    format,
                    width,
                    height,
                    animated
                }
            );
        }

        // Reject SVG, HTML, polyglot PNG, spoofed JPEG, and oversized dimensions
        let mut polyglot_png = minimal_png(10, 10, false);
        polyglot_png.extend_from_slice(b"<script>evil()</script>");
        let invalid_cases: Vec<(Vec<u8>, u16)> = vec![
            (
                b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>".to_vec(),
                415,
            ),
            (b"\xFF\xD8\xFF<html>evil</html>".to_vec(), 400),
            (polyglot_png, 400),
            (minimal_png(20_000, 10, false), 400),
        ];
        for (bytes, status) in invalid_cases {
            assert_eq!(inspect_image_bytes(&bytes).unwrap_err().status, status);
        }
    }

    #[test]
    fn test_filename_validation_rejects_traversal_and_metadata_files() {
        for (name, valid) in [
            ("u_1733201234567_00000001.png", true),
            ("u_1733201234567_deadbeef.webp", true),
            ("u_1733201234567_00000002.mp4", true),
            ("u_1733201234567_00000003.webm", true),
            ("u_1733201234567_00000004.mov", true),
            ("u_1733201234567_00000005.avi", false),
            ("u_1733201234567_00000006.mkv", false),
            ("_index.json", false),
            ("../other/u_1_0001.png", false),
            ("u_1_0001.svg", false),
            ("u_1_0001.html", false),
            ("preset:foo.png", false),
        ] {
            assert_eq!(is_valid_uploaded_filename(name), valid, "filename={name}");
        }
        assert_eq!(
            mime_for_uploaded_filename("u_1733201234567_00000002.mp4"),
            Some("video/mp4")
        );
        assert_eq!(
            mime_for_uploaded_filename("u_1733201234567_00000003.webm"),
            Some("video/webm")
        );
        assert_eq!(
            mime_for_uploaded_filename("u_1733201234567_00000004.mov"),
            Some("video/quicktime")
        );
    }

    fn minimal_mp4() -> Vec<u8> {
        let mut out = Vec::new();
        // ftyp box: size=20, type="ftyp", major="isom", minor=0, compat="isom"
        out.extend_from_slice(&20u32.to_be_bytes());
        out.extend_from_slice(b"ftypisom\x00\x00\x00\x00isom");
        // free box: size=8
        out.extend_from_slice(&8u32.to_be_bytes());
        out.extend_from_slice(b"free");
        out
    }

    fn minimal_mov() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&20u32.to_be_bytes());
        out.extend_from_slice(b"ftypqt  \x00\x00\x00\x00qt  ");
        out
    }

    fn minimal_webm() -> Vec<u8> {
        // EBML header with DocType "webm"
        vec![
            0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81, 0x01, 0x42, 0x82, 0x84, b'w', b'e',
            b'b', b'm', 0x42, 0x87, 0x81, 0x02,
        ]
    }

    #[tokio::test]
    async fn test_video_asset_inspection_and_store_roundtrip() {
        let mp4 = minimal_mp4();
        let meta = inspect_asset_bytes(&mp4).unwrap();
        assert_eq!(meta.format, AssetFormat::Mp4);
        assert!(meta.format.is_video());
        assert!(meta.animated);
        assert_eq!((meta.width, meta.height), (0, 0));

        let mov = minimal_mov();
        assert_eq!(inspect_asset_bytes(&mov).unwrap().format, AssetFormat::Mov);

        let webm = minimal_webm();
        assert_eq!(
            inspect_asset_bytes(&webm).unwrap().format,
            AssetFormat::Webm
        );

        // Truncated MP4 rejected with 400
        let mut truncated_mp4 = mp4.clone();
        truncated_mp4.truncate(16);
        assert_eq!(inspect_asset_bytes(&truncated_mp4).unwrap_err().status, 400);

        // AVI and MKV rejected with 415
        let avi = b"RIFF\x24\x00\x00\x00AVI LIST\x10\x00\x00\x00hdrlavih".to_vec();
        assert_eq!(inspect_asset_bytes(&avi).unwrap_err().status, 415);
        let mkv = vec![
            0x1A, 0x45, 0xDF, 0xA3, 0x9F, 0x42, 0x86, 0x81, 0x01, 0x42, 0x82, 0x88, b'm', b'a',
            b't', b'r', b'o', b's', b'k', b'a',
        ];
        assert_eq!(inspect_asset_bytes(&mkv).unwrap_err().status, 415);

        // Store upload + list + delete roundtrip
        let base = TempDirGuard::new("video_asset_store_test");
        let store = AssetStore::new(base.join("var/assets"), AssetQuotaConfig::default());
        let up = store
            .save_upload("background", &mp4, Some("loop.mp4"))
            .await
            .unwrap();
        assert_eq!(up.asset.format, "mp4");
        assert_eq!(up.asset.mime, "video/mp4");
        assert!(up.asset.url.ends_with(".mp4"));
        let del = store
            .delete_upload("background", &up.asset.id)
            .await
            .unwrap();
        assert!(del.deleted);
    }

    #[tokio::test]
    async fn test_asset_store_isolation_quotas_and_self_healing() {
        let base = TempDirGuard::new("asset_store_test");
        let (assets_root, html_dir) = (base.join("var/assets"), base.join("static/html"));
        fs::create_dir_all(html_dir.join("bg/assets")).unwrap();
        fs::write(
            html_dir.join("bg/assets/default-bg.png"),
            minimal_png(16, 16, false),
        )
        .unwrap();
        fs::write(html_dir.join("bg/assets/ignored.svg"), "<svg/>").unwrap();

        let png_bytes = minimal_png(64, 64, false);
        let store = AssetStore::new(
            assets_root.clone(),
            AssetQuotaConfig {
                max_file_bytes: (png_bytes.len() + 10) as u64,
                max_plugin_bytes: (png_bytes.len() * 2) as u64,
                max_plugin_count: 2,
            },
        );

        let up1 = store
            .save_upload("bg", &png_bytes, Some("../../evil/cover.png"))
            .await
            .unwrap();
        assert_eq!(up1.asset.name, "cover.png");
        assert!(up1.asset.url.starts_with("./_assets/u_"));
        assert_eq!(up1.quota.count, 1);

        // Single-file limit enforced when configured (+20 bytes for acTL > +10 limit)
        let big = minimal_png(64, 64, true);
        assert_eq!(
            store
                .save_upload("bg", &big, None)
                .await
                .unwrap_err()
                .status,
            413
        );

        // Second upload fills count/total quota
        let up2 = store
            .save_upload("bg", &png_bytes, Some("frame.png"))
            .await
            .unwrap();
        assert_eq!(up2.quota.count, 2);
        assert_eq!(
            store
                .save_upload("bg", &png_bytes, Some("third.png"))
                .await
                .unwrap_err()
                .status,
            409
        );

        // Other plugin has completely empty isolated sandbox
        assert!(
            store
                .list_assets("other", &html_dir, "other")
                .await
                .unwrap()
                .assets
                .is_empty()
        );

        // Self-healing: delete _index.json and verify list_assets recovers disk files + preset (ignoring SVG)
        fs::remove_file(assets_root.join("bg").join(INDEX_FILE_NAME)).unwrap();
        let listed = store.list_assets("bg", &html_dir, "bg").await.unwrap();
        assert_eq!((listed.quota.count, listed.assets.len()), (2, 3));
        assert!(
            listed
                .assets
                .iter()
                .any(|a| a.id == "preset:default-bg.png" && a.readonly)
        );

        // Preset cannot be deleted; uploaded asset can
        assert_eq!(
            store
                .delete_upload("bg", "preset:default-bg.png")
                .await
                .unwrap_err()
                .status,
            403
        );
        let del = store.delete_upload("bg", &up1.asset.id).await.unwrap();
        assert!(del.deleted);
        assert_eq!(del.quota.count, 1);
    }
}
