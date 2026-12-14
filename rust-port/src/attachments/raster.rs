// SPDX-License-Identifier: AGPL-3.0-or-later

#[path = "../../../fluxer_media_proxy/src/thumbhash.rs"]
mod thumbhash;

use super::AttachmentKind;
use crate::invalid_data;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use image::{
    DynamicImage, ExtendedColorType, ImageDecoder as _, ImageEncoder as _, ImageFormat,
    ImageReader, Limits, codecs::webp::WebPEncoder,
};
use std::io::{self, Cursor, Write};

const MAX_EDGE: u32 = 2_048;
const MAX_PIXELS: u64 = 2_097_152;
const MAX_DECODER_BYTES: u64 = 32 * 1024 * 1024;
const MAX_PREVIEW_EDGE: u32 = 1_024;
const MAX_PREVIEW_BYTES: usize = 4 * 1024 * 1024;
const PNG_MAGIC: &[u8] = b"\x89PNG\r\n\x1a\n";
const PNG_END: &[u8] = b"\x00\x00\x00\x00IEND\xae\x42\x60\x82";

pub(super) struct RasterMetadata {
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) placeholder: String,
}

pub(super) fn inspect(kind: AttachmentKind, bytes: &[u8]) -> io::Result<RasterMetadata> {
    let image = decode(kind, bytes)?;
    let (width, height) = (image.width(), image.height());
    let icon = image
        .thumbnail(
            width.min(thumbhash::MAX_DIM),
            height.min(thumbhash::MAX_DIM),
        )
        .into_rgba8();
    let (icon_width, icon_height) = icon.dimensions();
    let hash =
        thumbhash::encode_rgba(icon.as_raw(), icon_width, icon_height).map_err(io::Error::other)?;
    Ok(RasterMetadata {
        width,
        height,
        placeholder: STANDARD.encode(hash),
    })
}

pub(super) fn preview(
    kind: AttachmentKind,
    bytes: &[u8],
    expected_dimensions: (u32, u32),
    width: Option<u32>,
    height: Option<u32>,
) -> io::Result<Vec<u8>> {
    let image = decode(kind, bytes)?;
    if (image.width(), image.height()) != expected_dimensions {
        return Err(invalid_data(
            "stored attachment geometry differs from the decoded image",
        ));
    }
    let (source_width, source_height) = expected_dimensions;
    let width = width
        .unwrap_or(source_width)
        .min(source_width)
        .min(MAX_PREVIEW_EDGE);
    let height = height
        .unwrap_or(source_height)
        .min(source_height)
        .min(MAX_PREVIEW_EDGE);
    if width == 0 || height == 0 {
        return Err(invalid_data("image preview dimensions must be positive"));
    }
    let image = if (width, height) == expected_dimensions {
        image
    } else {
        image.thumbnail(width, height)
    };
    let image = image.into_rgba8();
    let mut encoded = BoundedPreview::default();
    WebPEncoder::new_lossless(&mut encoded)
        .write_image(
            image.as_raw(),
            image.width(),
            image.height(),
            ExtendedColorType::Rgba8,
        )
        .map_err(io::Error::other)?;
    Ok(encoded.0)
}

fn decode(kind: AttachmentKind, bytes: &[u8]) -> io::Result<DynamicImage> {
    let format = match kind {
        AttachmentKind::Png if static_png(bytes) => ImageFormat::Png,
        AttachmentKind::Jpeg if baseline_jpeg(bytes) => ImageFormat::Jpeg,
        _ => {
            return Err(invalid_data(
                "the file is not a supported static raster image",
            ));
        }
    };
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_EDGE);
    limits.max_image_height = Some(MAX_EDGE);
    limits.max_alloc = Some(MAX_DECODER_BYTES);
    reader.limits(limits);
    let decoder = reader
        .into_decoder()
        .map_err(|_| invalid_data("could not read the raster image header"))?;
    let (width, height) = decoder.dimensions();
    if width == 0 || height == 0 || u64::from(width) * u64::from(height) > MAX_PIXELS {
        return Err(invalid_data("image dimensions exceed the attachment limit"));
    }
    DynamicImage::from_decoder(decoder)
        .map_err(|_| invalid_data("could not decode the raster image"))
}

// A privacy allowlist around the decoder. Ancillary text, profiles, animation, and
// application metadata are unsupported so the accepted original can be served verbatim.
fn static_png(bytes: &[u8]) -> bool {
    let Some(mut input) = bytes.strip_prefix(PNG_MAGIC) else {
        return false;
    };
    for _ in 0..2_048 {
        if input == PNG_END {
            return true;
        }
        let Some(header) = input.first_chunk::<8>() else {
            return false;
        };
        let size = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let kept = match &header[4..] {
            b"IHDR" => size == 13,
            b"PLTE" => size <= 768,
            b"IDAT" => true,
            b"tRNS" => size <= 256,
            b"cHRM" => size == 32,
            b"gAMA" => size == 4,
            b"sRGB" => size == 1,
            b"pHYs" => size == 9 && input.get(16).is_some_and(|unit| *unit <= 1),
            _ => false,
        };
        let Some(remaining) = size.checked_add(12).and_then(|end| input.get(end..)) else {
            return false;
        };
        if !kept {
            return false;
        }
        input = remaining;
    }
    false
}

fn baseline_jpeg(bytes: &[u8]) -> bool {
    let Some(mut input) = bytes.strip_prefix(b"\xff\xd8") else {
        return false;
    };
    for _ in 0..512 {
        let Some((marker, segment)) = jpeg_marker(input) else {
            return false;
        };
        let Some(length) = segment
            .first_chunk::<2>()
            .map(|length| u16::from_be_bytes(*length))
        else {
            return false;
        };
        let Some((payload, rest)) = segment.split_at_checked(usize::from(length)) else {
            return false;
        };
        let Some(payload) = payload.get(2..) else {
            return false;
        };
        match marker {
            0xc0 | 0xc4 | 0xdb | 0xdd => {}
            0xe0 if payload.len() == 14
                && payload.starts_with(b"JFIF\0")
                && payload.ends_with(b"\0\0") => {}
            0xda => return baseline_scan_end(rest),
            _ => return false,
        }
        input = rest;
    }
    false
}

fn baseline_scan_end(mut input: &[u8]) -> bool {
    // There is one image scan. Its byte stuffing and restart markers are distinct
    // from the end marker. Disallow trailing bytes and metadata between scans.
    while let Some(start) = input.iter().position(|&byte| byte == 0xff) {
        match jpeg_marker(&input[start..]) {
            Some((0x00 | 0xd0..=0xd7, remaining)) => input = remaining,
            Some((0xd9, [])) => return true,
            _ => return false,
        }
    }
    false
}

fn jpeg_marker(input: &[u8]) -> Option<(u8, &[u8])> {
    let input = input.strip_prefix(&[0xff])?;
    let start = input.iter().position(|&byte| byte != 0xff)?;
    let (&marker, remaining) = input[start..].split_first()?;
    Some((marker, remaining))
}

#[derive(Default)]
struct BoundedPreview(Vec<u8>);

impl Write for BoundedPreview {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_PREVIEW_BYTES.saturating_sub(self.0.len()) {
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::codecs::{jpeg::JpegEncoder, png::PngEncoder};

    fn generated(kind: AttachmentKind, width: u32, height: u32) -> Vec<u8> {
        let pixels = vec![140; (width * height * 3) as usize];
        let mut output = Vec::new();
        match kind {
            AttachmentKind::Png => PngEncoder::new(&mut output)
                .write_image(&pixels, width, height, ExtendedColorType::Rgb8)
                .unwrap(),
            AttachmentKind::Jpeg => JpegEncoder::new(&mut output)
                .write_image(&pixels, width, height, ExtendedColorType::Rgb8)
                .unwrap(),
            AttachmentKind::Text => unreachable!(),
        }
        output
    }

    #[test]
    fn validates_both_image_types_and_encodes_real_webp() {
        for kind in [AttachmentKind::Png, AttachmentKind::Jpeg] {
            let original = generated(kind, 64, 40);
            let info = inspect(kind, &original).unwrap();
            assert_eq!((info.width, info.height), (64, 40));
            assert!(!STANDARD.decode(info.placeholder).unwrap().is_empty());
            let small = preview(kind, &original, (64, 40), Some(32), Some(32)).unwrap();
            let small = image::load_from_memory_with_format(&small, ImageFormat::WebP).unwrap();
            assert_eq!((small.width(), small.height()), (32, 20));
            let same = preview(kind, &original, (64, 40), Some(256), Some(256)).unwrap();
            let same = image::load_from_memory_with_format(&same, ImageFormat::WebP).unwrap();
            assert_eq!((same.width(), same.height()), (64, 40));
            assert!(preview(kind, &original, (64, 41), None, None).is_err());
        }
    }

    #[test]
    fn refuses_wrong_type_incomplete_files_and_oversized_geometry() {
        let png = generated(AttachmentKind::Png, 64, 40);
        let jpg = generated(AttachmentKind::Jpeg, 64, 40);
        assert!(inspect(AttachmentKind::Png, &jpg).is_err());
        assert!(inspect(AttachmentKind::Jpeg, &png).is_err());
        assert!(inspect(AttachmentKind::Png, &png[..png.len() - 12]).is_err());
        assert!(inspect(AttachmentKind::Jpeg, &jpg[..jpg.len() - 2]).is_err());
        let too_wide = generated(AttachmentKind::Png, MAX_EDGE + 1, 8);
        assert!(inspect(AttachmentKind::Png, &too_wide).is_err());
        let too_many = generated(AttachmentKind::Jpeg, 2_048, 1_025);
        assert!(inspect(AttachmentKind::Jpeg, &too_many).is_err());
    }
}
