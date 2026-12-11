//! A public, scannable issuer fingerprint for a known rectangular overlay.
use anyhow::{ensure, Context, Result};
use image::codecs::pnm::PnmDecoder;
use image::{ColorType, GrayImage, ImageDecoder, Luma};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Cursor, Read, Write};
use std::path::Path;
use steganographer_core::spread_spectrum::SpreadSpectrumVideo;

const COLUMNS: usize = 64;
const ROWS: usize = 8;
const SPREAD: usize = 8;
const CELL: usize = 6;
const MARK_BITS: usize = 64;

fn kernel() -> SpreadSpectrumVideo {
    let seed = Sha256::digest(b"steganographer/issuer-mark/v1");
    SpreadSpectrumVideo::new(seed.into(), 31, SPREAD)
}

fn fingerprint(der: &[u8]) -> Result<u64> {
    spki::SubjectPublicKeyInfoRef::try_from(der)
        .map_err(|_| anyhow::anyhow!("expected a DER SubjectPublicKeyInfo"))?;
    let digest = Sha256::digest(der);
    Ok(u64::from_be_bytes(digest[..8].try_into()?))
}

// Each bit's eight chips fall in eight rows and staggered columns, spreading
// their evidence across compression blocks in the rendered strip.
fn cell_index(bit: usize, chip: usize) -> usize {
    chip * COLUMNS + (bit + 17 * chip) % COLUMNS
}

fn render(id: u64) -> Result<GrayImage> {
    let kernel = kernel();
    let mut cells = [0u8; COLUMNS * ROWS];
    for bit_pos in 0..MARK_BITS {
        let bit = ((id >> (MARK_BITS - 1 - bit_pos)) & 1) as u8;
        let mut chips = [25; SPREAD];
        kernel.embed_bit(&mut chips, 0, bit, bit_pos, 0)?;
        for (chip, luma) in chips.into_iter().enumerate() {
            cells[cell_index(bit_pos, chip)] = luma;
        }
    }
    Ok(GrayImage::from_fn(
        (COLUMNS * CELL) as u32,
        (ROWS * CELL) as u32,
        |x, y| Luma([cells[(y as usize / CELL) * COLUMNS + x as usize / CELL]]),
    ))
}

fn check_dimensions(width: u32, height: u32) -> Result<()> {
    ensure!(
        (128..=1536).contains(&width)
            && (16..=192).contains(&height)
            && width.abs_diff(8 * height) <= 8,
        "expected an aligned 8:1 mark crop between 128 × 16 and 1536 × 192"
    );
    Ok(())
}

fn extract(crop: &GrayImage) -> Result<u64> {
    let (width, height) = crop.dimensions();
    check_dimensions(width, height)?;
    let mut chips = [0i32; COLUMNS * ROWS];
    for (i, chip) in chips.iter_mut().enumerate() {
        let (column, row) = (i % COLUMNS, i / COLUMNS);
        // Take a small median in each cell interior to avoid ringing at its edges.
        let mut samples = [(3, 3), (5, 3), (3, 5), (5, 5)].map(|(dx, dy)| {
            let x = ((8 * column + dx) * width as usize / (8 * COLUMNS)) as u32;
            let y = ((8 * row + dy) * height as usize / (8 * ROWS)) as u32;
            crop.get_pixel(x, y).0[0]
        });
        samples.sort_unstable();
        // Twice the median keeps half-luma precision.
        *chip = i32::from(samples[1]) + i32::from(samples[2]);
    }
    // Estimate the two received luma levels from this crop. Correlate the
    // cell intensities with the kernel's public pattern for bit 1. Values near
    // the midpoint contribute less after downscaling or compression.
    let mut ordered = chips;
    ordered.sort_unstable();
    let low = ordered[ordered.len() / 4];
    let high = ordered[3 * ordered.len() / 4];
    let contrast = high - low;
    ensure!(contrast >= 12, "insufficient mark contrast");
    let kernel = kernel();
    let mut id = 0u64;
    for bit_pos in 0..MARK_BITS {
        let mut reference = [25; SPREAD];
        kernel.embed_bit(&mut reference, 0, 1, bit_pos, 0)?;
        let mut score = 0;
        for (chip, level) in reference.into_iter().enumerate() {
            let value = chips[cell_index(bit_pos, chip)];
            let centered = (2 * value - low - high).clamp(-contrast, contrast);
            score += if level == 39 { centered } else { -centered };
        }
        ensure!(score != 0, "ambiguous issuer mark bit");
        id = (id << 1) | u64::from(score > 0);
    }
    Ok(id)
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "input exceeds {limit} bytes");
    Ok(bytes)
}

fn read_crop(path: &Path) -> Result<GrayImage> {
    let bytes = read_bounded(path, 512 * 1024)?;
    ensure!(bytes.starts_with(b"P5"), "expected a binary P5 PGM crop");
    let decoder = PnmDecoder::new(Cursor::new(bytes))?;
    let (width, height) = decoder.dimensions();
    check_dimensions(width, height)?;
    ensure!(
        decoder.color_type() == ColorType::L8,
        "expected 8-bit grayscale"
    );
    let mut pixels = vec![0; width as usize * height as usize];
    decoder.read_image(&mut pixels)?;
    GrayImage::from_raw(width, height, pixels).context("invalid grayscale crop dimensions")
}

fn verify(expected: u64, crop: &GrayImage) -> Result<()> {
    ensure!(extract(crop)? == expected, "issuer fingerprint mismatch");
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(
        args.len() == 3 && (args[0] == "render" || args[0] == "check"),
        "usage: issuer_mark render PUBLIC_SPKI.der NEW.pgm | check PUBLIC_SPKI.der CROP.pgm"
    );
    let id = fingerprint(&read_bounded(Path::new(&args[1]), 64 * 1024)?)?;
    let image = Path::new(&args[2]);
    if args[0] == "render" {
        let mark = render(id)?;
        let dir = image
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut out = tempfile::NamedTempFile::new_in(dir)?;
        write!(out, "P5\n{} {}\n255\n", mark.width(), mark.height())?;
        out.write_all(mark.as_raw())?;
        out.persist_noclobber(image)?;
    } else {
        verify(id, &read_crop(image)?)?;
    }
    println!("issuer_mark={id:016x}");
    Ok(())
}

fn main() -> Result<()> {
    run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::imageops::{resize, FilterType};

    fn spki(key_byte: u8) -> Vec<u8> {
        let mut der = vec![0x30, 42, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 33, 0];
        der.extend([key_byte; 32]);
        der
    }

    #[test]
    fn verifies_native_and_resampled_mark_against_expected_public_key() -> Result<()> {
        let id = fingerprint(&spki(7))?;
        let mark = render(id)?;
        verify(id, &mark)?;
        let scaled = resize(&mark, 256, 32, FilterType::Lanczos3);
        verify(id, &scaled)?;
        assert!(verify(fingerprint(&spki(8))?, &scaled).is_err());
        assert!(verify(id, &GrayImage::new(256, 32)).is_err());
        Ok(())
    }

    #[test]
    fn fixes_the_v1_raster_and_fingerprint() -> Result<()> {
        let id = fingerprint(&spki(7))?;
        assert_eq!(id, 0x5d2d7a2942537f03);
        let mark = render(id)?;
        assert_eq!(mark.dimensions(), (384, 48));
        assert_eq!(
            format!("{:x}", Sha256::digest(mark.as_raw())),
            "48cf97058586ef135c316c1d58dac74770839328aa7c6aeeddf808235297a8ad"
        );
        Ok(())
    }

    #[test]
    fn rejects_malformed_keys_and_misframed_crops() {
        assert!(fingerprint(b"invalid").is_err());
        assert!(extract(&GrayImage::new(64, 8)).is_err());
        assert!(extract(&GrayImage::new(256, 36)).is_err());
    }
}
