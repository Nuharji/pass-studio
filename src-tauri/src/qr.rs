//! QR codes from a picture: the websites show the authenticator secret as a QR code. On a computer there is no camera
//! to scan it — so it comes from a screenshot (file or clipboard) and is read here.

/// The texts of all QR codes in an RGBA picture.
pub fn read_rgba(rgba: &[u8], width: usize, height: usize) -> Vec<String> {
    if width == 0 || height == 0 || rgba.len() < width * height * 4 { return Vec::new(); }
    let luma = |x: usize, y: usize| {
        let i = (y * width + x) * 4;
        let (r, g, b, a) = (rgba[i] as u32, rgba[i + 1] as u32, rgba[i + 2] as u32, rgba[i + 3] as u32);
        // Transparent parts count as white (screenshots of a page with an alpha channel).
        let l = (r * 299 + g * 587 + b * 114) / 1000;
        ((l * a + 255 * (255 - a)) / 255) as u8
    };
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(width, height, luma);
    img.detect_grids().into_iter().filter_map(|g| g.decode().ok().map(|(_, text)| text)).collect()
}

/// The QR codes in a picture file (PNG, JPEG).
pub fn read_file(path: &std::path::Path) -> Result<Vec<String>, String> {
    let img = image::open(path).map_err(|e| format!("{}: {e}", path.display()))?.to_rgba8();
    Ok(read_rgba(img.as_raw(), img.width() as usize, img.height() as usize))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_generated_code() {
        // A link as QR code, drawn 6 px per module with the white border around it.
        let code = qrcodegen_lite("otpauth://totp/Test:me?secret=JBSWY3DPEHPK3PXP&issuer=Test");
        let n = code.len();
        let (scale, quiet) = (6, 4);
        let size = (n + 2 * quiet) * scale;
        let mut rgba = vec![255u8; size * size * 4];
        for (y, row) in code.iter().enumerate() {
            for (x, dark) in row.iter().enumerate() {
                if !*dark { continue; }
                for dy in 0..scale { for dx in 0..scale {
                    let i = (((y + quiet) * scale + dy) * size + (x + quiet) * scale + dx) * 4;
                    rgba[i..i + 3].copy_from_slice(&[0, 0, 0]);
                } }
            }
        }
        assert_eq!(read_rgba(&rgba, size, size), vec!["otpauth://totp/Test:me?secret=JBSWY3DPEHPK3PXP&issuer=Test".to_string()]);
        assert!(read_rgba(&vec![255u8; 40 * 40 * 4], 40, 40).is_empty());
        assert!(read_rgba(&[], 0, 0).is_empty());
    }

    /// The test needs a QR code: made with the `qrcode` crate (the one that draws them for the window).
    fn qrcodegen_lite(text: &str) -> Vec<Vec<bool>> {
        let c = qrcode::QrCode::new(text.as_bytes()).unwrap();
        let w = c.width();
        let colors = c.to_colors();
        (0..w).map(|y| (0..w).map(|x| colors[y * w + x] == qrcode::Color::Dark).collect()).collect()
    }
}

/// A text as QR code (SVG), to scan it with the phone (moving an authenticator secret to another app).
pub fn svg(text: &str) -> Result<String, String> {
    let c = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M).map_err(|e| e.to_string())?;
    Ok(c.render::<qrcode::render::svg::Color>().min_dimensions(240, 240).dark_color(qrcode::render::svg::Color("#000")).light_color(qrcode::render::svg::Color("#fff")).build())
}
