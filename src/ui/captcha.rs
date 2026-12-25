//! Graphical captcha image decoding, display-to-natural coordinate mapping, and
//! stdin JSON payload formatting.

use base64::Engine;

/// Decoded captcha bitmap alongside its natural image dimensions.
#[derive(Clone)]
pub struct DecodedCaptcha {
    pub bitmap: cpui::Bitmap,
    pub natural_width: u32,
    pub natural_height: u32,
}

/// One clicked marker on the captcha image.
///
/// Normalized `[0.0, 1.0]` coordinates keep markers aligned when the modal or
/// window resizes; `natural_x` / `natural_y` are the pixel coordinates sent to
/// `zju-connect`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CaptchaPoint {
    pub norm_x: f32,
    pub norm_y: f32,
    pub natural_x: i32,
    pub natural_y: i32,
}

/// Decode a base64-encoded captcha image (PNG, JPEG, GIF, BMP, or WebP; with
/// optional `data:<mime>;base64,` prefix) into an RGBA8 `cpui::Bitmap`.
pub fn decode_captcha_image(base64_image: &str) -> Result<DecodedCaptcha, String> {
    let trimmed = base64_image.trim();
    let payload = trimmed
        .strip_prefix("data:")
        .and_then(|rest| rest.split_once(";base64,"))
        .map(|(_, data)| data)
        .unwrap_or(trimmed);
    let raw = base64::engine::general_purpose::STANDARD
        .decode(payload.trim())
        .map_err(|err| format!("验证码 Base64 解码失败：{err}"))?;
    let img = image::load_from_memory(&raw)
        .map_err(|err| format!("验证码图片解码失败：{err}"))?
        .to_rgba8();
    let (width, height) = img.dimensions();
    if width == 0 || height == 0 {
        return Err("验证码图片尺寸无效（0×0）".to_string());
    }
    let bitmap = cpui::Bitmap::from_rgba(width, height, img.into_raw())
        .ok_or_else(|| "无法创建验证码位图".to_string())?;
    Ok(DecodedCaptcha {
        bitmap,
        natural_width: width,
        natural_height: height,
    })
}

/// Map a click offset `(rel_x, rel_y)` inside a displayed image rectangle of
/// size `(drawn_w, drawn_h)` back to natural image pixel coordinates.
///
/// Returns `None` if dimensions are invalid, coordinates are non-finite, or the
/// click falls outside the image bounds.
pub fn map_click_to_point(
    rel_x: f32,
    rel_y: f32,
    drawn_w: f32,
    drawn_h: f32,
    natural_w: u32,
    natural_h: u32,
) -> Option<CaptchaPoint> {
    if !rel_x.is_finite()
        || !rel_y.is_finite()
        || !drawn_w.is_finite()
        || !drawn_h.is_finite()
        || drawn_w <= 0.0
        || drawn_h <= 0.0
        || natural_w == 0
        || natural_h == 0
    {
        return None;
    }
    if rel_x < 0.0 || rel_y < 0.0 || rel_x > drawn_w || rel_y > drawn_h {
        return None;
    }
    let norm_x = (rel_x / drawn_w).clamp(0.0, 1.0);
    let norm_y = (rel_y / drawn_h).clamp(0.0, 1.0);
    let natural_x = (norm_x * natural_w as f32).round() as i32;
    let natural_y = (norm_y * natural_h as f32).round() as i32;
    Some(CaptchaPoint {
        norm_x,
        norm_y,
        natural_x,
        natural_y,
    })
}

/// Compute aspect-preserving display dimensions capped at `max_width` × `max_height`.
pub fn fit_display_size(
    natural_w: u32,
    natural_h: u32,
    max_width: f32,
    max_height: f32,
) -> (f32, f32) {
    if natural_w == 0 || natural_h == 0 || max_width <= 0.0 || max_height <= 0.0 {
        return (0.0, 0.0);
    }
    let nw = natural_w as f32;
    let nh = natural_h as f32;
    let scale = (max_width / nw).min(max_height / nh).min(1.0);
    (nw * scale, nh * scale)
}

/// Serialize clicked captcha points into the JSON stdin format expected by
/// `zju-connect`.
pub fn format_captcha_payload(points: &[CaptchaPoint], natural_w: u32, natural_h: u32) -> String {
    let coords: Vec<[i32; 2]> = points.iter().map(|p| [p.natural_x, p.natural_y]).collect();
    serde_json::json!({
        "coordinates": coords,
        "width": natural_w,
        "height": natural_h,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_one_to_one_and_downscaled_clicks() {
        let pt = map_click_to_point(100.0, 50.0, 400.0, 200.0, 400, 200).unwrap();
        assert_eq!((pt.natural_x, pt.natural_y), (100, 50));
        assert!((pt.norm_x - 0.25).abs() < 1e-6);
        assert!((pt.norm_y - 0.25).abs() < 1e-6);

        let scaled = map_click_to_point(100.0, 50.0, 200.0, 100.0, 400, 200).unwrap();
        assert_eq!((scaled.natural_x, scaled.natural_y), (200, 100));
        assert!((scaled.norm_x - 0.5).abs() < 1e-6);
        assert!((scaled.norm_y - 0.5).abs() < 1e-6);
    }

    #[test]
    fn rejects_invalid_dimensions_and_out_of_bounds_clicks() {
        assert!(map_click_to_point(10.0, 10.0, 0.0, 100.0, 400, 200).is_none());
        assert!(map_click_to_point(10.0, 10.0, 100.0, 0.0, 400, 200).is_none());
        assert!(map_click_to_point(10.0, 10.0, 100.0, 100.0, 0, 200).is_none());
        assert!(map_click_to_point(f32::NAN, 10.0, 100.0, 100.0, 400, 200).is_none());
        assert!(map_click_to_point(-1.0, 10.0, 100.0, 100.0, 400, 200).is_none());
        assert!(map_click_to_point(101.0, 10.0, 100.0, 100.0, 400, 200).is_none());
        assert!(map_click_to_point(10.0, 101.0, 100.0, 100.0, 400, 200).is_none());
    }

    #[test]
    fn formats_expected_json_payload() {
        let points = vec![
            CaptchaPoint {
                norm_x: 0.25,
                norm_y: 0.5,
                natural_x: 80,
                natural_y: 100,
            },
            CaptchaPoint {
                norm_x: 0.75,
                norm_y: 0.25,
                natural_x: 240,
                natural_y: 50,
            },
        ];
        let payload = format_captcha_payload(&points, 320, 200);
        let parsed: serde_json::Value = serde_json::from_str(&payload).unwrap();
        assert_eq!(parsed["width"], 320);
        assert_eq!(parsed["height"], 200);
        assert_eq!(
            parsed["coordinates"],
            serde_json::json!([[80, 100], [240, 50]])
        );
    }

    #[test]
    fn decodes_minimal_png() {
        // 1x1 opaque red PNG.
        const RED_PNG_B64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
        let decoded = decode_captcha_image(RED_PNG_B64).expect("decode valid png");
        assert_eq!((decoded.natural_width, decoded.natural_height), (1, 1));
        assert_eq!(decoded.bitmap.size(), (1, 1));
    }

    #[test]
    fn decodes_minimal_jpeg() {
        let mut img = image::RgbImage::new(2, 2);
        for pixel in img.pixels_mut() {
            *pixel = image::Rgb([220, 40, 40]);
        }
        let mut bytes = std::io::Cursor::new(Vec::new());
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut bytes, image::ImageFormat::Jpeg)
            .expect("encode jpeg");
        let b64 = base64::engine::general_purpose::STANDARD.encode(bytes.into_inner());

        let decoded = decode_captcha_image(&b64).expect("decode raw jpeg base64");
        assert_eq!((decoded.natural_width, decoded.natural_height), (2, 2));
        assert_eq!(decoded.bitmap.size(), (2, 2));

        let data_uri = format!("data:image/jpeg;base64,{b64}");
        let decoded_uri = decode_captcha_image(&data_uri).expect("decode jpeg data URI");
        assert_eq!(
            (decoded_uri.natural_width, decoded_uri.natural_height),
            (2, 2)
        );
        assert_eq!(decoded_uri.bitmap.size(), (2, 2));
    }

    #[test]
    fn fits_display_size_without_upscaling() {
        assert_eq!(fit_display_size(300, 150, 460.0, 300.0), (300.0, 150.0));
        assert_eq!(fit_display_size(920, 460, 460.0, 300.0), (460.0, 230.0));
    }
}
