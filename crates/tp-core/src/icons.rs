use std::collections::HashMap;
use std::path::Path;

#[cfg(windows)]
use std::mem::size_of;
#[cfg(windows)]
use windows::core::PCWSTR;
#[cfg(windows)]
use windows::Win32::Graphics::Gdi::{
    DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, DIB_RGB_COLORS, HBITMAP, HDC, HGDIOBJ,
};
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
#[cfg(windows)]
use windows::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
#[cfg(windows)]
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, HICON, ICONINFO};

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(windows)]
struct IconGuard(HICON);
#[cfg(windows)]
impl Drop for IconGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = DestroyIcon(self.0);
            }
        }
    }
}

#[cfg(windows)]
struct BitmapGuard(HBITMAP);
#[cfg(windows)]
impl Drop for BitmapGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = DeleteObject(HGDIOBJ(self.0.0));
            }
        }
    }
}

#[cfg(windows)]
struct DcGuard(HDC);
#[cfg(windows)]
impl Drop for DcGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = ReleaseDC(None, self.0);
            }
        }
    }
}

/// Extracts the 32x32 application icon from a Windows `.exe` as a `data:image/bmp;base64,...` URL.
#[cfg(windows)]
pub fn extract_exe_icon_data_url(exe_path: &str) -> Option<String> {
    if exe_path.is_empty() || exe_path.starts_with("system://") || !Path::new(exe_path).is_file() {
        return None;
    }

    let wpath = to_wide(exe_path);
    let mut shfi = SHFILEINFOW::default();
    let res = unsafe {
        SHGetFileInfoW(
            PCWSTR(wpath.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&mut shfi),
            size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    if res == 0 || shfi.hIcon.is_invalid() {
        return None;
    }
    let _icon_guard = IconGuard(shfi.hIcon);

    let mut icon_info = ICONINFO::default();
    if unsafe { GetIconInfo(shfi.hIcon, &mut icon_info) }.is_err() {
        return None;
    }
    let _color_guard = BitmapGuard(icon_info.hbmColor);
    let _mask_guard = BitmapGuard(icon_info.hbmMask);

    if icon_info.hbmColor.is_invalid() {
        return None;
    }

    let mut bm = BITMAP::default();
    let got = unsafe {
        GetObjectW(
            HGDIOBJ(icon_info.hbmColor.0),
            size_of::<BITMAP>() as i32,
            Some(&mut bm as *mut BITMAP as *mut _),
        )
    };
    if got == 0 || bm.bmWidth <= 0 || bm.bmHeight <= 0 {
        return None;
    }

    let width = bm.bmWidth;
    let height = bm.bmHeight.abs();
    let pixel_bytes_len = (width as usize) * (height as usize) * 4;
    let mut pixels = vec![0u8; pixel_bytes_len];

    let mut bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            biHeight: height, // bottom-up DIB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            biSizeImage: pixel_bytes_len as u32,
            ..Default::default()
        },
        ..Default::default()
    };

    let hdc = unsafe { GetDC(None) };
    if hdc.is_invalid() {
        return None;
    }
    let _dc_guard = DcGuard(hdc);

    let lines = unsafe {
        GetDIBits(
            hdc,
            icon_info.hbmColor,
            0,
            height as u32,
            Some(pixels.as_mut_ptr() as *mut _),
            &mut bmi,
            DIB_RGB_COLORS,
        )
    };
    if lines == 0 {
        return None;
    }

    // If all alpha bytes are 0 (legacy non-alpha icon), make non-black pixels opaque.
    let has_alpha = pixels.chunks_exact(4).any(|px| px[3] != 0);
    if !has_alpha {
        for px in pixels.chunks_exact_mut(4) {
            if px[0] != 0 || px[1] != 0 || px[2] != 0 {
                px[3] = 255;
            }
        }
    }

    // Build 14-byte BITMAPFILEHEADER + 40-byte BITMAPINFOHEADER + 32-bit BGRA pixels.
    let file_size = (14 + 40 + pixels.len()) as u32;
    let mut bmp = Vec::with_capacity(file_size as usize);
    bmp.extend_from_slice(b"BM");
    bmp.extend_from_slice(&file_size.to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&0u16.to_le_bytes());
    bmp.extend_from_slice(&54u32.to_le_bytes()); // pixel data offset

    bmp.extend_from_slice(&40u32.to_le_bytes()); // biSize
    bmp.extend_from_slice(&width.to_le_bytes());
    bmp.extend_from_slice(&height.to_le_bytes());
    bmp.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    bmp.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    bmp.extend_from_slice(&BI_RGB.0.to_le_bytes());
    bmp.extend_from_slice(&(pixels.len() as u32).to_le_bytes());
    bmp.extend_from_slice(&0i32.to_le_bytes());
    bmp.extend_from_slice(&0i32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes());
    bmp.extend_from_slice(&pixels);

    Some(format!("data:image/bmp;base64,{}", encode_base64(&bmp)))
}

/// Extracts the 32x32 icon from a macOS `.app` bundle's `.icns` via `sips` as a PNG data URL.
#[cfg(not(windows))]
pub fn extract_exe_icon_data_url(exe_path: &str) -> Option<String> {
    let mut cur = Path::new(exe_path);
    let mut app_root = None;
    while let Some(p) = cur.parent() {
        if cur.extension().is_some_and(|e| e == "app") {
            app_root = Some(cur.to_path_buf());
            break;
        }
        cur = p;
    }
    let app_dir = app_root?;
    let res_dir = app_dir.join("Contents").join("Resources");
    let icns = std::fs::read_dir(&res_dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("icns")))?;
    let tmp_png = std::env::temp_dir().join(format!(
        "tp_icon_{}.png",
        icns.file_stem()?.to_string_lossy().replace(' ', "_")
    ));
    let out = std::process::Command::new("sips")
        .args(["-s", "format", "png", "-z", "32", "32"])
        .arg(&icns)
        .arg("--out")
        .arg(&tmp_png)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let bytes = std::fs::read(&tmp_png).ok()?;
    let _ = std::fs::remove_file(&tmp_png);
    Some(format!("data:image/png;base64,{}", encode_base64(&bytes)))
}

/// In-memory cache for extracted `.exe` icons keyed by normalized path.
#[derive(Debug, Default)]
pub struct IconCache {
    cache: HashMap<String, Option<String>>,
}

impl IconCache {
    pub fn get_or_extract(&mut self, norm_path: &str, raw_path: &str) -> Option<String> {
        if let Some(cached) = self.cache.get(norm_path) {
            return cached.clone();
        }
        let extracted = extract_exe_icon_data_url(raw_path);
        self.cache.insert(norm_path.to_string(), extracted.clone());
        extracted
    }
}
