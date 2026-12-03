use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    // Debug builds stay "asInvoker" so `cargo run` works from a normal terminal and
    // the application can explain why it is read-only. Release builds ask for
    // elevation at launch: nothing useful can be done without it.
    let manifest = if std::env::var("PROFILE").as_deref() == Ok("release") {
        "rust-firewall.manifest"
    } else {
        "rust-firewall-dev.manifest"
    };
    println!("cargo:rerun-if-changed={manifest}");

    // Build scripts run from the package root; rc.exe wants a plain absolute path.
    let manifest_path = std::env::current_dir()
        .expect("build script has a working directory")
        .join(manifest);
    let escaped_manifest = manifest_path.to_string_lossy().replace('\\', "\\\\");

    let out_dir = std::env::var_os("OUT_DIR").expect("Cargo sets OUT_DIR");
    let ico_path = Path::new(&out_dir).join("app.ico");
    std::fs::write(&ico_path, build_shield_ico()).expect("write app.ico");
    let escaped_ico = ico_path.to_string_lossy().replace('\\', "\\\\");

    let resource_script = Path::new(&out_dir).join("manifest.rc");
    std::fs::write(
        &resource_script,
        format!(
            "#define RT_MANIFEST 24\n1 RT_MANIFEST \"{escaped_manifest}\"\n1 ICON \"{escaped_ico}\"\n"
        ),
    )
    .expect("write manifest.rc");

    embed_resource::compile(&resource_script, embed_resource::NONE)
        .manifest_required()
        .unwrap();
}

/// Builds a 32x32 32-bit BGRA Windows `.ico` file depicting a blue/green shield.
fn build_shield_ico() -> Vec<u8> {
    const W: usize = 32;
    const H: usize = 32;

    // 1. DIB pixel data (bottom-up BGRA) + 1-bpp AND mask (all 0 since alpha is used).
    let mut dib = Vec::with_capacity(40 + W * H * 4 + (W / 8) * H);
    // BITMAPINFOHEADER (40 bytes)
    dib.extend_from_slice(&40u32.to_le_bytes()); // biSize
    dib.extend_from_slice(&(W as i32).to_le_bytes()); // biWidth
    dib.extend_from_slice(&((H * 2) as i32).to_le_bytes()); // biHeight (doubled for ICO XOR+AND)
    dib.extend_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib.extend_from_slice(&32u16.to_le_bytes()); // biBitCount
    dib.extend_from_slice(&0u32.to_le_bytes()); // biCompression (BI_RGB)
    dib.extend_from_slice(&((W * H * 4) as u32).to_le_bytes()); // biSizeImage
    dib.extend_from_slice(&[0u8; 16]); // pels/colors

    for row in (0..H).rev() {
        let y = row as f32 / H as f32;
        for col in 0..W {
            let x = (col as f32 / W as f32) * 2.0 - 1.0;
            let half_w = if y < 0.55 {
                0.78
            } else {
                0.78 * (1.0 - (y - 0.55) / 0.45).max(0.0)
            };
            let inside = (0.08..=0.94).contains(&y) && x.abs() <= half_w;
            let border = inside && (y < 0.14 || x.abs() > half_w - 0.10);
            let bgra: [u8; 4] = if border {
                [255, 255, 255, 255]
            } else if inside {
                [100, 190, 45, 255] // green shield in BGRA
            } else {
                [0, 0, 0, 0]
            };
            dib.extend_from_slice(&bgra);
        }
    }
    // AND mask (32x32 / 8 = 128 bytes of zeros)
    dib.extend_from_slice(&[0u8; (W / 8) * H]);

    // 2. ICONDIR (6 bytes) + ICONDIRENTRY (16 bytes) + DIB
    let mut ico = Vec::with_capacity(6 + 16 + dib.len());
    ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // type = ICO
    ico.extend_from_slice(&1u16.to_le_bytes()); // count = 1

    ico.push(W as u8); // bWidth
    ico.push(H as u8); // bHeight
    ico.push(0); // bColorCount
    ico.push(0); // bReserved
    ico.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
    ico.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
    ico.extend_from_slice(&(dib.len() as u32).to_le_bytes()); // dwBytesInRes
    ico.extend_from_slice(&22u32.to_le_bytes()); // dwImageOffset (6 + 16)

    ico.extend_from_slice(&dib);
    ico
}
