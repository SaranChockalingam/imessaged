//! The hardware key: one Mac's identity, as `scripts/mac-hardware-key.js`
//! prints it (base64 of a small JSON object).

use base64::Engine as _;
use rustpush::macos::{HardwareConfig, MacOSConfig};
use serde::Deserialize;

/// IDS protocol version presented at registration.
const PROTOCOL_VERSION: u32 = 1660;

#[derive(Deserialize)]
struct KeyFile {
    v: u32,
    product_name: String,
    io_mac_address: String,
    platform_serial_number: String,
    platform_uuid: String,
    root_disk_uuid: String,
    board_id: String,
    os_build_num: String,
    platform_serial_number_enc: String,
    platform_uuid_enc: String,
    root_disk_uuid_enc: String,
    rom: String,
    rom_enc: String,
    mlb: String,
    mlb_enc: String,
    version: String,
    icloud_ua: String,
    aoskit_version: String,
    #[serde(default)]
    udid: Option<String>,
}

fn b64(name: &str, value: &str) -> Result<Vec<u8>, String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .map_err(|_| format!("the hardware key's {name} is not valid base64"))?;
    if bytes.is_empty() {
        return Err(format!("the hardware key has no {name}"));
    }
    Ok(bytes)
}

fn text(name: &str, value: &str) -> Result<String, String> {
    let v = value.trim();
    if v.is_empty() {
        return Err(format!("the hardware key has no {name}"));
    }
    Ok(v.to_string())
}

/// Parse a hardware key into the configuration rustpush registers with.
pub fn parse(key: &str) -> Result<MacOSConfig, String> {
    let compact: String = key.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return Err("the hardware key is empty".into());
    }
    let json = base64::engine::general_purpose::STANDARD
        .decode(&compact)
        .map_err(|_| "that is not a hardware key (it should be the single line mac-hardware-key.js prints)".to_string())?;
    let k: KeyFile = serde_json::from_slice(&json).map_err(|e| format!("that is not a hardware key ({e})"))?;
    if k.v != 1 {
        return Err(format!("this hardware key is version {}, which this imessaged does not understand", k.v));
    }
    let mac: [u8; 6] = b64("io_mac_address", &k.io_mac_address)?
        .try_into()
        .map_err(|_| "the hardware key's io_mac_address is not six bytes".to_string())?;
    let platform_uuid = text("platform_uuid", &k.platform_uuid)?;
    Ok(MacOSConfig {
        inner: HardwareConfig {
            product_name: text("product_name", &k.product_name)?,
            io_mac_address: mac,
            platform_serial_number: text("platform_serial_number", &k.platform_serial_number)?,
            platform_uuid: platform_uuid.clone(),
            root_disk_uuid: text("root_disk_uuid", &k.root_disk_uuid)?,
            board_id: text("board_id", &k.board_id)?,
            os_build_num: text("os_build_num", &k.os_build_num)?,
            platform_serial_number_enc: b64("platform_serial_number_enc", &k.platform_serial_number_enc)?,
            platform_uuid_enc: b64("platform_uuid_enc", &k.platform_uuid_enc)?,
            root_disk_uuid_enc: b64("root_disk_uuid_enc", &k.root_disk_uuid_enc)?,
            rom: b64("rom", &k.rom)?,
            rom_enc: b64("rom_enc", &k.rom_enc)?,
            mlb: text("mlb", &k.mlb)?,
            mlb_enc: b64("mlb_enc", &k.mlb_enc)?,
        },
        version: text("version", &k.version)?,
        protocol_version: PROTOCOL_VERSION,
        device_id: platform_uuid.to_uppercase(),
        icloud_ua: text("icloud_ua", &k.icloud_ua)?,
        aoskit_version: text("aoskit_version", &k.aoskit_version)?,
        udid: Some(k.udid.filter(|u| !u.trim().is_empty()).unwrap_or(platform_uuid)),
    })
}

#[cfg(test)]
fn sample_key() -> String {
    let e = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let json = serde_json::json!({
        "v": 1,
        "product_name": "Macmini7,1",
        "io_mac_address": e(&[1, 2, 3, 4, 5, 6]),
        "platform_serial_number": "C00000000000",
        "platform_uuid": "11111111-2222-3333-4444-555555555555",
        "root_disk_uuid": "66666666-7777-8888-9999-AAAAAAAAAAAA",
        "board_id": "Mac-35C5E08120C7EEAF",
        "os_build_num": "22G513",
        "platform_serial_number_enc": e(&[7; 17]),
        "platform_uuid_enc": e(&[8; 17]),
        "root_disk_uuid_enc": e(&[9; 17]),
        "rom": e(&[1; 6]),
        "rom_enc": e(&[2; 17]),
        "mlb": "C00000000000000000",
        "mlb_enc": e(&[3; 17]),
        "version": "13.6.4",
        "icloud_ua": "com.apple.iCloudHelper/282 CFNetwork/1408.0.4 Darwin/22.5.0",
        "aoskit_version": "com.apple.AOSKit/282 (com.apple.accountsd/113)",
    });
    e(json.to_string().as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_key() {
        let key = sample_key();
        // A key pasted with line breaks still parses.
        let wrapped = format!("{}\n{}\n", &key[..40], &key[40..]);
        let cfg = parse(&wrapped).unwrap();
        assert_eq!(cfg.inner.product_name, "Macmini7,1");
        assert_eq!(cfg.inner.io_mac_address, [1, 2, 3, 4, 5, 6]);
        assert_eq!(cfg.device_id, "11111111-2222-3333-4444-555555555555");
        assert_eq!(cfg.udid.as_deref(), Some("11111111-2222-3333-4444-555555555555"));
        // It round-trips through the plist the daemon saves.
        let mut buf = Vec::new();
        plist::to_writer_xml(&mut buf, &cfg).unwrap();
        let back: MacOSConfig = plist::from_bytes(&buf).unwrap();
        assert_eq!(back.inner.mlb_enc, vec![3; 17]);
    }

    /// The error for a key that must not parse. (The config has no Debug
    /// impl, by design: it is a credential.)
    fn refusal(key: &str) -> String {
        match parse(key) {
            Ok(_) => panic!("a bad key was accepted"),
            Err(e) => e,
        }
    }

    #[test]
    fn rejects_bad_keys() {
        assert!(refusal("").contains("empty"));
        assert!(refusal("not base64 !!").contains("not a hardware key"));
        let e = |s: &str| base64::engine::general_purpose::STANDARD.encode(s.as_bytes());
        assert!(refusal(&e("{\"v\":1}")).contains("not a hardware key"));
        assert!(refusal(&sample_key_with("io_mac_address", "AQID")).contains("six bytes"));
        assert!(refusal(&sample_key_with("platform_serial_number", " ")).contains("platform_serial_number"));
        assert!(refusal(&sample_key_with("rom_enc", "")).contains("rom_enc"));
    }

    fn sample_key_with(field: &str, value: &str) -> String {
        let engine = base64::engine::general_purpose::STANDARD;
        let mut json: serde_json::Value = serde_json::from_slice(&engine.decode(sample_key()).unwrap()).unwrap();
        json[field] = serde_json::Value::String(value.into());
        engine.encode(json.to_string().as_bytes())
    }
}
