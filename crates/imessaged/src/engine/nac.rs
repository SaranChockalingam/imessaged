//! Apple's `IMDAppleServices` binary, which the validation-data emulator
//! (vendor/open-absinthe) runs. It is Apple's file, so it is not in this
//! repository or the Docker image: the daemon downloads it once into the data
//! directory and checks its hash.

use std::path::{Path, PathBuf};

use sha1::{Digest, Sha1};

pub const BINARY_SHA1: &str = "e1181ccad82e6629d52c6a006645ad87ee59bd13";
pub const DEFAULT_URL: &str = "https://github.com/JJTech0130/nacserver/raw/main/IMDAppleServices";
/// The emulator reads its binary from the path in this variable.
pub const PATH_ENV: &str = "OPEN_ABSINTHE_BINARY";

pub fn binary_path(data_dir: &Path) -> PathBuf {
    data_dir.join("nac").join("IMDAppleServices")
}

fn sha1_hex(bytes: &[u8]) -> String {
    Sha1::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn is_present(path: &Path) -> bool {
    std::fs::read(path).map(|b| sha1_hex(&b) == BINARY_SHA1).unwrap_or(false)
}

/// Make sure the binary is on disk and intact, downloading it if not.
pub async fn ensure(path: &Path, url: &str) -> Result<(), String> {
    let p = path.to_path_buf();
    if tokio::task::spawn_blocking(move || is_present(&p)).await.unwrap_or(false) {
        return Ok(());
    }
    log::info!("downloading Apple's IMDAppleServices from {url}");
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|e| format!("could not set up the download: {e}"))?;
    let response = client.get(url).send().await.and_then(|r| r.error_for_status()).map_err(|e| format!("downloading IMDAppleServices failed: {e}"))?;
    let bytes = response.bytes().await.map_err(|e| format!("downloading IMDAppleServices failed: {e}"))?;
    let got = sha1_hex(&bytes);
    if got != BINARY_SHA1 {
        return Err(format!("the IMDAppleServices at {url} has sha1 {got}, expected {BINARY_SHA1}; not using it"));
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    }
    let tmp = path.with_extension("part");
    std::fs::write(&tmp, &bytes).and_then(|_| std::fs::rename(&tmp, path)).map_err(|e| format!("writing {}: {e}", path.display()))?;
    log::info!("IMDAppleServices saved to {}", path.display());
    Ok(())
}
