//! Emit a signed capability advertisement for this host.
//!
//! Usage: emit_advertisement <out_path> [passphrase]
//!
//! The keystore is created fresh in memory for this run (the
//! passphrase defaults to a labelled demo value); the advertisement
//! file records the signer's public key, so any consumer can verify
//! it standalone. For production use, inject a persistent keystore
//! via `organelle_with_signer` / `write_advertisement` instead.

use ref_device_discovery::write_advertisement;
use ref_keystore::{KeyRole, Keystore};

fn main() {
    let mut args = std::env::args().skip(1);
    let out = args
        .next()
        .expect("usage: emit_advertisement <out_path> [passphrase]");
    let passphrase = args
        .next()
        .unwrap_or_else(|| "mitochondria-prep-demo-passphrase".to_string());
    let ks = Keystore::create(&passphrase).expect("keystore create");
    let signed = write_advertisement(std::path::Path::new(&out), &ks, KeyRole::Personal)
        .expect("write advertisement");
    println!("wrote {out}");
    println!(
        "signer pubkey: {}",
        signed["signature"]["pubkey_hex"].as_str().unwrap()
    );
    println!("devices: {}", signed["devices"]);
    println!("accelerators: {}", signed["accelerators"]);
}
