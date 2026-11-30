//! Scan commands, one module per scan type. The four types share their
//! commands through a `Kind` descriptor (`common`), with the extra endpoints
//! some types have in `extras` and APK uploads in `upload`.

pub mod apk_scan;
pub mod app_scan;
pub mod code_scan;
pub mod pentest;

mod common;
mod extras;
mod upload;
