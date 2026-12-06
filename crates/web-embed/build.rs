//! Points the embed at `web/build`, or at a stub page when the UI is not built.

use std::env;
use std::fs;
use std::path::PathBuf;

const STUB_INDEX: &str = "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<title>AIO Ops (UI not built)</title></head>\
<body><p>The web UI was not built into this binary. Run `make web`, then rebuild.</p></body></html>\n";

fn main() {
    println!("cargo:rerun-if-changed=../../web/build");
    println!("cargo:rerun-if-env-changed=AIO_OPS_REQUIRE_UI");

    let manifest = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("set by cargo"));
    let built = manifest.join("../../web/build");
    let ui_dir = if built.join("index.html").is_file() {
        built.canonicalize().expect("web/build is readable")
    } else if env::var("AIO_OPS_REQUIRE_UI").as_deref() == Ok("1") {
        panic!("web/build missing: run `make web` first");
    } else {
        let stub = PathBuf::from(env::var("OUT_DIR").expect("set by cargo")).join("stub-ui");
        fs::create_dir_all(&stub).expect("create stub dir");
        fs::write(stub.join("index.html"), STUB_INDEX).expect("write stub index.html");
        stub
    };
    println!("cargo:rustc-env=AIO_OPS_UI_DIR={}", ui_dir.display());
}
