//! Re-embed the migrations when a file under `migrations/` changes (the
//! `sqlx::migrate!` macro reads them at compile time).

fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
