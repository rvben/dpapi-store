//! The test helper: the fake bridge (invoked with the bridge's PowerShell
//! arguments), `hold-lock <home> <binding hex>`, on Unix
//! `selftest <command>` (the real-WSL driver's in-distro steps), or on
//! Windows `write-loop <root> <binding hex>`.

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = match args.get(1).map(String::as_str) {
        Some("hold-lock") => dpapi_store::test_support::hold_lock_main(&args[2..]),
        #[cfg(unix)]
        Some("selftest") => dpapi_store::test_support::selftest_main(&args[2..]),
        #[cfg(windows)]
        Some("write-loop") => dpapi_store::test_support::write_loop_main(&args[2..]),
        _ => bridge(),
    };
    std::process::exit(code);
}

#[cfg(unix)]
fn bridge() -> i32 {
    dpapi_store::test_support::fake_bridge_main()
}

#[cfg(not(unix))]
fn bridge() -> i32 {
    eprintln!("the fake bridge runs only on Unix");
    2
}
