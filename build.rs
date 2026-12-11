use std::{env, path::PathBuf, process::Command};

fn main() {
    let directory = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    for name in ["probe", "https"] {
        compile(&directory, name);
    }
    println!("cargo:rerun-if-changed=engine/wintun.c");
    let status = Command::new("i686-w64-mingw32-gcc")
        .args([
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Os",
            "-shared",
            "-Wl,--kill-at",
            "-o",
        ])
        .arg(directory.join("uu-linux-hybrid-wintun.dll"))
        .args(["engine/wintun.c", "-liphlpapi", "-lws2_32"])
        .status()
        .expect("i686-w64-mingw32-gcc is required");
    assert!(status.success(), "could not compile the x86 TUN adapter");
}

fn compile(directory: &std::path::Path, name: &str) {
    let source = format!("engine/{name}.c");
    println!("cargo:rerun-if-changed={source}");
    let status = Command::new("i686-w64-mingw32-gcc")
        .args(["-Wall", "-Wextra", "-Werror", "-Os", "-municode", "-o"])
        .arg(directory.join(format!("{name}.exe")))
        .arg(source)
        .status()
        .expect("i686-w64-mingw32-gcc is required");
    assert!(status.success(), "could not compile the x86 Windows loader");
}
