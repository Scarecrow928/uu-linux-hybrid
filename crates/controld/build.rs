use std::{env, path::PathBuf, process::Command};

fn main() {
    build_info();
    let directory = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    build_web(&directory);
    println!("cargo:rerun-if-changed=../../engine/pcap_compat.c");
    assert!(
        Command::new("cc")
            .args([
                "-Wall",
                "-Wextra",
                "-Werror",
                "-Os",
                "-shared",
                "-fPIC",
                "../../engine/pcap_compat.c",
                "-ldl",
                "-o"
            ])
            .arg(directory.join("libuu-pcap.so"))
            .status()
            .expect("cc is required")
            .success()
    );
    for name in ["compat", "https", "capture"] {
        compile(&directory, name);
    }
    println!("cargo:rerun-if-changed=../../engine/wintun.c");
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
        .args(["../../engine/wintun.c", "-liphlpapi", "-lws2_32"])
        .status()
        .expect("i686-w64-mingw32-gcc is required");
    assert!(status.success(), "could not compile the x86 TUN adapter");
}

fn build_web(directory: &std::path::Path) {
    println!("cargo:rerun-if-env-changed=UU_WEB_DIST");
    let output = directory.join("web");
    if let Some(prebuilt) = env::var_os("UU_WEB_DIST") {
        let prebuilt = PathBuf::from("../..").join(prebuilt);
        println!("cargo:rerun-if-changed={}", prebuilt.display());
        std::fs::create_dir_all(output.join("assets")).expect("create embedded asset directory");
        for name in ["index.html", "assets/app.js", "assets/app.css", "icon.png"] {
            std::fs::copy(prebuilt.join(name), output.join(name))
                .expect("copy the prebuilt Vite assets");
        }
        return;
    }
    for source in [
        "../../web/src",
        "../../web/public",
        "../../web/index.html",
        "../../web/vite.config.ts",
        "../../web/package.json",
        "../../web/package-lock.json",
    ] {
        println!("cargo:rerun-if-changed={source}");
    }
    let status = Command::new("npm")
        .current_dir("../../web")
        .args(["run", "build", "--", "--outDir"])
        .arg(output)
        .status()
        .expect("Node.js and npm are required to build the Web UI");
    assert!(
        status.success(),
        "build Web UI (install dependencies with npm --prefix web ci)"
    );
}

fn compile(directory: &std::path::Path, name: &str) {
    let source = format!("../../engine/{name}.c");
    println!("cargo:rerun-if-changed={source}");
    let mut compiler = Command::new("i686-w64-mingw32-gcc");
    if name == "compat" {
        for file in ["compat.h", "route.c", "process.c", "process_config.h"] {
            println!("cargo:rerun-if-changed=../../engine/{file}");
        }
        compiler.args(["../../engine/route.c", "../../engine/process.c"]);
    }
    let status = compiler
        .args(["-Wall", "-Wextra", "-Werror", "-Os", "-municode", "-o"])
        .arg(directory.join(format!("{name}.exe")))
        .arg(source)
        .arg("-lws2_32")
        .status()
        .expect("i686-w64-mingw32-gcc is required");
    assert!(status.success(), "could not compile the x86 Windows loader");
}

fn build_info() {
    use std::time::{SystemTime, UNIX_EPOCH};

    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-env-changed=UU_BUILD_COMMIT");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    let timestamp = env::var("SOURCE_DATE_EPOCH")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
        });
    println!("cargo:rustc-env=UU_BUILD_TIMESTAMP={timestamp}");
    println!(
        "cargo:rustc-env=UU_BUILD_TARGET={}",
        env::var("TARGET").unwrap()
    );

    let commit = env::var("UU_BUILD_COMMIT").ok().or_else(|| {
        let git = |args: &[&str]| {
            let output = Command::new("git").args(args).output().ok()?;
            output
                .status
                .success()
                .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        };
        if !std::path::Path::new("../../.git").exists() {
            return None;
        }
        for name in ["HEAD", "packed-refs"]
            .into_iter()
            .map(String::from)
            .chain(git(&["symbolic-ref", "-q", "HEAD"]))
        {
            if let Some(path) = git(&["rev-parse", "--git-path", &name])
                && std::path::Path::new(&path).exists()
            {
                println!("cargo:rerun-if-changed={path}");
            }
        }
        git(&["rev-parse", "--verify", "HEAD"])
    });
    if let Some(hash) =
        commit.filter(|s| matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        println!("cargo:rustc-env=UU_VERIFIED_COMMIT={hash}");
    }
}
