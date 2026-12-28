use std::io;

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    match (args.next().as_deref(), args.next(), args.next()) {
        (Some("listen"), Some(uid), None) => uu_linux_hybrid_hostd::listen(
            uid.parse().map_err(|_| io::Error::other("需要数字 UID"))?,
        ),
        (Some("--version"), None, None) => {
            println!("uu-linux-hybrid-hostd {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        (Some("serve"), None, None) => uu_linux_hybrid_hostd::helper(false),
        (Some("cleanup"), None, None) => uu_linux_hybrid_hostd::cleanup_service(),
        _ => Err(io::Error::other(
            "用法：uu-linux-hybrid-hostd listen UID | serve | cleanup",
        )),
    }
}
