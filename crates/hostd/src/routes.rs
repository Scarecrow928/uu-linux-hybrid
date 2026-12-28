//! One network lease owns one nftables socket and one marked IPv4 exit.
use super::*;
use std::{ffi::CString, ptr::NonNull};

#[link(name = "libnftables.so.1", kind = "dylib", modifiers = "+verbatim")]
unsafe extern "C" {
    fn nft_ctx_new(flags: libc::c_uint) -> *mut libc::c_void;
    fn nft_ctx_free(ctx: *mut libc::c_void);
    fn nft_run_cmd_from_buffer(ctx: *mut libc::c_void, cmd: *const libc::c_char) -> libc::c_int;
}

struct Writer {
    ctx: NonNull<libc::c_void>,
    mapped: BTreeSet<Ipv4Addr>,
}

// The context owns a netlink socket. Only one thread uses it at a time,
// under the lease mutex, including when closing it during shutdown.
unsafe impl Send for Writer {}

impl Writer {
    fn new() -> io::Result<Self> {
        let ctx = NonNull::new(unsafe { nft_ctx_new(0) })
            .ok_or_else(|| io::Error::other("无法创建 nftables 上下文"))?;
        let writer = Self {
            ctx,
            mapped: BTreeSet::new(),
        };
        // libnftables can open an inheritable netlink fd. A hung counter
        // reader must not keep our filter alive after hostd has exited.
        if unsafe {
            libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(writer)
    }

    fn run(&mut self, config: &str) -> io::Result<()> {
        let cmd = CString::new(config)?;
        // The context and nul-terminated command live for this synchronous call.
        if unsafe { nft_run_cmd_from_buffer(self.ctx.as_ptr(), cmd.as_ptr()) } != 0 {
            return Err(io::Error::other(
                "无法更新宿主分流规则，请检查 nftables 和内核的 owner 支持",
            ));
        }
        Ok(())
    }

    fn add(&mut self, table: &str, addresses: &BTreeSet<Ipv4Addr>) -> io::Result<()> {
        let new: Vec<_> = addresses.difference(&self.mapped).copied().collect();
        if new.is_empty() {
            return Ok(());
        }
        if self.mapped.len() + new.len() > 4096
            || new.iter().any(|ip| ip.octets()[..3] == [198, 18, 0])
        {
            return Err(io::Error::other(
                "合成地址落在控制链路网段或超出地址数量上限",
            ));
        }
        let elements = new
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        self.run(&format!(
            "add element inet {table} mapped {{ {elements} }}\n"
        ))?;
        self.mapped.extend(new);
        Ok(())
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // No persist flag. Closing this socket also removes the table on SIGKILL.
        unsafe { nft_ctx_free(self.ctx.as_ptr()) };
    }
}

fn table(id: u32) -> u32 {
    3_000_000_000 + id % 1_000_000_000
}

fn mark(id: u32) -> u32 {
    0x55000000 | (id & 0xffffff)
}

// Match UID on the original socket in nft output. A second uidrange
// test during the marked FIB lookup can miss rerouted packets.
fn rule(action: &str, id: u32) -> io::Result<()> {
    ip(&[
        "rule",
        action,
        "pref",
        "16000",
        "fwmark",
        &mark(id).to_string(),
        "lookup",
        &table(id).to_string(),
        "protocol",
        "242",
    ])
}

fn rules() -> io::Result<Vec<serde_json::Value>> {
    let output = Command::new("/usr/sbin/ip")
        .args(["-j", "-N", "-4", "rule", "show"])
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other("无法读取 IPv4 策略路由"));
    }
    Ok(serde_json::from_slice(&output.stdout)?)
}

fn uses_table(rule: &serde_json::Value, id: u32) -> bool {
    let value = &rule["table"];
    value.as_u64() == Some(table(id).into())
        || value.as_str().and_then(|s| s.parse().ok()) == Some(table(id))
}

fn conflicts(rule: &serde_json::Value, id: u32) -> bool {
    let hex = |key: &str| {
        let s = rule[key].as_str()?.strip_prefix("0x")?;
        u32::from_str_radix(s, 16).ok()
    };
    uses_table(rule, id)
        || hex("fwmark").is_some_and(|other| mark(id) & hex("fwmask").unwrap_or(u32::MAX) == other)
}

pub(super) fn lease_id() -> io::Result<u32> {
    // Pick a fresh ID before recording the lease. A VPN may reserve an
    // entire range of marks. Check candidates against one snapshot.
    let rules = rules()?;
    let mut random = [0; 64];
    fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    random
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&bytes| u32::from_ne_bytes(bytes) & 0x7fff_ffff)
        .find(|&id| !rules.iter().any(|rule| conflicts(rule, id)))
        .ok_or_else(|| io::Error::other("无法分配空闲的网络标记和路由表"))
}

pub(super) fn cleanup(id: u32) -> io::Result<()> {
    if let Err(error) = rule("del", id)
        && rules()?.iter().any(|r| uses_table(r, id))
    {
        return Err(error);
    }
    Ok(())
}

pub(super) struct Routes {
    id: u32,
    uid: u32,
    pub firewall: String,
    writer: Arc<Mutex<Option<Writer>>>,
}

impl Routes {
    pub fn start(
        id: u32,
        link: &HostLink,
        uid: u32,
        bypass: u32,
        resolvers: Vec<IpAddr>,
    ) -> io::Result<(Self, dns::Proxy)> {
        let writer = Writer::new()?;
        // Mark-based rerouting preserves the original source IP. Accept the
        // asymmetric reply only on the lease's own veth.
        // Containers keep /proc/sys protected. Only the listener receives
        // the narrower IPv4 interface settings mount.
        let mounted = Path::new("/run/uu-linux-hybrid-netconf");
        let conf = if std::env::var_os("RUNTIME_DIRECTORY").as_deref()
            == Some(listener::STATE.as_ref())
            && mounted.try_exists()?
        {
            mounted
        } else {
            Path::new("/proc/sys/net/ipv4/conf")
        };
        fs::write(conf.join(&link.name).join("rp_filter"), "2")?;
        ip(&[
            "route",
            "add",
            "default",
            "via",
            PEER,
            "dev",
            &link.name,
            "table",
            &table(id).to_string(),
        ])?;
        rule("add", id)?;
        let routes = Self {
            id,
            uid,
            firewall: format!("uu_linux_hybrid_{id}"),
            writer: Arc::new(Mutex::new(Some(writer))),
        };
        let shared = routes.writer.clone();
        let name = routes.firewall.clone();
        let proxy = dns::Proxy::start(
            resolvers.clone(),
            bypass,
            Arc::new(move |addresses| {
                shared
                    .lock()
                    .unwrap()
                    .as_mut()
                    .ok_or(io::ErrorKind::Interrupted)?
                    .add(&name, addresses)
            }),
        )?;
        routes.apply(&routes.rules(bypass, proxy.port, &resolvers))?;
        Ok((routes, proxy))
    }

    pub fn apply(&self, config: &str) -> io::Result<()> {
        self.writer
            .lock()
            .unwrap()
            .as_mut()
            .ok_or(io::ErrorKind::Interrupted)?
            .run(config)
    }

    pub fn mapped(&self, address: Ipv4Addr) -> bool {
        self.writer
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|w| w.mapped.contains(&address))
    }

    pub fn flush_game_rules(&self) -> String {
        let table = &self.firewall;
        format!("flush chain inet {table} game\nflush chain inet {table} hits\n")
    }

    pub fn mark(&self) -> u32 {
        mark(self.id)
    }

    pub fn stop(&mut self) -> io::Result<()> {
        // DNS request threads may outlive the listener. Invalidate their
        // writer before removing the rule, even on early activation errors.
        let writer = self.writer.lock().unwrap().take();
        if let Some(writer) = writer {
            drop(writer);
            cleanup(self.id)?;
        }
        Ok(())
    }

    fn rules(&self, bypass: u32, port: u16, resolvers: &[IpAddr]) -> String {
        let table = &self.firewall;
        let uid = self.uid;
        let mark = self.mark();
        let zone = 1000 + self.id % 60_000;
        let mut config = format!(
            r#"create table inet {table} {{
 flags owner
 set mapped {{ type ipv4_addr; size 4096; }}
 chain hits {{}}
 chain game {{}}
 chain out {{
  type route hook output priority mangle; policy accept;
  meta skuid {uid} meta mark 0 jump select_exit
 }}
 chain select_exit {{
  ip daddr @mapped meta mark set {mark} return
  jump game
 }}
 chain zone {{
  type filter hook output priority raw; policy accept;
"#
        );
        // Give diverted DNS flows a separate conntrack zone. On removal even a browser
        // reusing an existing UDP socket falls back to its original resolver immediately.
        for resolver in resolvers {
            let family = if resolver.is_ipv4() { "ip" } else { "ip6" };
            writeln!(&mut config, "  meta skuid {uid} meta mark != {bypass} {family} daddr {resolver} udp dport 53 ct zone set {zone}").unwrap();
        }
        for address in ["127.0.0.1", "::1"] {
            let family = if address.contains(':') { "ip6" } else { "ip" };
            writeln!(
                &mut config,
                "  {family} saddr {address} udp sport {port} ct zone set {zone}"
            )
            .unwrap();
        }
        config
            .push_str(" }\n chain dns {\n  type nat hook output priority dstnat; policy accept;\n");
        for resolver in resolvers {
            let family = if resolver.is_ipv4() { "ip" } else { "ip6" };
            for protocol in ["udp", "tcp"] {
                writeln!(&mut config, "  meta skuid {uid} meta mark != {bypass} {family} daddr {resolver} {protocol} dport 53 redirect to :{port}").unwrap();
            }
        }
        config.push_str(" }\n}\n");
        config
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn policy_conflicts_include_masked_marks_and_numeric_tables() {
        let id = 0x123456;
        assert!(conflicts(&json!({"table":table(id)}), id));
        assert!(conflicts(&json!({"table":table(id).to_string()}), id));
        assert!(conflicts(&json!({"fwmark":"0x55123456"}), id));
        assert!(conflicts(
            &json!({"fwmark":"0x55000000","fwmask":"0xff000000"}),
            id
        ));
        assert!(!conflicts(&json!({"fwmark":"0x55123457"}), id));
        assert!(!conflicts(&json!({"table":"254"}), id));
        assert_ne!(mark(id), 0x544c_0000 | (id & 0xffff));
    }
}
