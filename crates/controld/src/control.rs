mod route_node;
mod transport;

use std::{
    io,
    net::{IpAddr, Ipv4Addr},
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};

use serde::Deserialize;

use crate::acceleration::{Profile, SniConfig, Zone, ZoneReply};

pub use route_node::{NodeControl, NodeRejection, PendingNodeConnection, connect_node_control};
use transport::Session;
pub use transport::{check_hello, connect};

pub const REAL_NAME_REQUIRED: &str =
    "网易要求先完成 UU 账号实名认证（419）。请在网易官方 UU 客户端完成实名登记，再回来启动加速。";
pub const MAX_ROUTE_RULE_BYTES: usize = 32_768;
// Default language initialized by 5256 (0x9bd8ae).
pub(crate) const CLIENT_LANGUAGE: &str = "en";
// The 5256 node-selection dialog leaves the initiator empty from profile to node login.
const NODE_SELECTION_INITIATOR: &str = "";
pub(crate) const NEW_UDP_FEATURE: i64 = 1016;
static NEXT_PROFILE_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Deserialize)]
struct ServiceReply {
    result: u16,
}

struct DeviceIdentity {
    mac: String,
    machine: String,
}

impl DeviceIdentity {
    fn for_ip(ip: IpAddr) -> io::Result<Self> {
        #[derive(Deserialize)]
        struct Interface {
            ifname: String,
        }

        let prefix = format!("{ip}/{}", if ip.is_ipv4() { 32 } else { 128 });
        let output = Command::new("ip")
            .args(["-j", "address", "show", "to", &prefix])
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other("无法识别控制连接使用的网卡"));
        }
        let links: Vec<Interface> =
            serde_json::from_slice(&output.stdout).map_err(io::Error::other)?;
        let link = links
            .first()
            .ok_or_else(|| io::Error::other("没有找到控制连接使用的网卡"))?;
        let path = std::path::Path::new("/sys/class/net")
            .join(&link.ifname)
            .join("address");
        let address = std::fs::read_to_string(path)?;
        let mac = address.trim().replace(':', "-").to_ascii_uppercase();
        let machine_id = std::fs::read_to_string("/etc/machine-id")?;
        let digest =
            openssl::sha::sha256(format!("uu-linux-hybrid:{}", machine_id.trim()).as_bytes());
        let machine = digest[..16]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Self { mac, machine })
    }
}

impl Session {
    fn initialize_guest(&mut self) -> io::Result<(u16, DeviceIdentity)> {
        let device = DeviceIdentity::for_ip(self.local_addr()?.ip())?;
        let reply: ServiceReply = self.request(
            0x10001,
            serde_json::json!({
                "id": device.mac,
                "mac": device.mac,
                "machine": device.machine,
                "hostname": "uu-linux-hybrid",
                "lang": CLIENT_LANGUAGE,
                "os_bit": usize::BITS,
                "skip": true,
                "force": false,
                "check_version": true,
            }),
        )?;
        Ok((reply.result, device))
    }
}

#[derive(Debug)]
pub enum SmsError {
    InvalidPhone,
    Prepare(io::Error),
    GuestRejected(u16),
    Send(io::Error),
}

pub struct SmsChallenge {
    session: Session,
    phone: String,
    device: DeviceIdentity,
}

#[derive(Deserialize)]
pub struct SmsVerification {
    pub result: u16,
    pub token: Option<String>,
}

#[derive(Deserialize, serde::Serialize)]
pub struct AccountCredential {
    phone: String,
    token: String,
}

struct RestoreReply {
    result: u16,
    node_channel: Option<String>,
    membership: Option<Membership>,
    renewed: bool,
}

pub struct GameControl {
    session: Option<Session>,
    latest_profile_id: Option<u64>,
    node_channel: Option<String>,
    login_id: String,
    membership: Option<Membership>,
    directory_transport: Option<RouteTransportConfig>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Membership {
    Inactive,
    Trial,
    Advanced,
    Global,
}

impl Membership {
    fn from_vip(vip: i32) -> Option<Self> {
        // 5256 compares the login reply value at 0x81c81e–0x81c97a.
        match vip {
            -1 => Some(Self::Inactive),
            0 => Some(Self::Trial),
            1 => Some(Self::Advanced),
            2 => Some(Self::Global),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Default, Deserialize)]
pub struct RouteTransportConfig {
    pub tun2proxy_mainlink_tls: Option<i32>,
    pub tun2proxy_mainlink_quic: Option<i32>,
    pub tun2proxy_mainlink_quic_obfs: Option<i32>,
    pub tun2proxy_tcpchannel_tls: Option<i32>,
    pub tun2proxy_tcpchannel_quic: Option<i32>,
    pub tun2proxy_tcpchannel_quic_obfs: Option<i32>,
    pub mainlink_first_packet_random_min_len: Option<i32>,
    pub mainlink_first_packet_random_max_len: Option<i32>,
    pub tcpchannel_first_packet_random_min_len: Option<i32>,
    pub tcpchannel_first_packet_random_max_len: Option<i32>,
    #[serde(
        rename = "disable",
        default,
        deserialize_with = "deserialize_new_udp_disabled"
    )]
    pub(crate) new_udp_disabled: bool,
}

fn deserialize_new_udp_disabled<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<bool, D::Error> {
    let disabled = serde_json::Value::deserialize(deserializer)?;
    // 5256 reads config.disable as a semicolon-separated list of feature IDs (0x8b4d22).
    Ok(disabled.as_str().is_some_and(|disabled| {
        disabled
            .split(';')
            .any(|id| id.trim().parse::<i64>() == Ok(NEW_UDP_FEATURE))
    }))
}

impl RouteTransportConfig {
    fn require_plain_tcp(&self, node: &serde_json::Value) -> io::Result<()> {
        // 5256 also requires a nonzero node port to select main-link TLS
        // (0x86ebc0) or QUIC (0x85285e).
        let alternate_link = |setting, field| match setting {
            Some(0) => false,
            Some(1) => node.get(field).is_some_and(|port: &serde_json::Value| {
                !port.is_null() && port.as_u64() != Some(0)
            }),
            _ => true,
        };
        if alternate_link(self.tun2proxy_mainlink_tls, "tls_port")
            || alternate_link(self.tun2proxy_mainlink_quic, "quic_port")
            || self.tun2proxy_tcpchannel_tls != Some(0)
            || self
                .tun2proxy_tcpchannel_quic
                .is_some_and(|value| value > 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "节点当前未下发普通 TCP 传输配置",
            ));
        }
        for (min, max) in [
            (
                self.mainlink_first_packet_random_min_len,
                self.mainlink_first_packet_random_max_len,
            ),
            (
                self.tcpchannel_first_packet_random_min_len,
                self.tcpchannel_first_packet_random_max_len,
            ),
        ] {
            let (min, max) = (min.unwrap_or_default(), max.unwrap_or_default());
            if min < 0 || max < 0 || (max > 0 && min <= max) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "节点传输需要当前引擎尚未接入的首包随机字节配置",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Deserialize, serde::Serialize)]
pub struct RouteGrant {
    pub node: Ipv4Addr,
    pub port: u16,
    pub netask_port: u16,
    pub username: String,
    pub password: String,
    pub game: String,
    pub sni: SniConfig,
    #[serde(default)]
    pub resolve_hosts: String,
    #[serde(default)]
    pub disable_update_hosts: String,
    #[serde(default)]
    pub acl_rules: String,
    #[serde(default)]
    pub tun_dns_mask: Option<u8>,
    #[serde(default)]
    pub node_session: Option<RouteNodeSession>,
    #[serde(default)]
    pub node_login: Option<RouteNodeLogin>,
}

#[derive(Clone, Deserialize, serde::Serialize)]
pub struct RouteNodeLogin {
    pub game_name: String,
    pub zone_id: String,
    pub zone_name: String,
    pub server_id: String,
    pub server_name: String,
    #[serde(default)]
    pub p2p: bool,
    pub max_udp_connections: i32,
    pub udp_over_tcp: bool,
    #[serde(default)]
    pub new_udp: bool,
}

#[derive(Clone, Deserialize, serde::Serialize)]
pub struct RouteNodeSession {
    pub id: std::num::NonZeroU32,
    pub domain_hook: bool,
    pub udp_header_extension: u8,
    pub udp_over_tcp: bool,
    #[serde(default)]
    pub new_udp: bool,
    #[serde(default)]
    pub kcp: bool,
    #[serde(default)]
    pub pure_grp: bool,
    pub xor_key: String,
}

// A component can pass its DLL self-check without being a selectable transport.
// Only isolated tests can construct a process-node session.
#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    Route,
    #[cfg(test)]
    Process,
}

pub(crate) fn routing_node(profile: &Profile, index: usize) -> io::Result<(Ipv4Addr, u16, u16)> {
    node_endpoint(profile, index, NodeKind::Route)
}

fn node_endpoint(
    profile: &Profile,
    index: usize,
    mode: NodeKind,
) -> io::Result<(Ipv4Addr, u16, u16)> {
    let expected = match mode {
        #[cfg(test)]
        NodeKind::Process => "proxy",
        NodeKind::Route => "tun2proxy",
    };
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "响应缺少对应模式的有效节点授权");
    let node = profile.nodes().get(index).ok_or_else(invalid)?;
    if node.get("type").and_then(serde_json::Value::as_str) != Some(expected)
        || profile.node_id(index).is_none()
    {
        return Err(invalid());
    }
    let port = |field, default| {
        node.get(field)
            .map(|value| {
                value
                    .as_u64()
                    .and_then(|value| u16::try_from(value).ok())
                    .filter(|port| *port != 0)
            })
            .unwrap_or(default)
            .ok_or_else(invalid)
    };
    let address = node
        .get("ip")
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.parse::<Ipv4Addr>().ok())
        .filter(|node| !node.is_loopback() && !node.is_unspecified() && !node.is_multicast())
        .ok_or_else(invalid)?;
    // 5256 skips entries with no main port (0x8c7762). Only NetAsk
    // has an implicit port (0x8c7645).
    Ok((
        address,
        port("port", None)?,
        port("netask_port", Some(1081))?,
    ))
}

impl GameControl {
    pub fn build(&self) -> Option<i32> {
        self.session.as_ref().map(|session| session.build)
    }

    pub fn membership(&self) -> Option<Membership> {
        self.membership
    }

    pub fn authorize_route(
        &mut self,
        profile: &Profile,
        index: usize,
    ) -> io::Result<Option<RouteGrant>> {
        self.authorize_route_with(profile, index, |_, _| Ok(()), |_| Ok(()))
            .map(|result| result.map(|(grant, ())| grant))
    }

    pub fn authorize_route_with<T>(
        &mut self,
        profile: &Profile,
        index: usize,
        prepare_node: impl FnOnce(&RouteGrant, &Profile) -> io::Result<T>,
        connect_node: impl FnOnce(&mut T) -> io::Result<()>,
    ) -> io::Result<Option<(RouteGrant, T)>> {
        self.with_selected_node(
            profile,
            index,
            NodeKind::Route,
            |control, profile, index| {
                let mut grant = control.route_grant(profile, index, &profile.game_id)?;
                let pending = control.configure_node_login(
                    &mut grant,
                    profile,
                    index,
                    prepare_node,
                    connect_node,
                )?;
                Ok((grant, pending))
            },
        )
    }

    fn with_selected_node<T>(
        &mut self,
        profile: &Profile,
        index: usize,
        mode: NodeKind,
        authorize: impl FnOnce(&mut Self, &Profile, usize) -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        node_endpoint(profile, index, mode)?;
        let refreshed;
        let (profile, index) = if self.latest_profile_id == Some(profile.profile_id) {
            (profile, index)
        } else {
            let node_id = profile.node_id(index).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "游戏配置缺少所选节点的标识")
            })?;
            refreshed = self.profile(&profile.game_id, &profile.server_id)?;
            let mut matches = (0..refreshed.nodes().len()).filter(|&index| {
                refreshed.node_id(index) == Some(node_id)
                    && node_endpoint(&refreshed, index, mode).is_ok()
            });
            let Some(index) = matches.next() else {
                return Ok(None);
            };
            if matches.next().is_some() {
                return Ok(None);
            }
            (&refreshed, index)
        };

        authorize(self, profile, index).map(Some)
    }

    fn configure_node_login<T>(
        &mut self,
        grant: &mut RouteGrant,
        profile: &Profile,
        index: usize,
        prepare_node: impl FnOnce(&RouteGrant, &Profile) -> io::Result<T>,
        connect_node: impl FnOnce(&mut T) -> io::Result<()>,
    ) -> io::Result<T> {
        grant.password.clear();
        grant.acl_rules.clear();
        grant.node_login = None;
        grant.node_session = None;
        let transport = profile.route_transport_config(self.route_transport_config()?)?;
        let node = profile
            .nodes()
            .get(index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "游戏配置缺少所选节点"))?;
        transport.require_plain_tcp(node)?;
        let login = profile.route_node_login(transport)?;
        let (Some(node_id), Some(token)) = (profile.node_id(index), profile.acceleration_token())
        else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "游戏配置缺少 ACL 请求所需的节点标识或加速令牌",
            ));
        };
        #[derive(Deserialize)]
        struct AccessReply {
            result: u16,
            code: Option<String>,
        }
        // The normal Start button requests access before StartVPN (0x7989f7).
        // The successful response supplies the node password in `code` (0x8c674f).
        let access: AccessReply = self.request(
            0x10015,
            serde_json::json!({
                "gid": grant.game,
                "server_id": login.server_id,
                "acc_id": node_id,
                "acc_token": token,
                "pay_try": false,
                "lairt": false,
            }),
        )?;
        if access.result == 419 {
            // In 5256, 419 maps to the real-name registration dialog (0x79bd34).
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                REAL_NAME_REQUIRED,
            ));
        }
        if access.result != 200 {
            return Err(io::Error::other(format!(
                "网易拒绝所选节点的加速请求（{}）",
                access.result
            )));
        }
        let password = access.code.filter(|code| !code.is_empty()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "加速授权应答缺少节点密码")
        })?;
        // Mode 8 calls 0x8a24a0 before selecting either node connection branch.
        #[derive(Deserialize)]
        struct AclReply {
            result: u16,
            list: Option<serde_json::Value>,
        }
        let mut pending = prepare_node(grant, profile)?;
        let mut session = self
            .session
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "控制连接已关闭，请重试"))?;
        let reply: AclReply = session.request_after_send(
            0x10014,
            serde_json::json!({
                "gid": grant.game,
                "sid": login.server_id,
                "acc_id": node_id,
                "acc_token": token,
                "initiator": NODE_SELECTION_INITIATOR,
            }),
            || connect_node(&mut pending),
        )?;
        self.session = Some(session);
        if reply.result != 200 {
            return Err(io::Error::other(format!(
                "路由节点 ACL 请求返回 {}",
                reply.result
            )));
        }
        // 5256 uses an empty rule string when `list` is absent or a different JSON type.
        // Its UTF-8 to code-page 936 conversion preserves the ACL's ASCII address syntax.
        let rules = match reply.list {
            Some(serde_json::Value::String(rules)) => rules,
            _ => String::new(),
        };
        if rules.len() > MAX_ROUTE_RULE_BYTES || !rules.is_ascii() || rules.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "路由节点 ACL 字段无效",
            ));
        }
        grant.password = password;
        grant.acl_rules = rules;
        grant.node_login = Some(login);
        Ok(pending)
    }

    pub fn load_directory(&mut self, list_timestamp: &str) -> io::Result<bool> {
        if self.directory_transport.is_some() {
            return Ok(false);
        }
        #[derive(Deserialize)]
        struct Reply {
            result: u16,
            config: Option<RouteTransportConfig>,
        }
        // 5256 requests the directory during control-session setup and reuses its config.
        let reply: Reply = self.request(
            0x10003,
            serde_json::json!({
                "dummy": "dummy",
                "list_timestamp": list_timestamp,
                "launch_flag": true,
            }),
        )?;
        if reply.result != 200 {
            return Err(io::Error::other(format!(
                "网易目录应答返回 {}",
                reply.result
            )));
        }
        self.directory_transport = Some(reply.config.unwrap_or_default());
        Ok(true)
    }

    pub fn route_transport_config(&self) -> io::Result<RouteTransportConfig> {
        self.directory_transport.ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "当前会话尚未同步官方目录配置")
        })
    }

    pub fn route_grant(
        &self,
        profile: &Profile,
        index: usize,
        gid: &str,
    ) -> io::Result<RouteGrant> {
        self.node_grant(profile, index, gid, NodeKind::Route)
    }

    fn node_grant(
        &self,
        profile: &Profile,
        index: usize,
        gid: &str,
        mode: NodeKind,
    ) -> io::Result<RouteGrant> {
        let (node, port, netask_port) = node_endpoint(profile, index, mode)?;
        let channel = self.node_channel.as_deref().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "账号恢复应答缺少节点登录标识")
        })?;
        // The selected node receives its password only after the start request succeeds.
        Ok(RouteGrant {
            node,
            port,
            netask_port,
            username: format!("{channel}@{}", self.login_id),
            password: String::new(),
            game: gid.to_owned(),
            sni: match mode {
                NodeKind::Route => profile.route_sni(index)?,
                #[cfg(test)]
                NodeKind::Process => SniConfig::default(),
            },
            resolve_hosts: profile.route_resolve_hosts(),
            disable_update_hosts: profile.route_disable_update_hosts(),
            acl_rules: String::new(),
            tun_dns_mask: profile.tun_dns_mask(),
            node_session: None,
            node_login: None,
        })
    }

    pub fn fetch_zones(&mut self, gid: &str) -> io::Result<Vec<Zone>> {
        // 5256 requests the available servers by gid at 0x8b03f0.
        let reply: ZoneReply = self.request(0x10004, serde_json::json!({ "gid": gid }))?;
        reply.for_game(gid)
    }

    pub fn profile(&mut self, gid: &str, sid: &str) -> io::Result<Profile> {
        self.request_profile(gid, sid, &local_time_zone()?)
    }

    fn request_profile(&mut self, gid: &str, sid: &str, time_zone: &str) -> io::Result<Profile> {
        // 5256 replaces the current acceleration token when it processes a game
        // profile (0x8c26ea, 0x8c271c). Invalidate stale cached selections as soon
        // as a new query can reach the server.
        self.latest_profile_id = None;
        let reply = self.request(
            0x10005,
            serde_json::json!({
                // 5256 supplies gacc_user_id via 0x7958f8. This is the
                // saved login ID, also used as the suffix of the node username.
                "uid": self.login_id,
                "gid": gid,
                "sid": sid,
                "time_zone": time_zone,
                "initiator": NODE_SELECTION_INITIATOR,
            }),
        )?;
        let profile_id = NEXT_PROFILE_ID.fetch_add(1, Ordering::Relaxed);
        let profile = Profile::from_reply(reply, gid, sid, profile_id)?;
        self.latest_profile_id = Some(profile_id);
        Ok(profile)
    }

    pub fn connected(&self) -> bool {
        self.session.is_some()
    }

    pub fn is_usable(&self) -> bool {
        self.session.as_ref().is_some_and(Session::is_open)
    }

    fn request<T: serde::de::DeserializeOwned>(
        &mut self,
        command: i32,
        value: serde_json::Value,
    ) -> io::Result<T> {
        let mut session = self
            .session
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "控制连接已关闭，请重试"))?;
        let reply = session.request(command, value)?;
        self.session = Some(session);
        Ok(reply)
    }
}

fn local_time_zone() -> io::Result<String> {
    let output = Command::new("date").arg("+%z").output()?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "无法识别 Linux 本地时区");
    let zone = std::str::from_utf8(&output.stdout)
        .map_err(|_| invalid())?
        .trim();
    if !output.status.success()
        || zone.len() != 5
        || !matches!(zone.as_bytes()[0], b'+' | b'-')
        || !zone.as_bytes()[1..].iter().all(u8::is_ascii_digit)
    {
        return Err(invalid());
    }
    let hours = zone[..3].parse::<i32>().map_err(|_| invalid())?;
    Ok(hours.to_string())
}

impl AccountCredential {
    pub fn masked_phone(&self) -> Option<String> {
        valid_phone(&self.phone).then(|| format!("{}****{}", &self.phone[..3], &self.phone[7..]))
    }

    pub fn validate(&self) -> io::Result<()> {
        if !valid_phone(&self.phone) || self.token.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "保存的会话缺少账号凭证",
            ));
        }
        Ok(())
    }

    pub fn restore(&mut self, build: i32) -> io::Result<Result<(GameControl, bool), u16>> {
        self.validate()?;
        let mut session = Session::connect(build)?;
        let device = DeviceIdentity::for_ip(session.local_addr()?.ip())?;
        let reply = self.restore_on(&mut session, &device)?;
        if reply.result != 200 {
            return Ok(Err(reply.result));
        }
        Ok(Ok((
            GameControl {
                session: Some(session),
                latest_profile_id: None,
                node_channel: reply.node_channel,
                // The SMS success path stores the phone login ID (0x6e6432).
                // 5263 StartVPN combines that ID with the channel (0x8adcda).
                login_id: self.phone.clone(),
                membership: reply.membership,
                directory_transport: None,
            },
            reply.renewed,
        )))
    }

    fn restore_on(
        &mut self,
        session: &mut Session,
        device: &DeviceIdentity,
    ) -> io::Result<RestoreReply> {
        #[derive(Deserialize)]
        struct Reply {
            result: u16,
            uid: Option<String>,
            channel: Option<String>,
            token: Option<String>,
            vip: Option<i32>,
        }

        let reply: Reply = session.request(
            0x10001,
            serde_json::json!({
                "id": self.phone,
                "token": self.token,
                "mac": device.mac,
                "machine": device.machine,
                "hostname": "uu-linux-hybrid",
                "lang": CLIENT_LANGUAGE,
                "os_bit": usize::BITS,
                "force": false,
                "check_version": true,
            }),
        )?;
        let mut renewed = false;
        if reply.result == 200 {
            if reply.uid.as_deref().is_none_or(str::is_empty) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "恢复应答缺少账号标识",
                ));
            }
            if let Some(token) = reply
                .token
                .filter(|token| !token.is_empty() && token != &self.token)
            {
                self.token = token;
                renewed = true;
            }
        }
        Ok(RestoreReply {
            result: reply.result,
            // 5263 stores the account response's channel in settings slot 0
            // (0x925fa8 and 0x926ca1), which StartVPN reads for node login.
            node_channel: reply.channel.filter(|channel| !channel.is_empty()),
            membership: reply.vip.and_then(Membership::from_vip),
            renewed,
        })
    }
}

impl SmsChallenge {
    pub fn verify(&mut self, code: &str) -> io::Result<SmsVerification> {
        self.session.request(
            0x10012,
            serde_json::json!({
                "phone_uid": self.phone,
                "auth_code": code,
                "mac_uid": self.device.mac,
                "machine": self.device.machine,
                "hostname": "uu-linux-hybrid",
            }),
        )
    }

    pub fn into_account(self, token: String) -> AccountCredential {
        AccountCredential {
            phone: self.phone,
            token,
        }
    }
}

fn valid_phone(phone: &str) -> bool {
    phone.len() == 11 && phone.starts_with('1') && phone.bytes().all(|c| c.is_ascii_digit())
}

pub fn send_login_sms(phone: String, build: i32) -> Result<(u16, Option<SmsChallenge>), SmsError> {
    if !valid_phone(&phone) {
        return Err(SmsError::InvalidPhone);
    }
    let mut session = Session::connect(build).map_err(SmsError::Prepare)?;
    let (result, device) = session.initialize_guest().map_err(SmsError::Prepare)?;
    if result != 200 {
        return Err(SmsError::GuestRejected(result));
    }
    let reply: ServiceReply = session
        .request(0x10002, serde_json::json!({ "id": phone, "type": 0 }))
        .map_err(SmsError::Send)?;
    let challenge = (reply.result == 200).then_some(SmsChallenge {
        session,
        phone,
        device,
    });
    Ok((reply.result, challenge))
}

pub fn check_guest_login_session(build: i32) -> io::Result<u16> {
    Session::connect(build)?
        .initialize_guest()
        .map(|(result, _)| result)
}

/// Verify the legacy stream with the command-2 heartbeat. This diagnostic
/// carries no account data and tests interoperability, not peer authentication.
pub fn check_heartbeat(build: i32) -> io::Result<()> {
    let mut session = Session::connect(build)?;
    let elapsed = std::fs::read_to_string("/proc/uptime")?;
    let uptime = elapsed
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "系统运行时间不可用"))?;
    let initial_tick = (uptime * 1000.0) as u64 as u32;
    for timestamp in [initial_tick, initial_tick.wrapping_add(1)] {
        let reply: serde_json::Value =
            session.request(2, serde_json::json!({ "timestamp": timestamp }))?;
        if reply.get("timestamp").and_then(serde_json::Value::as_u64) != Some(u64::from(timestamp))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "心跳时间戳不匹配",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
