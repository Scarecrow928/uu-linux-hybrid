mod sni;
pub use sni::SniConfig;

use std::{cmp::Ordering, io};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

#[derive(Deserialize)]
pub(crate) struct ZoneReply {
    result: u16,
    gid: Option<String>,
    #[serde(rename = "array")]
    zones: Option<Vec<Zone>>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct Zone {
    zid: String,
    #[serde(default)]
    name: String,
    #[serde(default, rename(deserialize = "array"))]
    pub(crate) servers: Vec<ZoneServer>,
}

impl Zone {
    pub fn has_server(&self, sid: &str) -> bool {
        self.server_name(sid).is_some()
    }

    pub fn server_name(&self, sid: &str) -> Option<&str> {
        self.servers
            .iter()
            .find(|server| server.sid == sid)
            .map(|server| {
                if self.name.trim() == "智能匹配" || server.name.trim().is_empty() {
                    self.name.as_str()
                } else {
                    server.name.as_str()
                }
            })
    }

    pub fn automatic_server(&self) -> Option<&str> {
        self.servers
            .iter()
            .find(|server| self.name.trim() == "智能匹配" || server.name.trim() == "智能匹配")
            .map(|server| server.sid.as_str())
    }
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct ZoneServer {
    pub(crate) sid: String,
    #[serde(default)]
    name: String,
}

pub struct Profile {
    fields: Map<String, Value>,
    pub(crate) game_id: String,
    pub(crate) server_id: String,
    pub(crate) profile_id: u64,
}

#[derive(Clone, Serialize)]
pub struct Candidate {
    pub index: usize,
    pub id: Option<String>,
    pub name: Option<String>,
    location: Option<String>,
    pub mode: Option<String>,
    pub rtt: Option<u64>,
    pub online: Option<u64>,
    pub total: Option<u64>,
}

impl Candidate {
    fn from_node(index: usize, node: &Value) -> Self {
        let label = |field| {
            node.get(field)
                .and_then(Value::as_str)
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
        };
        let number = |field| node.get(field).and_then(Value::as_u64);
        Self {
            index,
            id: label("id"),
            name: label("name"),
            location: label("location"),
            mode: label("type"),
            rtt: number("rtt").filter(|value| *value > 0),
            online: number("online"),
            total: number("total").filter(|value| *value > 0 && *value <= u32::MAX.into()),
        }
    }

    fn compare_rank(&self, other: &Self) -> Ordering {
        self.rtt
            .is_none()
            .cmp(&other.rtt.is_none())
            .then_with(|| self.rtt.cmp(&other.rtt))
            .then_with(
                || match (self.online.zip(self.total), other.online.zip(other.total)) {
                    (Some((online, total)), Some((other_online, other_total))) => {
                        (u128::from(online) * u128::from(other_total))
                            .cmp(&(u128::from(other_online) * u128::from(total)))
                    }
                    (left, right) => left.is_none().cmp(&right.is_none()),
                },
            )
            .then_with(|| self.index.cmp(&other.index))
    }

    pub fn engine(&self) -> Option<Engine> {
        self.mode
            .as_deref()
            .and_then(node_mode)
            .and_then(Engine::from_node_mode)
    }
}

pub struct HttpsRules {
    pub cdn: Map<String, Value>,
    pub configs: Vec<Value>,
    mode: String,
}

impl HttpsRules {
    pub fn from_game(game: &Value) -> Option<Self> {
        if game.get("cdn_acc_disable").and_then(Value::as_i64) == Some(1) {
            return None;
        }

        let mut cdn = Map::new();
        for entry in game.get("cdn_config")?.as_array()? {
            if let Some(id) = entry.get("id").and_then(Value::as_str) {
                cdn.insert(id.to_owned(), entry.clone());
            }
        }

        let configs: Vec<Value> = game
            .get("cdn_https_config_list")?
            .as_array()?
            .iter()
            .filter_map(Value::as_str)
            .filter_map(|record| serde_json::from_str(record).ok())
            .filter(Value::is_object)
            .collect();
        let mode = configs
            .last()?
            .get("mode")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        (!cdn.is_empty()).then_some(Self { cdn, configs, mode })
    }

    pub fn supports(&self, engine: Engine) -> bool {
        let expected = match engine {
            Engine::LocalProxy => "process",
            Engine::Tun2Proxy => "tun2proxy",
        };
        self.mode.is_empty() || self.mode == expected
    }
}

#[derive(Serialize)]
pub struct ProfileSummary {
    pub node_count: usize,
    pub node_modes: Vec<String>,
    pub candidate_engines: Vec<&'static str>,
    pub game_rules: bool,
    pub cdn_rules: bool,
    pub cdn_modes: Vec<&'static str>,
    pub domain_rules: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub route_domains: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cdn_fields: Vec<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub domain_fields: Vec<&'static str>,
}

impl Profile {
    // Only the final game profile, never launch reminders or kill lists.
    pub fn routing_targets(&self, app: Option<u32>) -> uu_linux_hybrid_hostd::protocol::Targets {
        use uu_linux_hybrid_hostd::protocol::{MAX_NAMES, Targets, exact_name};
        let game = self.fields.get("game").unwrap_or(&Value::Null);
        let raw = game["proc_name"].as_str().unwrap_or_default();
        let mut result = Targets {
            app,
            manual: app.is_some() || !raw.trim().is_empty(),
            ..Targets::default()
        };
        // Do not guess the semantics of additional identity requirements.
        if [
            "publisher",
            "fuzzy_publisher",
            "fuzzy_proc_name",
            "overlap_proc_name",
        ]
        .iter()
        .any(|&key| match &game[key] {
            Value::Null | Value::Bool(false) => false,
            Value::String(text) => !text.trim().is_empty(),
            Value::Array(items) => !items.is_empty(),
            _ => true,
        }) {
            return result;
        }
        let whitelist = match &game["proc_name_whitelist"] {
            Value::Null => None,
            Value::String(s) if s.trim().is_empty() => None,
            Value::String(s) => Some(
                s.split(';')
                    .map(str::trim)
                    .collect::<std::collections::BTreeSet<_>>(),
            ),
            _ => return result,
        };
        for name in raw.split(';').map(str::trim) {
            if exact_name(name)
                && whitelist.as_ref().is_none_or(|w| w.contains(name))
                && !result.names.iter().any(|n| n.eq_ignore_ascii_case(name))
            {
                result.names.push(name.to_owned());
                if result.names.len() == MAX_NAMES {
                    break;
                }
            }
        }
        result
    }

    pub fn matching_domain_fields(&self, host: &str) -> Vec<(String, bool)> {
        fn matches_host(text: &str, host: &str) -> Option<bool> {
            let text = text.replace(r"\.", ".").to_ascii_lowercase();
            text.contains(host).then(|| {
                text.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '.' && ch != '-')
                    .any(|name| name.trim_start_matches('-').trim_end_matches('.') == host)
            })
        }

        fn contains(value: &Value, host: &str) -> Option<bool> {
            match value {
                Value::String(value) => matches_host(value, host),
                Value::Array(items) => items.iter().filter_map(|item| contains(item, host)).max(),
                Value::Object(fields) => fields
                    .iter()
                    .flat_map(|(key, item)| [matches_host(key, host), contains(item, host)])
                    .flatten()
                    .max(),
                _ => None,
            }
        }
        let host = host.to_ascii_lowercase();
        let selected = [
            "hosts_hijack",
            "resolve_domains",
            "optional_disable_update_hosts",
            "local_tcp_sni_hosts",
            "tun2proxy_sni_host2",
            "cdn_sni_host2",
            "cdn_https_config",
            "game",
        ];
        let mut result = Vec::new();
        for key in selected {
            if let Some(fields) = self
                .fields
                .get(key)
                .and_then(Value::as_object)
                .filter(|_| key == "game")
            {
                for (field, value) in fields {
                    if field.len() <= 64
                        && field
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                        && let Some(exact) = contains(value, &host)
                    {
                        result.push((format!("{key}.{field}"), exact));
                    }
                }
            } else if let Some(exact) = self
                .fields
                .get(key)
                .and_then(|value| contains(value, &host))
            {
                result.push((key.to_owned(), exact));
            }
        }
        result
    }

    pub(crate) fn acceleration_token(&self) -> Option<&str> {
        self.fields
            .get("acc_token")
            .and_then(Value::as_str)
            .filter(|token| !token.is_empty())
    }

    pub fn ranked_routes(&self) -> Vec<Candidate> {
        let mut nodes = self.ranked_candidates();
        nodes.retain(|node| self.has_route_node(node.index));
        nodes
    }

    pub fn selectable_nodes(&self, route_available: bool) -> Vec<Candidate> {
        if route_available {
            self.ranked_routes()
        } else {
            Vec::new()
        }
    }

    fn ranked_candidates(&self) -> Vec<Candidate> {
        let mut nodes: Vec<_> = self
            .nodes()
            .iter()
            .enumerate()
            .map(|(index, node)| Candidate::from_node(index, node))
            .collect();
        nodes.sort_unstable_by(Candidate::compare_rank);
        nodes
    }

    pub fn nodes(&self) -> &[Value] {
        self.fields
            .get("array")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }

    pub fn has_route_node(&self, index: usize) -> bool {
        crate::control::routing_node(self, index).is_ok()
    }

    pub(crate) fn node_id(&self, index: usize) -> Option<&str> {
        self.nodes()
            .get(index)?
            .get("id")?
            .as_str()
            .filter(|id| !id.is_empty())
    }

    fn domain_rules(&self, field: &str) -> impl Iterator<Item = &str> {
        self.fields
            .get(field)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
    }

    pub fn resolve_domain_rules(&self) -> impl Iterator<Item = &str> {
        self.domain_rules("resolve_domains")
    }

    pub(crate) fn route_resolve_hosts(&self) -> String {
        // 5256 joins the resolve_domains array with underscores before passing it to the DLL.
        self.resolve_domain_rules().collect::<Vec<_>>().join("_")
    }

    pub(crate) fn route_disable_update_hosts(&self) -> String {
        // The same delimiter is used for optional_disable_update_hosts at 0x8c372a.
        self.domain_rules("optional_disable_update_hosts")
            .collect::<Vec<_>>()
            .join("_")
    }

    pub fn route_transport_config(
        &self,
        mut config: crate::control::RouteTransportConfig,
    ) -> io::Result<crate::control::RouteTransportConfig> {
        // ParseSingleGameInfo reads game_extra_config before the node transport is selected.
        let extra = &self.fields.get("game").unwrap_or(&Value::Null)["game_extra_config"];
        let tls = &extra["tls_config"];
        let quic = &extra["quic_config"];
        let random = &extra["random_byte_config"];
        for (section, name, setting) in [
            (
                tls,
                "tun2proxy_mainlink_tls",
                &mut config.tun2proxy_mainlink_tls,
            ),
            (
                tls,
                "tun2proxy_tcpchannel_tls",
                &mut config.tun2proxy_tcpchannel_tls,
            ),
            (
                quic,
                "tun2proxy_mainlink_quic",
                &mut config.tun2proxy_mainlink_quic,
            ),
            (
                quic,
                "tun2proxy_mainlink_quic_obfs",
                &mut config.tun2proxy_mainlink_quic_obfs,
            ),
            (
                quic,
                "tun2proxy_tcpchannel_quic",
                &mut config.tun2proxy_tcpchannel_quic,
            ),
            (
                quic,
                "tun2proxy_tcpchannel_quic_obfs",
                &mut config.tun2proxy_tcpchannel_quic_obfs,
            ),
            (
                random,
                "mainlink_first_packet_random_min_len",
                &mut config.mainlink_first_packet_random_min_len,
            ),
            (
                random,
                "mainlink_first_packet_random_max_len",
                &mut config.mainlink_first_packet_random_max_len,
            ),
            (
                random,
                "tcpchannel_first_packet_random_min_len",
                &mut config.tcpchannel_first_packet_random_min_len,
            ),
            (
                random,
                "tcpchannel_first_packet_random_max_len",
                &mut config.tcpchannel_first_packet_random_max_len,
            ),
        ] {
            let value = &section[name];
            if !value.is_null() {
                let value = value
                    .as_i64()
                    .and_then(|value| i32::try_from(value).ok())
                    .or_else(|| value.as_bool().map(i32::from))
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("游戏下发的传输字段 {name} 无效"),
                        )
                    })?;
                // Negative QUIC values inherit the directory settings.
                if value >= 0
                    || !matches!(
                        name,
                        "tun2proxy_mainlink_quic"
                            | "tun2proxy_mainlink_quic_obfs"
                            | "tun2proxy_tcpchannel_quic"
                            | "tun2proxy_tcpchannel_quic_obfs"
                    )
                {
                    *setting = Some(value);
                }
            }
        }
        Ok(config)
    }

    pub fn route_new_udp_enabled(&self, transport: crate::control::RouteTransportConfig) -> bool {
        // 5256 reads game.flags at 0x8bb17f and checks the directory's disable list.
        !transport.new_udp_disabled
            && self
                .fields
                .get("game")
                .and_then(|game| game.get("flags"))
                .and_then(Value::as_array)
                .is_some_and(|flags| {
                    flags
                        .iter()
                        .any(|flag| flag.as_i64() == Some(crate::control::NEW_UDP_FEATURE))
                })
    }

    #[cfg(test)]
    pub(crate) fn process_rules(&self) -> io::Result<[String; 5]> {
        let invalid = || io::Error::new(io::ErrorKind::Unsupported, "进程规则缺失或格式暂不支持");
        let game = self
            .fields
            .get("game")
            .and_then(Value::as_object)
            .ok_or_else(invalid)?;
        let field = |name: &str| match game.get(name) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(value))
                if value.len() <= crate::control::MAX_ROUTE_RULE_BYTES
                    && value.is_ascii()
                    && !value.contains('\0') =>
            {
                Ok(value.clone())
            }
            _ => Err(invalid()),
        };
        let names = field("proc_name")?;
        if names.trim().is_empty() || !field("overlap_proc_name")?.is_empty() {
            return Err(invalid());
        }
        Ok([
            names,
            field("fuzzy_proc_name")?,
            field("publisher")?,
            field("fuzzy_publisher")?,
            field("proc_name_whitelist")?,
        ])
    }

    pub(crate) fn route_node_login(
        &self,
        transport: crate::control::RouteTransportConfig,
    ) -> io::Result<crate::control::RouteNodeLogin> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "加速应答缺少节点登录所需的游戏或区服字段",
            )
        };
        let game = self
            .fields
            .get("game")
            .and_then(Value::as_object)
            .ok_or_else(invalid)?;
        let zone = self
            .fields
            .get("zone")
            .and_then(Value::as_object)
            .ok_or_else(invalid)?;
        let server = self
            .fields
            .get("server")
            .and_then(Value::as_object)
            .ok_or_else(invalid)?;
        let get = |section: &Map<String, Value>, field| {
            section
                .get(field)
                .and_then(Value::as_str)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .ok_or_else(invalid)
        };
        // 5256 applies the localized display and subtitle together (0x8b96d9).
        let localized_name = game
            .get("names")
            .and_then(|names| names.get(crate::control::CLIENT_LANGUAGE))
            .filter(|names| names.get("sub").is_some_and(|sub| !sub.is_null()))
            .and_then(|names| names.get("display"))
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty());
        Ok(crate::control::RouteNodeLogin {
            game_name: match localized_name {
                Some(name) => name.to_owned(),
                None => get(game, "name")?,
            },
            zone_id: get(zone, "zid")?,
            zone_name: get(zone, "name")?,
            server_id: get(server, "sid")?,
            server_name: get(server, "name")?,
            new_udp: self.route_new_udp_enabled(transport),
            // 5256 reads game.p2p at 0x8bb646 and tests its integer value against 1.
            p2p: game.get("p2p").is_some_and(|value| {
                value.as_bool() == Some(true)
                    || value
                        .as_f64()
                        .is_some_and(|value| (1.0..2.0).contains(&value))
            }),
            max_udp_connections: game
                .get("max_udp_connections")
                .and_then(Value::as_i64)
                .and_then(|n| i32::try_from(n).ok())
                .unwrap_or_default(),
            udp_over_tcp: game
                .get("udp_over_tcp")
                .and_then(Value::as_i64)
                .is_some_and(|v| v != 0),
        })
    }

    pub fn tun_dns_mask(&self) -> Option<u8> {
        let value = self.fields.get("game")?.get("tun_dns_cheat")?.as_i64()?;
        i32::try_from(value).ok().map(|value| (value & 0x0f) as u8)
    }

    pub(crate) fn from_reply(
        fields: serde_json::Map<String, serde_json::Value>,
        gid: &str,
        sid: &str,
        profile_id: u64,
    ) -> io::Result<Self> {
        let result = fields
            .get("result")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "加速应答缺少结果代码"))?;
        if result != 200 {
            return Err(io::Error::other(format!("网易加速配置查询返回 {result}")));
        }
        for (key, expected) in [("gid", gid), ("sid", sid)] {
            if let Some(value) = fields.get(key).and_then(serde_json::Value::as_str)
                && !value.is_empty()
                && value != expected
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "加速应答与指定的游戏或区服不匹配",
                ));
            }
        }
        Ok(Self {
            fields,
            game_id: gid.to_owned(),
            server_id: sid.to_owned(),
            profile_id,
        })
    }

    pub fn summary(&self) -> ProfileSummary {
        let nodes = self
            .fields
            .get("array")
            .and_then(serde_json::Value::as_array);
        let mut node_modes = Vec::new();
        let mut candidate_engines = Vec::new();
        for node in nodes.into_iter().flatten() {
            let Some(mode) = node.get("type") else {
                continue;
            };
            let name = match mode
                .as_str()
                .and_then(|name| Some((name, node_mode(name)?)))
            {
                Some((name, mode)) => {
                    if let Some(engine) = Engine::from_node_mode(mode)
                        && !candidate_engines.contains(&engine.module_name())
                    {
                        candidate_engines.push(engine.module_name());
                    }
                    name.to_owned()
                }
                None => mode
                    .as_u64()
                    .filter(|value| u8::try_from(*value).is_ok())
                    .map_or_else(|| "未知类型".into(), |value| value.to_string()),
            };
            if !node_modes.contains(&name) {
                node_modes.push(name);
            }
        }
        let game = self.fields.get("game");
        let has_field = |field: Option<&Value>| {
            field.is_some_and(|value| match value {
                serde_json::Value::Null => false,
                serde_json::Value::Array(value) => !value.is_empty(),
                serde_json::Value::Object(value) => !value.is_empty(),
                serde_json::Value::String(value) => !value.is_empty(),
                _ => true,
            })
        };
        let has = |key| has_field(self.fields.get(key));
        let has_game = |key| has_field(game.and_then(|game| game.get(key)));
        let https = game.and_then(HttpsRules::from_game);
        let cdn_modes = [
            (Engine::LocalProxy, "process"),
            (Engine::Tun2Proxy, "tun2proxy"),
        ]
        .into_iter()
        .filter_map(|(engine, name)| {
            https
                .as_ref()
                .is_some_and(|rules| rules.supports(engine))
                .then_some(name)
        })
        .collect();
        let domain_fields: Vec<_> = [
            "hosts_hijack",
            "resolve_domains",
            "local_tcp_sni_hosts",
            "tun2proxy_sni_host2",
            "cdn_sni_host2",
        ]
        .into_iter()
        .filter(|&key| has(key))
        .collect();
        let rules = self.route_sni_hosts();
        let mut route_domains: Vec<_> = rules
            .split('_')
            .filter_map(|rule| rule.split_whitespace().next())
            .filter(|pattern| pattern.len() <= 160 && pattern.contains('.'))
            .filter(|pattern| {
                pattern.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b".-+!^$~*?[]()+|\\:".contains(&byte)
                })
            })
            .collect();
        route_domains.sort_by_key(|rule| !rule.starts_with('!'));
        route_domains.truncate(160);
        let route_domains = route_domains.into_iter().map(str::to_owned).collect();
        let mut cdn_fields = Vec::new();
        if has("cdn_https_config") {
            cdn_fields.push("cdn_https_config");
        }
        cdn_fields.extend(
            ["cdn_config", "cdn_id_config", "cdn_https_config_list"]
                .into_iter()
                .filter(|&key| has_game(key)),
        );
        ProfileSummary {
            node_count: nodes.map_or(0, Vec::len),
            node_modes,
            candidate_engines,
            game_rules: has("game"),
            cdn_rules: has("cdn_https_config")
                || ["cdn_config", "cdn_id_config", "cdn_https_config_list"]
                    .into_iter()
                    .any(has_game),
            cdn_modes,
            domain_rules: !domain_fields.is_empty(),
            route_domains,
            domain_fields,
            cdn_fields,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn game_targets_use_exact_names_and_preserve_domain_only_profiles() {
        let hints = |game: Value| {
            let fields = serde_json::json!({"result":200,"game":game,"proc_name":"extra.exe"});
            Profile::from_reply(fields.as_object().unwrap().clone(), "game", "zone", 1)
                .unwrap()
                .routing_targets(None)
        };
        let targets = hints(
            serde_json::json!({"proc_name":" Alpha.exe;ALPHA.exe;javaw.exe;f*.exe;app;../test.exe;"}),
        );
        assert_eq!(targets.names, ["Alpha.exe", "app"]);
        assert!(targets.manual);
        let mut web = hints(serde_json::json!({"killlist":[{"proc_name":"other.exe"}]}));
        web.add_hints(["Example Store"].into_iter());
        assert!(!web.enabled() && web.hints.is_empty());
        assert_eq!(
            hints(
                serde_json::json!({"proc_name":"a.exe;b.exe","proc_name_whitelist":"b.exe;c.exe"})
            )
            .names,
            ["b.exe"]
        );
        let mut restricted =
            hints(serde_json::json!({"proc_name":"Moon Racer.exe","publisher":"vendor"}));
        restricted.add_hints(["Moon Racer"].into_iter());
        assert!(restricted.names.is_empty() && restricted.manual);
        assert_eq!(restricted.hints, ["Moon Racer"]);
        let java = hints(serde_json::json!({"proc_name":"java.exe;javaw.exe"}));
        assert!(java.names.is_empty() && java.manual);
    }

    #[test]
    fn node_login_falls_back_when_localized_name_is_incomplete() {
        let fields = serde_json::json!({
            "result": 200,
            "game": {
                "name": "Base Game",
                "names": {
                    "en": {"display": "Incomplete English Name", "sub": null},
                    "cn": {"display": "Name In Another Language", "sub": "Subtitle"},
                },
            },
            "zone": {"zid": "test-zone", "name": "Test Zone"},
            "server": {"sid": "test-server", "name": "Test Server"},
        });
        let profile = Profile::from_reply(
            fields.as_object().unwrap().clone(),
            "test-game",
            "test-server",
            0,
        )
        .unwrap();
        assert_eq!(
            profile
                .route_node_login(Default::default())
                .unwrap()
                .game_name,
            "Base Game"
        );
    }

    #[test]
    fn newer_udp_requires_the_game_flag_and_respects_the_directory_disable_list() {
        let directory = |disabled: &str| {
            serde_json::from_value(serde_json::json!({"disable": disabled})).unwrap()
        };
        for (flags, disabled, expected) in [
            (vec![], "", false),
            (vec![1016], "5;10160;8", true),
            (vec![1016], "5; 1016; 8", false),
        ] {
            let fields = serde_json::json!({
                "result": 200,
                "game": {"name": "Test Game", "flags": flags},
                "zone": {"zid": "test-zone", "name": "Test Zone"},
                "server": {"sid": "test-server", "name": "Test Server"},
            });
            let profile = Profile::from_reply(
                fields.as_object().unwrap().clone(),
                "test-game",
                "test-server",
                0,
            )
            .unwrap();
            assert_eq!(
                profile
                    .route_node_login(directory(disabled))
                    .unwrap()
                    .new_udp,
                expected
            );
        }
    }

    #[test]
    fn ranks_by_latency_then_load_and_keeps_the_original_index() {
        let fields = serde_json::json!({
            "result": 200,
            "array": [
                {"type": "proxy", "id": "p", "ip": "192.0.2.3", "port": 443, "rtt": 50, "online": 40, "total": 100},
                {"type": "tun2proxy", "id": "a", "ip": "192.0.2.1", "port": 443, "rtt": 50, "online": 12, "total": 100},
                {"type": "socks5", "id": "s", "ip": "192.0.2.4", "port": 443, "rtt": 49, "online": 90, "total": 100},
                {"type": "proxy", "rtt": 50, "online": 0, "total": 0},
                {"type": "openvpn_tcp", "id": "u", "ip": "192.0.2.5", "port": 443, "rtt": 40, "online": 0, "total": 100},
                {"type": "proxy", "rtt": -1, "online": 0, "total": 100},
                {"type": "tun2proxy", "ip": "192.0.2.2", "port": 443, "rtt": 100}
            ]
        })
        .as_object()
        .unwrap()
        .clone();
        let profile = Profile::from_reply(fields, "game", "zone", 0).unwrap();
        assert!(profile.selectable_nodes(false).is_empty());
        let routes = profile.selectable_nodes(true);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].index, 1);
        assert_eq!(routes[0].id.as_deref(), Some("a"));
        let nodes = profile.ranked_candidates();
        assert_eq!(
            nodes.iter().map(|node| node.index).collect::<Vec<_>>(),
            [4, 2, 1, 0, 3, 6, 5]
        );
        assert_eq!(nodes[0].engine(), None);
        assert_eq!(nodes[1].engine(), Some(Engine::LocalProxy));
        assert_eq!(nodes[2].engine(), Some(Engine::Tun2Proxy));
    }

    #[test]
    fn distinguishes_download_urls_from_subdomains_in_the_route_rules() {
        let fields = serde_json::json!({
            "result": 200,
            "resolve_domains": ["launcher.store.example"],
            "game": { "download_url": "https://store.example/download" },
        });
        let profile =
            Profile::from_reply(fields.as_object().unwrap().clone(), "game", "zone", 0).unwrap();
        assert_eq!(
            profile.matching_domain_fields("store.example"),
            [
                ("resolve_domains".into(), false),
                ("game.download_url".into(), true)
            ]
        );
    }
}

// The 5256 parser passes each node's type string to this conversion at
// 0x8c780b. Mode 7 (rproxy) is handled separately from data-plane candidates.
fn node_mode(name: &str) -> Option<u32> {
    Some(match name {
        "pptp" => 0,
        "l2tp" => 1,
        "openvpn_udp" => 2,
        "openvpn_tcp" => 3,
        "socks5" => 4,
        "proxy" => 5,
        "rproxy" => 7,
        "tun2proxy" => 8,
        "tproxy" => 9,
        "lanproxy" => 10,
        _ => return None,
    })
}

impl ZoneReply {
    pub(crate) fn for_game(self, gid: &str) -> io::Result<Vec<Zone>> {
        if self.result != 200 {
            return Err(io::Error::other(format!(
                "网易区服查询返回 {}",
                self.result
            )));
        }
        if self.gid.as_deref() != Some(gid) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "区服应答的游戏标识不匹配",
            ));
        }
        let zones = self
            .zones
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "区服应答缺少列表"))?;
        if zones.iter().any(|zone| {
            zone.zid.is_empty() || zone.servers.iter().any(|server| server.sid.is_empty())
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "区服应答缺少可用的区服标识",
            ));
        }
        Ok(zones)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Engine {
    LocalProxy,
    Tun2Proxy,
}

impl Engine {
    /// Selected node mode in the successful DoAfterVPNCallback branch at
    /// 0x88eb50–0x88f87b in 5256. The node selection itself happens earlier.
    pub fn from_5256_callback(vpn_type: u32, status: u32, node_mode: u32) -> Option<Self> {
        if vpn_type == 4 && status == 0 {
            Self::from_node_mode(node_mode)
        } else {
            None
        }
    }

    fn from_node_mode(node_mode: u32) -> Option<Self> {
        match node_mode {
            4 | 5 => Some(Self::LocalProxy),
            8 => Some(Self::Tun2Proxy),
            _ => None,
        }
    }

    pub const fn dll(self) -> &'static str {
        match self {
            Self::LocalProxy => "local_proxy.dll",
            Self::Tun2Proxy => "tun2proxy.dll",
        }
    }

    pub const fn module_name(self) -> &'static str {
        match self {
            Self::LocalProxy => "local_proxy",
            Self::Tun2Proxy => "tun2proxy",
        }
    }
}
