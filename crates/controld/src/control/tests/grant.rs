use std::io::{self, Write};

use super::NodeKind;
use super::{GameControl, MAX_ROUTE_RULE_BYTES, NodeControl, PendingNodeConnection, RouteGrant};
use crate::acceleration::Profile;

/// Keep the refreshed game rules, ACL and authenticated connection together.
/// A process grant cannot be submitted to the TUN worker.
pub struct ProcessGrant {
    node: RouteGrant,
    rules: [String; 5],
    pub(super) control: NodeControl,
}

impl GameControl {
    pub(super) fn authorize_process(
        &mut self,
        profile: &Profile,
        index: usize,
    ) -> io::Result<Option<ProcessGrant>> {
        self.with_selected_node(
            profile,
            index,
            NodeKind::Process,
            |control, profile, index| {
                if !valid_game_id(&profile.game_id) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "进程节点游戏标识无效",
                    ));
                }
                let rules = profile.process_rules()?;
                let mut node =
                    control.node_grant(profile, index, &profile.game_id, NodeKind::Process)?;
                let pending = control
                    .configure_node_login(
                        &mut node,
                        profile,
                        index,
                        |grant, _| Ok(((grant.node, grant.port).into(), None)),
                        |(endpoint, pending)| {
                            *pending = Some(PendingNodeConnection::connect_endpoint(*endpoint)?);
                            Ok(())
                        },
                    )?
                    .1
                    .ok_or_else(|| io::Error::other("未建立进程节点控制连接"))?;
                let login = node.node_login.as_ref().ok_or(io::ErrorKind::InvalidData)?;
                if login.new_udp || login.udp_over_tcp || node.acl_rules.trim().is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "进程测试要求有效 ACL 和已支持的 UDP 模式",
                    ));
                }
                let control = pending.login_for(&mut node, NodeKind::Process)?;
                Ok(ProcessGrant {
                    node,
                    rules,
                    control,
                })
            },
        )
    }
}

fn valid_game_id(id: &str) -> bool {
    id.len() == 24 && id.bytes().all(|c| c.is_ascii_hexdigit())
}

impl ProcessGrant {
    /// Only the isolated Wine worker receives these fields, on a private pipe.
    pub(super) fn write_config(&self, output: &mut impl Write) -> io::Result<()> {
        let node = &self.node;
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "进程节点配置无效");
        let session = node.node_session.as_ref().ok_or_else(invalid)?;
        if [&node.username, &node.password]
            .iter()
            .any(|v| v.is_empty() || v.contains([':', '\0']) || v.len() > 2048)
            || session.xor_key.is_empty()
            || session.xor_key.len() > 2048
            || session.xor_key.contains('\0')
        {
            return Err(invalid());
        }
        let info = format!(
            "newbe:{}.{}:x:{}:{}:{}",
            node.node, node.port, node.username, node.password, session.id
        );
        write_fields(
            output,
            node.netask_port,
            [
                &info,
                &session.xor_key,
                &node.game,
                &self.rules[0],
                &self.rules[1],
                &self.rules[2],
                &self.rules[3],
                &self.rules[4],
                &node.acl_rules,
            ],
        )
    }
}

fn write_fields(output: &mut impl Write, netask: u16, fields: [&str; 9]) -> io::Result<()> {
    if fields
        .iter()
        .any(|v| v.len() > MAX_ROUTE_RULE_BYTES || v.contains('\0'))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    output.write_all(&netask.to_le_bytes())?;
    for field in fields {
        output.write_all(&(field.len() as u16).to_le_bytes())?;
        output.write_all(field.as_bytes())?;
    }
    Ok(())
}
