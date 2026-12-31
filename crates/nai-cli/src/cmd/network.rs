use crate::client::{percent_encode, NaiClient};
use crate::output::OutputCtx;
use anyhow::Result;
use clap::{Args, Subcommand};
use nai_protocol::{
    normalize_and_validate_networks, ExtraHostEntry, NetworkAttachmentSpec, VmNetworkInfo,
    VmNetworkPolicy, VmNetworkPolicyUpdate,
};

/// Shared network & AgentENV security policy flags flattened into `naiv run`, `naiv create`, and `naiv fork`.
#[derive(Args, Debug, Clone, Default)]
pub struct NetworkCliArgs {
    /// Network attachment (`default` or `none`; repeatable for custom networks in Milestone 2).
    #[arg(long = "network", help_heading = "Network & Security Options")]
    pub networks: Vec<String>,
    /// Allow outbound internet access (`true` by default; `false` blocks destinations not in `--allow-out`).
    #[arg(long = "allow-internet", help_heading = "Network & Security Options")]
    pub allow_internet: Option<bool>,
    /// Outbound allowlist entry: IPv4, CIDR, or domain pattern (e.g. `*.github.com`, `1.1.1.1/32`; repeatable).
    #[arg(long = "allow-out", help_heading = "Network & Security Options")]
    pub allow_out: Vec<String>,
    /// Outbound denylist entry: IPv4 or CIDR (e.g. `0.0.0.0/0`; repeatable).
    #[arg(long = "deny-out", help_heading = "Network & Security Options")]
    pub deny_out: Vec<String>,
    /// Allow unauthenticated Mode A proxy ingress (`true` by default; `false` requires `e2b-traffic-access-token`).
    #[arg(
        long = "allow-public-traffic",
        help_heading = "Network & Security Options"
    )]
    pub allow_public_traffic: Option<bool>,
    /// Allow guest traffic to `10.0.2.2` / `host.nai.internal` forwarded to host loopback (`false` by default).
    #[arg(
        long = "allow-host-access",
        help_heading = "Network & Security Options"
    )]
    pub allow_host_access: Option<bool>,
    /// Restrict host-loopback access to specific TCP/UDP port(s) when `--allow-host-access` is set (repeatable).
    #[arg(
        long = "allowed-host-port",
        help_heading = "Network & Security Options"
    )]
    pub allowed_host_ports: Vec<u16>,
    /// Add a custom static DNS mapping (`<hostname>:<ipv4|host-gateway>`, repeatable).
    #[arg(long = "add-host", help_heading = "Network & Security Options")]
    pub add_hosts: Vec<String>,
    /// Reject external DNS queries that do not match `--allow-out` domains (`false` by default).
    #[arg(long = "strict-dns", help_heading = "Network & Security Options")]
    pub strict_dns: Option<bool>,
}

impl NetworkCliArgs {
    pub fn build(&self) -> Result<(Vec<NetworkAttachmentSpec>, VmNetworkPolicy, bool)> {
        let mut attachments: Vec<NetworkAttachmentSpec> = self
            .networks
            .iter()
            .filter_map(|raw| {
                let trimmed = raw.trim();
                (!trimmed.is_empty()).then(|| NetworkAttachmentSpec {
                    network: trimmed.to_string(),
                    aliases: Vec::new(),
                    ipv4: None,
                })
            })
            .collect();
        let mut airgapped = false;
        normalize_and_validate_networks(&mut attachments, &mut airgapped)
            .map_err(|e| anyhow::anyhow!(e))?;

        let mut extra_hosts = Vec::with_capacity(self.add_hosts.len());
        for spec in &self.add_hosts {
            extra_hosts
                .push(ExtraHostEntry::parse_docker_spec(spec).map_err(|e| anyhow::anyhow!(e))?);
        }

        let policy = VmNetworkPolicy {
            allow_internet_access: self.allow_internet.unwrap_or(true),
            allow_out: self.allow_out.clone(),
            deny_out: self.deny_out.clone(),
            allow_public_traffic: self.allow_public_traffic.unwrap_or(true),
            allow_host_access: self.allow_host_access.unwrap_or(false),
            allowed_host_ports: self.allowed_host_ports.clone(),
            extra_hosts,
            strict_dns_filtering: self.strict_dns.unwrap_or(false),
        };
        Ok((attachments, policy, airgapped))
    }
}

#[derive(Subcommand, Debug)]
pub enum NetworkCmd {
    /// Inspect or live-update a VM's AgentENV-compatible egress/ingress network policy.
    Policy {
        #[command(subcommand)]
        sub: NetworkPolicyCmd,
    },
}

#[derive(Subcommand, Debug)]
pub enum NetworkPolicyCmd {
    /// Inspect a VM's current network policy, airgapped mode, traffic token, and live stats.
    Get {
        /// VM ID or name.
        vm: String,
    },
    /// Replace a VM's egress/ingress network policy (applies live without restarting the VM).
    Set {
        /// VM ID or name.
        vm: String,
        /// Base outbound internet access (`true` or `false`; defaults to `true` when omitted).
        #[arg(long = "allow-internet")]
        allow_internet: Option<bool>,
        /// Allowed IPv4/CIDR/domain patterns (repeatable; omit to clear).
        #[arg(long = "allow-out")]
        allow_out: Vec<String>,
        /// Denied IPv4/CIDR patterns (repeatable; omit to clear).
        #[arg(long = "deny-out")]
        deny_out: Vec<String>,
        /// Toggle public Mode A ingress (`true` or `false`; omit to keep current).
        #[arg(long = "allow-public-traffic")]
        allow_public_traffic: Option<bool>,
        /// Toggle host loopback gateway access (`true` or `false`; omit to keep current).
        #[arg(long = "allow-host-access")]
        allow_host_access: Option<bool>,
        /// Restrict host loopback access to specific port(s) (repeatable).
        #[arg(long = "allowed-host-port")]
        allowed_host_ports: Vec<u16>,
        /// Custom static DNS entries (`<hostname>:<ipv4|host-gateway>`, repeatable).
        #[arg(long = "add-host")]
        add_hosts: Vec<String>,
        /// Toggle strict DNS filtering (`true` or `false`; omit to keep current).
        #[arg(long = "strict-dns")]
        strict_dns: Option<bool>,
        /// Toggle airgapped (`--network none`) mode (`true` or `false`; omit to keep current).
        #[arg(long = "airgapped")]
        airgapped: Option<bool>,
        /// Immediately terminate active outbound TCP flows when applying the updated policy.
        #[arg(long = "terminate-existing")]
        terminate_existing: bool,
    },
}

pub async fn handle(client: &NaiClient, sub: NetworkCmd, out: OutputCtx) -> Result<()> {
    match sub {
        NetworkCmd::Policy { sub } => match sub {
            NetworkPolicyCmd::Get { vm } => {
                let url = format!("/v1/vms/{}/network", percent_encode(&vm));
                let info: VmNetworkInfo = client.get_typed(&url).await?;
                if out.is_json() {
                    out.print_json(&info)?;
                } else {
                    render_vm_network_info(&info);
                }
                Ok(())
            }
            NetworkPolicyCmd::Set {
                vm,
                allow_internet,
                allow_out,
                deny_out,
                allow_public_traffic,
                allow_host_access,
                allowed_host_ports,
                add_hosts,
                strict_dns,
                airgapped,
                terminate_existing,
            } => {
                let extra_hosts = if add_hosts.is_empty() {
                    None
                } else {
                    let mut parsed = Vec::with_capacity(add_hosts.len());
                    for spec in &add_hosts {
                        parsed.push(
                            ExtraHostEntry::parse_docker_spec(spec)
                                .map_err(|e| anyhow::anyhow!(e))?,
                        );
                    }
                    Some(parsed)
                };
                let update = VmNetworkPolicyUpdate {
                    allow_internet_access: allow_internet,
                    allow_out: (!allow_out.is_empty()).then_some(allow_out),
                    deny_out: (!deny_out.is_empty()).then_some(deny_out),
                    allow_public_traffic,
                    allow_host_access,
                    allowed_host_ports: (!allowed_host_ports.is_empty())
                        .then_some(allowed_host_ports),
                    extra_hosts,
                    strict_dns_filtering: strict_dns,
                    airgapped,
                    terminate_existing,
                };
                let url = format!("/v1/vms/{}/network", percent_encode(&vm));
                let resp = client
                    .put_json(&url, &serde_json::to_value(&update)?)
                    .await?;
                let info: VmNetworkInfo = serde_json::from_value(resp)?;
                if out.is_json() {
                    out.print_json(&info)?;
                } else {
                    render_vm_network_info(&info);
                }
                Ok(())
            }
        },
    }
}

fn render_vm_network_info(info: &VmNetworkInfo) {
    println!("VM:                   {}", info.vm_id);
    println!("Airgapped (--none):   {}", info.airgapped);
    println!(
        "Allow Internet:       {}",
        info.policy.allow_internet_access
    );
    println!("Allow Public Traffic: {}", info.policy.allow_public_traffic);
    if let Some(ref tok) = info.traffic_access_token {
        println!("Traffic Access Token: {tok}");
    }
    println!(
        "Allow Host Access:    {}",
        info.policy.effective_allow_host_access()
    );
    if !info.policy.allow_out.is_empty() {
        println!("Allow Out:            {}", info.policy.allow_out.join(", "));
    }
    if !info.policy.deny_out.is_empty() {
        println!("Deny Out:             {}", info.policy.deny_out.join(", "));
    }
    if info.policy.strict_dns_filtering {
        println!("Strict DNS Filtering: true");
    }
    if let Some(ref s) = info.stats {
        println!(
            "Live Stats:           gen={} tx={} rx={} tcp(in={},out={}) udp={} dns={} denied(tcp={},udp={},icmp={},dns={}) mtu(virtio={},engine={}) csum={} (tx_done={}) tso4={} (super_frames={})",
            s.applied_generation,
            s.tx_frames,
            s.rx_frames,
            s.tcp_active_inbound,
            s.tcp_active_outbound,
            s.udp_active_flows,
            s.dns_queries,
            s.egress_denied_tcp,
            s.egress_denied_udp,
            s.egress_denied_icmp,
            s.egress_denied_dns,
            s.negotiated_mtu,
            s.engine_mtu,
            s.csum_offload,
            s.tx_csum_completed,
            s.guest_tso4,
            s.tso4_super_frames
        );
    }
}
