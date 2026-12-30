import application.pod_net;
import std;
import os;
import domain.policy.net_policy;
import domain.policy.ssh_agent;

namespace knix_net_config;

let MAX_DOMAINS: i64 = 16;
let MAX_DOMAIN_LEN: i64 = 128;
let MAX_ENDPOINT_LEN: i64 = 256;

struct DomainStr {
    buf: u8[MAX_DOMAIN_LEN] = [0; MAX_DOMAIN_LEN],
    len: i64 = 0,
}

struct EndpointStr {
    buf: u8[MAX_ENDPOINT_LEN] = [0; MAX_ENDPOINT_LEN],
    len: i64 = 0,
}

struct NetConfig {
    pod: knix_pod_net::Scope = knix_pod_net::Scope {},
    mode: knix_net_policy::NetworkMode = .Offline,
    block_private: bool = false,
    allow_domains: DomainStr[MAX_DOMAINS] = [DomainStr {}; MAX_DOMAINS],
    allow_count: i64 = 0,
    deny_domains: DomainStr[MAX_DOMAINS] = [DomainStr {}; MAX_DOMAINS],
    deny_count: i64 = 0,
    ssh_agent_enabled: bool = false,
    ssh_agent_endpoint: EndpointStr = EndpointStr {},
}

fn domain_view(d: const DomainStr&) -> const u8[:] { return d.buf[..d.len]; }
fn endpoint_view(e: const EndpointStr&) -> const u8[:] { return e.buf[..e.len]; }

fn set_endpoint(e: EndpointStr&, src: const u8[:]) -> bool {
    if src.len <= 0 || src.len > MAX_ENDPOINT_LEN { return false; }
    for i in src.len { e.buf[i] = src[i]; }
    e.len = src.len;
    return true;
}

fn parse_domain_csv(csv: const u8[:], list: DomainStr[MAX_DOMAINS]&, count: i64&) -> bool {
    var start: i64 = 0;
    while start < csv.len {
        var end = start;
        while end < csv.len && csv[end] != 44 { end += 1; }
        let item = csv[start..end];
        if item.len > 0 {
            if count >= MAX_DOMAINS || item.len > MAX_DOMAIN_LEN { return false; }
            for k in item.len { list[count].buf[k] = item[k]; }
            list[count].len = item.len;
            count += 1;
        }
        start = end + 1;
    }
    return true;
}

fn domain_rules_active(cfg: const NetConfig&) -> bool {
    return cfg.allow_count > 0 || cfg.deny_count > 0;
}

fn parse_net_option(cfg: NetConfig&, argv: const u8[:][:], i: i64&, is_windows: bool) -> i64 {
    // Returns: 1 = consumed, 0 = not a net option, -1 = invalid net option argument.
    let flag = argv[i];
    if flag == "--net" {
        if i + 1 >= argv.len { return -1; }
        let v = argv[i + 1];
        cfg.pod = knix_pod_net::Scope {};
        if knix_pod_net::parse(v,cfg.pod) {
            // Windows uses the same private AF_UNIX pod directory as the
            // host gateway.  The Windows net broker maps guest IPv4 sockets
            // onto that directory while keeping the guest in loopback policy.
            cfg.mode = if cfg.pod.host_net { .Online } else { .Loopback };
        }
        else if v == "offline" || v == "none" { cfg.mode = .Offline; }
        else if v == "loopback" { cfg.mode = .Loopback; }
        else if v == "online" { cfg.mode = .Online; }
        else { return -1; }
        i += 2;
        return 1;
    }
    if flag == "--block-private" {
        cfg.block_private = true;
        i += 1;
        return 1;
    }
    if flag == "--egress-allow-domains" {
        if i + 1 >= argv.len { return -1; }
        if !parse_domain_csv(argv[i + 1], cfg.allow_domains, cfg.allow_count) { return -1; }
        i += 2;
        return 1;
    }
    if flag == "--egress-deny-domains" {
        if i + 1 >= argv.len { return -1; }
        if !parse_domain_csv(argv[i + 1], cfg.deny_domains, cfg.deny_count) { return -1; }
        i += 2;
        return 1;
    }
    if flag == "--ssh-agent" {
        var step: i64 = 1;
        let has_val = i + 1 < argv.len && argv[i + 1].len > 0 && argv[i + 1][0] != 45;
        let ep: const u8[:] = if has_val { argv[i + 1] } else { "auto" };
        if has_val { step = 2; }
        if !knix_ssh_agent::validate_endpoint(ep, is_windows) { return -1; }
        var resolved: u8[>..] = [];
        if ep == "auto" {
            if is_windows {
                resolved.append("\\\\.\\pipe\\openssh-ssh-agent");
            } else {
                var sock_env: u8[>..] = [];
                if env("SSH_AUTH_SOCK", sock_env) && sock_env.len > 0 {
                    resolved.append(sock_env[..]);
                }
            }
        } else {
            resolved.append(ep);
        }
        if resolved.len > 0 {
            if !set_endpoint(cfg.ssh_agent_endpoint, resolved[..]) { return -1; }
            cfg.ssh_agent_enabled = true;
        }
        i += step;
        return 1;
    }
    return 0;
}

fn encode_env_value(cfg: const NetConfig&, out: u8[>..]&) {
    out.clear();
    if cfg.pod.id.len > 0 { out.append("pod:"); out.append(cfg.pod.id[..]); return; }
    let mode_ch: u8 = if cfg.mode == .Online { 50 } else if cfg.mode == .Loopback { 49 } else { 48 };
    out.push(mode_ch);
    out.push(if cfg.block_private { 49 } else { 48 });
    out.push(if domain_rules_active(cfg) { 49 } else { 48 });
    out.push(if cfg.ssh_agent_enabled { 49 } else { 48 });
    if cfg.ssh_agent_enabled && cfg.ssh_agent_endpoint.len > 0 {
        out.append(endpoint_view(cfg.ssh_agent_endpoint));
    }
}

fn decode_env_value(raw: const u8[:], cfg: NetConfig&) -> bool {
    cfg = NetConfig {};
    if raw.len < 4 { return false; }
    if raw[..4] == "pod:" {
        if !knix_pod_net::parse(raw,cfg.pod) { return false; }
        cfg.mode = .Loopback;
        return true;
    }
    if raw[0] == 50 { cfg.mode = .Online; }
    else if raw[0] == 49 { cfg.mode = .Loopback; }
    else { cfg.mode = .Offline; }
    cfg.block_private = raw[1] == 49;
    if raw[2] == 49 { cfg.deny_count = 1; }
    cfg.ssh_agent_enabled = raw[3] == 49;
    if cfg.ssh_agent_enabled && raw.len > 4 {
        let _ = set_endpoint(cfg.ssh_agent_endpoint, raw[4..]);
    }
    return true;
}
