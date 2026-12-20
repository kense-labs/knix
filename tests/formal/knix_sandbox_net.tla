---- MODULE knix_sandbox_net ----
EXTENDS Naturals, Sequences

(*
 * Formal TLA+ state machine for knix zero-HV cross-platform sandbox:
 * - Zero hardware virtualization across macOS (Seatbelt+SFI), Linux (ptrace+seccomp),
 *   and Windows (zero-capability AppContainer + host broker).
 * - Network isolation modes: Offline, Loopback, Online (with block_private + DNS rebinding guard).
 * - Fail-closed SSH Agent proxy: active ONLY in Online mode when enabled; allows ONLY
 *   LIST (11) and SIGN (13); all other opcodes return SSH_AGENT_FAILURE (5) with zero host contact.
 *)

CONSTANTS
    Platforms,      \* {"macos", "linux", "windows"}
    NetModes,       \* {"offline", "loopback", "online"}
    DestClasses,    \* {"loopback", "private", "public"}
    Opcodes         \* {11, 13, 17, 19, 25}

VARIABLES
    platform,
    phase,          \* "init", "sfi_checked", "sandboxed", "running", "exited"
    sfi_ok,
    hv_used,
    net_mode,
    block_private,
    ssh_enabled,
    host_net_contacts,     \* set of DestClasses contacted on host
    host_ssh_opcodes,      \* set of opcodes forwarded to host SSH agent
    dns_private_leaked,    \* whether a blocked private DNS answer reached guest
    guest_replies          \* count of handled requests

vars == <<platform, phase, sfi_ok, hv_used, net_mode, block_private, ssh_enabled,
          host_net_contacts, host_ssh_opcodes, dns_private_leaked, guest_replies>>

Init ==
    /\ platform \in Platforms
    /\ phase = "init"
    /\ sfi_ok = FALSE
    /\ hv_used = FALSE
    /\ net_mode \in NetModes
    /\ block_private \in {TRUE, FALSE}
    /\ ssh_enabled \in {TRUE, FALSE}
    /\ host_net_contacts = {}
    /\ host_ssh_opcodes = {}
    /\ dns_private_leaked = FALSE
    /\ guest_replies = 0

\* Step 1: Validate ELF & SFI (macOS AArch64 / Windows x64) or ptrace/seccomp plan (Linux)
ValidateImage(valid) ==
    /\ phase = "init"
    /\ IF valid
       THEN /\ sfi_ok' = TRUE
            /\ phase' = "sfi_checked"
       ELSE /\ sfi_ok' = FALSE
            /\ phase' = "exited"
    /\ UNCHANGED <<platform, hv_used, net_mode, block_private, ssh_enabled,
                   host_net_contacts, host_ssh_opcodes, dns_private_leaked, guest_replies>>

\* Step 2: Apply OS MAC sandbox (Seatbelt / seccomp / AppContainer) BEFORE executing guest code
ApplySandbox ==
    /\ phase = "sfi_checked"
    /\ sfi_ok = TRUE
    /\ phase' = "sandboxed"
    /\ UNCHANGED <<platform, sfi_ok, hv_used, net_mode, block_private, ssh_enabled,
                   host_net_contacts, host_ssh_opcodes, dns_private_leaked, guest_replies>>

\* Step 3: Enter guest execution loop
StartGuest ==
    /\ phase = "sandboxed"
    /\ phase' = "running"
    /\ UNCHANGED <<platform, sfi_ok, hv_used, net_mode, block_private, ssh_enabled,
                   host_net_contacts, host_ssh_opcodes, dns_private_leaked, guest_replies>>

\* Guest attempts a network connect/sendto to a destination class
GuestNetConnect(dst) ==
    /\ phase = "running"
    /\ guest_replies < 3
    /\ dst \in DestClasses
    /\ LET allowed ==
           \/ (net_mode = "loopback" /\ dst = "loopback")
           \/ (net_mode = "online" /\ (dst # "private" \/ ~block_private))
       IN /\ host_net_contacts' = IF allowed THEN host_net_contacts \cup {dst} ELSE host_net_contacts
          /\ guest_replies' = guest_replies + 1
    /\ UNCHANGED <<platform, phase, sfi_ok, hv_used, net_mode, block_private, ssh_enabled,
                   host_ssh_opcodes, dns_private_leaked>>

\* Guest receives a DNS reply containing either public or private A/AAAA answer
GuestDnsReply(contains_private) ==
    /\ phase = "running"
    /\ guest_replies < 3
    /\ net_mode = "online"
    /\ LET rewritten_refused == block_private /\ contains_private
       IN /\ dns_private_leaked' = (dns_private_leaked \/ (contains_private /\ block_private /\ ~rewritten_refused))
          /\ guest_replies' = guest_replies + 1
    /\ UNCHANGED <<platform, phase, sfi_ok, hv_used, net_mode, block_private, ssh_enabled,
                   host_net_contacts, host_ssh_opcodes>>

\* Guest sends an SSH Agent frame on /run/krun-agent/ssh-agent.sock
GuestSshAgentReq(op) ==
    /\ phase = "running"
    /\ guest_replies < 3
    /\ op \in Opcodes
    /\ LET can_forward == ssh_enabled /\ net_mode = "online" /\ (op \in {11, 13})
       IN /\ host_ssh_opcodes' = IF can_forward THEN host_ssh_opcodes \cup {op} ELSE host_ssh_opcodes
          /\ guest_replies' = guest_replies + 1
    /\ UNCHANGED <<platform, phase, sfi_ok, hv_used, net_mode, block_private, ssh_enabled,
                   host_net_contacts, dns_private_leaked>>

\* Guest exits cleanly
GuestExit ==
    /\ phase = "running"
    /\ phase' = "exited"
    /\ UNCHANGED <<platform, sfi_ok, hv_used, net_mode, block_private, ssh_enabled,
                   host_net_contacts, host_ssh_opcodes, dns_private_leaked, guest_replies>>

\* Stutter in terminal exited state
Done ==
    /\ phase = "exited"
    /\ UNCHANGED vars

Next ==
    \/ \E v \in {TRUE, FALSE} : ValidateImage(v)
    \/ ApplySandbox
    \/ StartGuest
    \/ \E d \in DestClasses : GuestNetConnect(d)
    \/ \E p \in {TRUE, FALSE} : GuestDnsReply(p)
    \/ \E op \in Opcodes : GuestSshAgentReq(op)
    \/ GuestExit
    \/ Done

Spec == Init /\ [][Next]_vars

\* --- SAFETY INVARIANTS ---

InvZeroHardwareVirt == ~hv_used

InvSandboxBeforeExec ==
    (phase = "running") => sfi_ok

InvOfflineZeroNetwork ==
    (net_mode = "offline") => (host_net_contacts = {})

InvLoopbackOnlyLoopback ==
    (net_mode = "loopback") => (host_net_contacts \subseteq {"loopback"})

InvBlockPrivateNoPrivateEgress ==
    (block_private) => ~("private" \in host_net_contacts)

InvNoDnsPrivateLeak == ~dns_private_leaked

InvSshAgentFailClosed ==
    /\ host_ssh_opcodes \subseteq {11, 13}
    /\ ((~ssh_enabled) \/ (net_mode # "online")) => (host_ssh_opcodes = {})

Safety ==
    /\ InvZeroHardwareVirt
    /\ InvSandboxBeforeExec
    /\ InvOfflineZeroNetwork
    /\ InvLoopbackOnlyLoopback
    /\ InvBlockPrivateNoPrivateEgress
    /\ InvNoDnsPrivateLeak
    /\ InvSshAgentFailClosed
====
