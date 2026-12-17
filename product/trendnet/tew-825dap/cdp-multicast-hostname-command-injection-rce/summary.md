# TRENDnet TEW-825DAP - CDP Multicast Hostname Command Injection to Root RCE

Advisory: https://0day-rubbish.com/blog/cdp-multicast-hostname-command-injection-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

TRENDnet is a networking vendor whose TEW-825DAP is a wireless access point. The device runs
`/sbin/cdp`, the Cameo Discovery Protocol daemon, as root. The record shows that it starts
unconditionally at boot: `etc/init.d/cdp` sets `START=99` and its `start()` function executes
`/sbin/cdp &`, and the `etc/rc.d/S99cdp` link carries that start into the boot sequence with no
configuration gate. The daemon creates a UDP socket with `socket(AF_INET, SOCK_DGRAM, UDP)` at
`0x40e204`, binds `0.0.0.0:64515` at `0x40e2d0` (INADDR_ANY, not loopback), and joins multicast
group `239.255.255.100` at `0x40e368`; the group string is at `0x416f2c`. The record's firewall
configuration gives the LAN zone `option input ACCEPT`, so a client on the access point's LAN can
send a UDP datagram to `239.255.255.100:64515` and reach the daemon. The packet chain that follows
is the finding.

Packet processing has three checks before the sink. The first is a six-byte protocol identifier,
compared in `fcn.0040a898`; the record is explicit that the `CAMEO`/`SOARNEX`/`DEFAULT` value is a
fixed protocol signature built from local configuration, not authentication, and that an attacker
who knows the device model can set it. The second is the password gate `fcn.00410a58`, called at
`0x4096a4` on the critical path before the type dispatch. It reads
`multiuser.@multiuser[0].password` with `uci_get_option`, and the default `etc/config/multiuser`
stores `option password 'admin'` in plaintext. The check is
`strncmp(packet_pwd, buf, len) == 0 && len == strlen(buf)`. A zero-length attempt is blocked because
`strncmp("", "admin", 0)` succeeds but `0 == strlen("admin")` is false; the record reports no bypass.
A failed check logs `cdp_agent: admin password verify fail` to `/dev/console` and aborts dispatch.
The third is the type dispatch, a jump table at `0x417310` indexed on the packet type read from
`lhu fp+0x3a`; type `2` at `0x4097b8` reaches the hostname handler.

The hostname handler is the sink. `fcn.0040f1e8` takes the hostname pointer from `fp+0x40` and its
length from `lhu fp+0x3c`, and is called at `0x4097c4`. It clears a 32-byte buffer, returns when
`len >= 22` (`sltiu v0, len, 0x16`), copies the packet-supplied hostname with
`strncpy(buf, hostname, len)`, and passes the result to
`_system("echo %s > /proc/sys/kernel/hostname", buf)` at `0x40f2b4`; the format string is at
`0x418258`. There is no shell-character filter between the copy and the execution interface. `_system`
in `libsutil.so` at `0x18d0` is `vsprintf` followed by `system`, with no escaping, and the hostname is
a pointer into the received packet, not a local configuration value. The recorded payload
`a;id>/tmp/m;#` is 13 bytes and passes the length gate. It builds
`echo a;id>/tmp/m;# > /proc/sys/kernel/hostname`; `/bin/sh -c` runs `echo a`, then writes the output
of `id` to `/tmp/m`, and the trailing `#` comments out the hostname redirect. A subshell variant,
`a$(id>/tmp/m2)#`, was also recorded. Because `/sbin/cdp` runs as root with no user drop, the injected
command runs as root. The recorded markers contain
`uid=0(root) gid=0(root) groups=0(root)`.

Authentication class: authenticated. The attacker must hold the access point's administrator
credential on its management interface. In this daemon that credential is carried inside the CDP
packet and checked against the configured `multiuser` administrator password; the recorded check is a
password-in-packet gate, not an HTTP session. The recorded default is `admin`, and the record reports
no bypass of the check. The separate default-credential condition is real and is reported separately;
it is not the injection vector and does not turn this into a pre-authentication finding. The chain is
therefore command injection reached after an administrator-credential check.

- Component: `/sbin/cdp`, the Cameo Discovery Protocol daemon on the TRENDnet TEW-825DAP, a MIPS32 big-endian binary of 101,973 bytes with md5 `9e59b395fbc3ef2647fdcbf81497b555` and base address `0x400000`; it is dynamically linked to `libsutil.so` and uses `_system` at `0x18d0`
- Sink: `fcn.0040f1e8`, a 32-byte buffer filled by `strncpy(buf, hostname, len)` behind a length-only test `len < 22` and consumed by `_system("echo %s > /proc/sys/kernel/hostname", buf)` at `0x40f2b4`
- Source: the hostname field at `fp+0x40` with length at `lhu fp+0x3c`, inside a packet that passed the six-byte protocol-signature comparison at `fcn.0040a898` and the administrator password gate `fcn.00410a58` at `0x4096a4`
- Trigger: UDP datagram to multicast `239.255.255.100:64515` from the LAN, on a daemon that binds `0.0.0.0:64515` and whose LAN firewall zone accepts input
- Identity: the daemon runs as root from `etc/init.d/cdp` (`START=99`, `/sbin/cdp &`) through `etc/rc.d/S99cdp`, with no user drop
- Verification boundary: the dynamic evidence is replication, not a live-device run; a native-compiled C program reproduces the password gate and the sink, runs as root under `unshare --uts`, and produces `/tmp/m` markers containing `uid=0(root) gid=0(root) groups=0(root)`, while a local UDP mock on `127.0.0.1:18090` reproduces the signature check, gate, and sink over a 28-byte mock packet and reports the same marker; the record describes no exchange with device hardware, and the device-side root identity rests on the recorded start script and the absence of a user drop

## CVSS Score

- Score: `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2 (High) - an attacker holding the access point's administrator credential converts a LAN-reachable UDP discovery service into arbitrary command execution as the root daemon
- Attack Vector: Network - the recorded surface is an IP datagram to a daemon bound to `0.0.0.0:64515`; the record's default reachable population is the access point's LAN, where the firewall zone is `option input ACCEPT`, and the record establishes no further exposure
- Attack Complexity: Low - one UDP datagram carrying the known protocol signature is the whole detonation; there is no race, no timing window, no memory-corruption groom, and no multi-step state machine, and the type dispatch selects the handler directly
- Privileges Required: High - the password gate `fcn.00410a58` sits on the critical path before the type dispatch and requires the configured administrator password with equal length; the zero-length bypass is blocked and the record reports no bypass. The shipped default is `admin`, but a default credential is still a credential that must be known and presented; the gate reads the configured `multiuser` password, and the record's classification is authenticated
- User Interaction: None - the credential holder sends the datagram; no other party on the device or the network is required to act
- Scope: Unchanged - the injected command runs inside the access point, under the authority of the daemon whose packet interface was abused; no crossing into a beyond-device security authority is claimed
- Impact C/I/A: all High - root command execution on the access point yields the device's configuration and operating authority, full control of its services, and control of its availability
- CWE: CWE-78 (improper neutralization of special elements used in an OS command); the record separately notes the shipped default administrator password as a distinct credential condition, not the injection vector
- Published arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119; Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; sum 7.107827, rounded up to 7.2

Rejected reading, stated with its own vector and arithmetic: a no-authentication reading of the same
impact profile would be `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8 High, with
ISS 0.914816, Impact 5.873119, Exploitability 8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.887043, sum
9.760162, rounded up to 9.8. That reading treats the shipped default `admin` password as though no
authentication were present. It is rejected because the record establishes a real gate on the critical
path: the packet must carry the exact configured administrator password with a length equal to that
password, the zero-length check fails, the gate precedes the type dispatch, and the record reports no
bypass. A default credential is still a credential; the separate default-credential condition does
not move this vector to `PR:N`.

## Affected Products

- Product: TRENDnet TEW-825DAP wireless access point
- Affected version: the source record for this finding does not state a firmware or hardware revision, so no version is claimed; the evidence is tied to the recorded component, `/sbin/cdp` (MIPS32 big-endian, 101,973 bytes, md5 `9e59b395fbc3ef2647fdcbf81497b555`, base address `0x400000`, dynamically linked to `libsutil.so`)
- Component: the Cameo Discovery Protocol daemon `/sbin/cdp`, its hostname handler `fcn.0040f1e8`, and the password gate `fcn.00410a58`; the daemon starts through `etc/init.d/cdp` (`START=99`) and `etc/rc.d/S99cdp`
- Not claimed: other TRENDnet models, other firmware builds, or any deployment shape beyond the LAN reachability recorded for this daemon
- Verification boundary: the record's dynamic evidence consists of the C gate-and-sink replica run as root under `unshare --uts` and the local UDP mock on `127.0.0.1:18090`; it describes no exchange with device hardware, no packet capture from a physical access point, and no emulation of the device firmware

## Impact

- Arbitrary command execution as root: the injected `id` writes `uid=0(root) gid=0(root) groups=0(root)` to `/tmp/m`, and the recorded `$(id>/tmp/m2)#` subshell vector confirms arbitrary command text rather than a hostname-only write
- Full device authority: root on the access point exposes the configuration store, firmware and process state, and any material readable by root; whatever the device can do, the injected command can do
- Control of the wireless access point's configuration and forwarding behaviour within the device's own capabilities, turning an access point into an interior position on the network it serves
- Availability impact at will: a root command can change or stop services, and the hostname sink itself is a system-level write; the recorded marker payload deliberately preserves the hostname by commenting out the redirect
- The finding collapses the meaning of the administrator credential from operator of a discovery interface to root on the device; a party holding the password needs no further step to obtain operating-system execution
- The chain needs no victim interaction and no memory corruption; it is a single UDP datagram, so ordinary discovery traffic is enough to carry it

## Mitigation / Fix Recommendations

1. Remove the shell from the hostname path: write the hostname through `open()`/`write()` on `/proc/sys/kernel/hostname`, or invoke an argument-array `execve()`-family helper. A `system()` call with a `%s` hostname is the class of defect here, and argument-array execution removes the second parser entirely.
2. Validate the hostname as a name, not only as a length: use an allowlist of hostname characters and labels, reject shell metacharacters and control bytes before the value reaches any system interface, and do not treat `len < 22` as a security control.
3. Stop shipping the default administrator password. The record's configuration stores `admin` in plaintext in `etc/config/multiuser`; require a unique credential at first boot, store it hashed, and reject the factory value. The record reports that the gate is otherwise not bypassable, so this is the separate credential weakness and not the injection fix.
4. Drop the daemon's privilege: `/sbin/cdp` starts as root with no user drop. Run the protocol parser and packet handler as an unprivileged account and confine the hostname write behind a narrow, audited privileged helper, so a parsing or injection defect no longer lands at uid 0.
5. Restrict and, where possible, disable the discovery service: if the access point does not need CDP multicast, do not start `/sbin/cdp`; if it does, restrict its socket to a management network or trust boundary instead of accepting LAN-wide input on `239.255.255.100:64515`.
6. Monitor the recorded failure signal: the gate logs `cdp_agent: admin password verify fail` to `/dev/console`; repeated gate failures are a detectable sign of credential guessing or injection attempts and should be routed to an alerting path where the device supports one.
7. Add regression tests for this packet path: submit hostnames containing `;`, `$()`, and backticks, hostnames at and beyond the 22-byte bound, wrong passwords, and zero-length passwords; assert that no shell is invoked and that the gate fails closed. The same sweep should cover other `_system` callers in the daemon.

## References

- https://0day-rubbish.com/blog/cdp-multicast-hostname-command-injection-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com
- Identifier: no identifier assigned

---

Written by the 0day Rubbish Research Team.
