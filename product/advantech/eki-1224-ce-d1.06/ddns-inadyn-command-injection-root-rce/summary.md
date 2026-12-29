# Advantech EKI-1224-CE Serial Device Server D1.06 - Authenticated DDNS inadyn Command Injection Root RCE

Advisory: https://0day-rubbish.com/blog/ddns-inadyn-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

The Advantech EKI-1224-CE is a serial device server, described in the research record as an EKI-1200-series
Modbus gateway. The firmware analyzed here is the D1.06 image. Its administrative plane is a BoA 0.93.15 web server that
dispatches configuration forms to `/cgi-bin/index.cgi`, an ELF 32-bit ARM EABI5 program that is not
stripped (202,164 bytes, SHA256 `e0f6eecca3968744035d17fb5e855edaa1f2e49c3e8db46c581aedd364c65065`). A
second program, the boot-time daemon `edgserver`, is a stripped 32-bit ARM EABI5 hard-float binary
(270,808 bytes, SHA256 `44b01f74f29eb12431f9a34be59722f9692ed9b0f4f6723d15b591db8beb8593`). The daemon's
Dynamic DNS (DDNS) thread reads the configuration store at runtime and acts on the values it finds there.

The vulnerability is an authenticated operating-system command injection in that DDNS client. An
administrator can submit an HTTP POST to `/cgi-bin/index.cgi` with `func=doimport` and an uploaded
configuration file. The handler writes the uploaded content into the configuration store, applies the
`ValidateSys`, `ValidateNet`, `ValidateSecurity` and `ValidatePort` checks, and does so without any
`ValidateDdns` check. The DDNS keys `ddnsuser`, `ddnspasswd` and `ddnsalias` therefore reach the store as
raw text. Later, `edgserver` reads those three keys with its INI parser and copies each one into a DDNS
structure at offsets `+0x00`, `+0x40` and `+0x80` using only `strcpy`. The DDNS thread at `0x4aa44`
formats the string `inadyn -u %s -p %s --update_period_sec 600 --dyndns_system %s --alias %s` with
`sprintf` and passes it to `system()` at `0x4ab50`. Both `system()` and its `/bin/sh -c` execution model
re-parse that string, so a semicolon placed in any of the three free-form fields terminates the `inadyn`
word and begins an attacker-chosen command. The provider field is not injectable: it is selected from the
provider index and mapped to one of three fixed strings (`default@freedns.afraid.org`,
`default@no-ip.com` or `custom@dyndns.org`).

This is an authenticated finding. The BoA configuration carries the directive `Auth / /var/other1/passwd`,
which covers the whole URI space, including `/cgi-bin/` and static content, and fails closed. The import
endpoint therefore requires an administrator session carried over HTTP Basic authentication. The device's
factory-default `admin/admin` pair is a separate CWE-798 weakness disclosed on its own terms; it is not
the vector, it is not an authentication bypass, and the injection consumes a legitimate administrator
session and survives any password change. No identifier has been assigned to this finding. The public
record named in the source does contain CVE-2023-2573 and CVE-2023-2574, but those cover EKI-1521, EKI-1522
and EKI-1524 serial servers and only NTP and password injection; they do not name EKI-1224, DDNS, inadyn,
the `doimport` path or this sink.

Verification was a sink-level replication, not a live appliance test. The setter side, the configuration
store, the daemon's read of the keys and the sink were established by disassembly of the two binaries with
capstone 5.0.7 and pyelftools 0.33; the earlier attempt with a different disassembler misidentified the
ARM binary's Thumb mode and was discarded. The dynamic portion replayed the exact `system()` command line
semantics as `/bin/sh -c` on an isolated root sandbox (native x86-64, POSIX /bin/sh), not on device hardware. Each of the three injected
fields produced a marker containing `uid=0(root) gid=0(root) groups=0(root)`, and a benign control with
clean fields produced no marker and exited 127 because the `inadyn` binary is absent. A local non-root
self-test reproduced the same result as its local identity. Full-device HTTP emulation was blocked by the
AM335x Cortex-A8 hard-float target, its UBIFS filesystem and private MTD/driver requirements. No HTTP
request was fired at device hardware and no physical EKI-1224-CE was driven. The sink also sits behind a
DNS-reachability gate: the daemon only reaches `system()` after its `ping` check finds a reachable
nameserver from `/etc/resolv.conf`. The research record treats that gate as trivially satisfied in a real
deployment; it was not measured on a live device.

- Component: the `doimport` configuration-import handler in `/cgi-bin/index.cgi` at `0x13250`, and the
  DDNS thread in `edgserver` at `0x4aa44`
- Sink: `system()` at `0x4ab50`, fed by `sprintf()` at `0x4aac8` into the format string at `0x5152c`
- Source: the `ddnsuser`, `ddnspasswd` and `ddnsalias` keys of the uploaded configuration, read by the
  DDNS config-read routine at `0x382d0`
- Sanitization: none on the DDNS path; `ValidateSys`, `ValidateNet`, `ValidateSecurity` and `ValidatePort`
  run on import, but there is no `ValidateDdns`; the daemon uses only `strlen` and `strcpy`
- Trigger: the import request runs immediately, while the daemon's DDNS thread polls every 10 seconds
- Privilege: `edgserver` runs as root, and the sink executes as root; markers in the replication contain
  `uid=0(root) gid=0(root) groups=0(root)`
- Authentication: authenticated administrator session on the device web UI

## CVSS Score

- Score: `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2 (High)
- Attack Vector: Network - the finding is exercised through the device web plane over HTTP, and the
  published vector treats that administrative plane as network-reachable
- Attack Complexity: Low - a single authenticated POST carrying one INI document is the entire
  detonation, and there is no race, timing window, memory groom or multi-stage state machine
- Privileges Required: High - the import endpoint is behind the BoA administrator authentication layer,
  the only principal that reaches it is the device administrator, and no lower-privilege web account tier
  that reaches this handler is recorded for this firmware
- User Interaction: None - the administrator drives the request directly; no victim action is involved
- Scope: Unchanged - the injected command runs inside the device under the authority of the compromised
  DDNS service; no beyond-device authority is claimed
- Impact C/I/A: all High - root command execution on an industrial gateway exposes the complete
  configuration store, allows integrity changes to the Modbus/TCP-facing service, and permits
  denial of service at will
- CWE: CWE-78
- Published arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; sum = 7.107827, rounded up to 7.2
- Why PR is High: the source record treats the import endpoint as available only after HTTP Basic
  authentication against the BoA administrator database. The device's `admin/admin` default is a
  separate credential weakness, not a lower privilege tier; even with that default, exploiting this
  finding first requires standing in the administrator session that the firmware's authentication layer
  grants. A vector with `PR:L` would describe a principal this firmware does not offer for this handler

The source record's header carries 8.8 and that number is rejected here. Printed so it cannot be quoted as
the rating: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 High. Its arithmetic is ISS = 0.914816,
Impact = 5.873119, Exploitability = 8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255, sum = 8.708374, rounded
up to 8.8. It is rejected because `PR:L` assumes a low-privilege principal that reaches this import
endpoint, and the record's own authentication analysis is that the BoA layer is administrator-only and
fail-closed. The 8.8 figure is therefore not the rating for this finding and must not be quoted as it.

## Affected Products

- Advantech EKI-1224-CE serial device server, firmware D1.06, analyzed end to end at binary level in this
  research
- Affected component: the `doimport` handler in `/cgi-bin/index.cgi` (0x13250) and the DDNS thread in
  `edgserver` (0x4aa44 with its `system()` sink at 0x4ab50)
- Verification method and its boundary: static binary disassembly established the handler, the missing
  `ValidateDdns` check, the `IniParserGetValue` plus `strcpy` read path, the DDNS structure offsets, the
  `sprintf` format string and the `system()` call. Dynamic evidence comes from a sink-level replication -
  the exact command line replayed as `/bin/sh -c` on an isolated root sandbox - in which all three DDNS
  fields produced markers containing `uid=0(root) gid=0(root) groups=0(root)` and a benign control
  produced none. No live device was driven and no live HTTP request was sent to device hardware; the
  request path, the session gate and the configuration read are established statically, while the
  injection behavior at the sink is established by the replication
- Not claimed: other EKI models, escape from the device to attached hosts,
  persistence across factory reset or reflash, and any memory-corruption primitive
- Privilege ceiling: arbitrary command execution as the `edgserver` daemon, which the record identifies
  as a root boot daemon; the markers above are the measured proof of that identity inside the replication

## Impact

- Complete compromise of the device operating system by an administrator who was never meant to obtain a
  shell: the DDNS configuration path becomes an arbitrary-command channel running as root, giving the
  attacker the device's full configuration store, including stored credentials and DDNS settings
- Because the import accepts a whole configuration document, one request can set all three DDNS fields at
  once and can touch other configuration keys in the same import; this advisory counts only the DDNS sink
- The research record identifies the EKI-1224-CE as an industrial Modbus gateway. Root on the gateway
  allows the attacker to tamper with the Modbus/TCP-facing stream and to use the device as a position from
  which to move laterally into the operational-technology network, within the limits of what was actually
  verified
- Persistence and availability impact consistent with root command execution on an embedded system:
  startup scripts, accounts and scheduled tasks within the writable filesystem can be changed, and the
  device's services can be stopped or its filesystems damaged at will
- The vector is the `func=doimport` configuration-import action, reached with one authenticated request
- The default `admin/admin` credential pair is a separate CWE-798 weakness and is not the vector here,
  although it raises the practical reachability of any authenticated finding on this product

## Mitigation / Fix Recommendations

1. Add a `ValidateDdns` check beside `ValidateSys`, `ValidateNet`, `ValidateSecurity` and `ValidatePort` in
   the `doimport` handler, and reject shell metacharacters in `ddnsuser`, `ddnspasswd` and `ddnsalias`
   before the data is written to the configuration store
2. Restrict the three DDNS credential fields to a conservative allowlist such as letters, digits, `.`, `-`
   and `_`, and reject `;`, `|`, `&`, `$`, `(`, `)`, backtick and `#`; the fields do not need shell syntax
3. Remove the shell from the sink: replace `system(sprintf(...))` with an argument-array `execve()` call
   that runs `inadyn` directly, so no shell ever re-parses the DDNS values
4. If a shell command must remain for one release cycle, single-quote each interpolated field and escape
   literal single quotes, and add a post-construction assertion that the final command line contains no
   shell separator
5. Apply the same validation to the export path `WriteDdnsConfig` at `0x2f5dc` and to the save-all-config
   flow at `0x32028`; both write the same four DDNS keys and both currently use only `strlen` and `strcpy`
6. Audit every other `IniParserGetValue` to `system()` path in `edgserver` for the same pattern, because
   the DDNS thread shows that this configuration store is read by a root periodic thread
7. Operators unable to patch should keep the web management plane off untrusted networks, change the
   default administrator credential, and treat unexpected DDNS values as a possible command-injection
   indicator; the `inadyn` binary being absent does not prevent the injection

## References

- https://0day-rubbish.com/blog/ddns-inadyn-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---

Written by the 0day Rubbish Research Team.
