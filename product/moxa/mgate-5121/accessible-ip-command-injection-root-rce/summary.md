# Moxa MGate 5121 series industrial protocol gateway MGate-5121-series-firmware-v2.0 - Accessible IP List Command Injection via iptables system()

Advisory: https://0day-rubbish.com/blog/accessible-ip-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

> **Update - vendor response:** The vendor has investigated these findings and determined that the product is not affected. Moxa's testing on physical MGate 5121 devices running firmware v2.0, together with a review of the source, found the functions involved reachable only with valid authentication and appropriate privileges, and could not reproduce command injection through the inputs described in this advisory. The vendor's statement is reproduced here for the record; the original research below is unchanged.

## Summary

Moxa is an industrial-networking vendor whose MGate line of protocol gateways sits between field equipment
and plant networks. The MGate 5121 series runs an embedded Linux image on the ARM EABI5 instruction set,
built on the vendor's Laputa platform, and firmware MGate-5121-series-firmware-v2.0 extracts to a squashfs
root that carries busybox, bash, the MIT-licensed CivetWeb server at `/usr/bin/civetweb`, and a 105 KB,
not stripped Moxa binary at `/usr/bin/sysman`. CivetWeb is open-source and is deliberately out of scope
here; `sysman` is the vendor's own closed-source REST API handler, and it is where this chain lives.

The device's management plane exposes a REST resource `/sys/accessible_ip_list`. A PATCH to that resource
sets the list of source addresses the gateway's inbound packet filter accepts, and the handler for it,
`sys_rest_accessible_ip_list_patch` at `0xdb64` (708 bytes), forwards the JSON field `accessible_ip` to
`scf_set_accessible_ip_list` at `0x6044` (368 bytes). The research record's disassembly of that setter shows
no `inet_pton` call and no `inet_addr` call: the supplied string is written, as JSON, into
`/run/config/system/system.json` in the shape it arrived in. Nothing between the request body and the
configuration store establishes that the value is an address at all.

The stored list is then read back by `sys_man_security_init` at `0x8b00`, which rebuilds the device's
inbound rules one list entry at a time. The construction recorded in the binary is a `snprintf` into a
256-byte buffer using the format string `%s -A INPUT -s %s/%s -j ACCEPT` at `.rodata` `0x11b44`, the rule
binary path `/sbin/iptables` at `.rodata` `0x11594`, and the configured source address as the second
substitution; the finished buffer is handed to `system()`, whose import sits at `0x2898`. The same region of
the binary carries the error string `%s, %s line: %d system failed` at `.rodata` `0x10698` and the build path
`/builds/moxa/ibg/software/platform/laputa/system/src/bin/sys_iptables.c` at `.rodata` `0x11768`, which places
the construction inside Moxa's own iptables helper rather than anywhere in the open-source web tier.

`system()` does not accept a command, it accepts a request to `/bin/sh -c`, so the constructed string is
parsed a second time by a shell. A semicolon inside the configured address therefore ends the `iptables`
invocation early, and whatever text follows it runs as an independent command in the same process context.
The address that reaches that second parse is whatever an authenticated administrator stored moments earlier,
so the defect is a missing validation step between a JSON field and a shell parser, and the exploit is a
configuration action that a legitimate administrator is already entitled to perform.

Verification followed the record exactly and is a sink-level replication rather than a live device exploit.
A native-compiled C program on an isolated cloud-hosted sandbox reproduced the recorded construction. With
the configured address `1.2.3.4;echo VULN_RCE > /tmp/rce_vuln_marker.txt;` the built command was
`/sbin/iptables -A INPUT -s 1.2.3.4;echo VULN_RCE > /tmp/rce_vuln_marker.txt;/32 -j ACCEPT`, `system()`
returned 32512, and the marker file existed afterwards. With the clean address `1.2.3.4` the built command
was `/sbin/iptables -A INPUT -s 1.2.3.4/32 -j ACCEPT`, `system()` returned 0, and no marker was created.
The verdict recorded is PASS with the vulnerable case producing a marker and the control producing none.
The boundary of that evidence is stated plainly: no HTTP request was ever fired at MGate hardware, so the
request path, the session gate and the parameter extraction are established by disassembly of the binary
extracted from the firmware image, while the injection behaviour at the command sink is established by the
replication. The marker records that the injected command ran; it does not record a uid, so this advisory
describes the landing identity as the `sysman` service identity and does not assert a numeric one.

- Component: the REST resource `/sys/accessible_ip_list` of the `sysman` REST API, reached over the device
  web management plane, handled by `sys_rest_accessible_ip_list_patch` at `0xdb64` (708 bytes) with the
  setter `scf_set_accessible_ip_list` at `0x6044` (368 bytes), in firmware
  MGate-5121-series-firmware-v2.0 (ARM EABI5, Laputa platform, busybox, bash, CivetWeb front end)
- Sink: `sys_man_security_init` at `0x8b00`, which builds `snprintf(buf, 256, "%s -A INPUT -s %s/%s -j ACCEPT",
  "/sbin/iptables", ip, mask)` per list entry and executes it through `system()` imported at `0x2898`, so
  `/bin/sh -c` re-parses the interpolated address
- Source: the JSON field `accessible_ip` of the PATCH body (companion field `accessible_ip_enable`), stored
  verbatim in `/run/config/system/system.json` and re-read by the security initialization path
- Sanitization: none recorded on this path. The setter performs no `inet_pton` and no `inet_addr` check, and
  no shell-metacharacter screen appears between the JSON field and the `snprintf`
- Authentication: an administrator session on the device web interface. The record's own client sends a
  session cookie, treats an HTTP 401 as the authentication gate and an HTTP 403 as a permission failure, and
  this advisory publishes that authenticated reading
- Verification: sink-level replication only, marker-versus-control, no live request to device hardware and no
  numeric uid captured at the sink
- Public identifier: none assigned. The research record matched no existing identifier for this defect at the
  time of analysis, and no vendor statement or fix advisory exists in the record

## CVSS Score

- Score: 7.2 High (`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`) - an administrator of the gateway's web
  interface converts an intended firewall-allowlist edit into arbitrary command execution in the `sysman`
  service context, which is the component that owns packet-filter state on the device
- Attack Vector: Network - the REST resource belongs to the web management plane and the chain is a single
  HTTP PATCH over that plane, which the record describes as remotely reachable over HTTP. The published
  vector does not depend on being on the same Layer-2 segment as the gateway
- Attack Complexity: Low - one well-formed authenticated PATCH carries the payload, there is no race, no
  timing window, no memory-corruption groom and no multi-request state machine; the injection is decided by
  a single string comparison-free concatenation
- Privileges Required: High - the resource is gated behind an administrator session on the web interface.
  The record documents no lower-privilege account class with access to this resource, so no principal other
  than the gateway administrator exists to justify a lower value; the finding is an escalation of what that
  credential already purchases, not a way around it
- User Interaction: None - the credential holder drives the request, and the second shell parse happens
  inside the device without any other party's participation
- Scope: Unchanged - the injected command runs on the gateway itself, inside the authority of the component
  whose interface was abused; no crossing into a beyond-device security authority is claimed
- Impact C/I/A: all High - arbitrary command execution in the service that manages the inbound filter yields
  the device's configuration store, the ability to change which source addresses may reach the management
  plane, and control of service availability on a chokepoint device
- Published arithmetic: ISS = 1 - (1-0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; sum 7.107827, rounded up to 7.2
- Rejected reading: the research record's conclusion line prices this chain as
  `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 High. Its arithmetic is self-consistent - ISS 0.914816,
  Impact 5.873119, Exploitability 8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255, sum 8.708373, rounded up to
  8.8 - but it prices the attacker as a Low-privilege principal, and this firmware offers no account class
  below the administrator that can reach the resource. The recorded vector is therefore rejected here and
  the High-privilege vector is published in its place. The score is not a downgrade of the defect: it is the
  same chain described against the authentication model the evidence actually supports
- CWE: CWE-78, OS command injection through a shell-interpreted argument

## Affected Products

- Moxa MGate 5121 series industrial protocol gateway, firmware MGate-5121-series-firmware-v2.0: the build
  analysed end to end at binary level in this research, ARM EABI5, Laputa platform, `sysman` not stripped.
  Affected component: the accessible-IP-list REST resource and the security initialization path that turns
  its entries into `iptables` rules through `system()`
- Moxa MGate 5123, same firmware generation: tier-2 merge at build identity. The `sysman` binary is
  byte-identical to the MGate 5121 one by full MD5 `95a9fceae55f562bf2aba7c780d7b6c0` and by BuildID
  `73aed7c47ab574429b72f38282bfcdb030517d45`, with zero string difference across all C strings, so the same
  resource reaches the same sink through the same code
- Moxa MGate 5192: tier-2 merge at root-cause level only. Its `sysman` is a slightly different build
  (recorded digest beginning `0db5a0a92ab0`), but the root-cause strings are identical and
  `scf_set_accessible_ip_list`, `sys_rest_network_patch` and `send_arp_probe_pkt` are byte-identical to the
  MGate 5121 versions. This is a same-root merge, not a byte-identical one, and it is stated as such
- Not claimed: MGate models outside those three were not surveyed; firmware versions of the 5121 series other
  than the analysed v2.0 image were not obtained or diffed; no other REST resource of `sysman` is claimed
  vulnerable by association, including the neighbouring `sys_rest_network_patch` at `0xe8a4`,
  `sys_rest_ping_get` at `0xa760` and `sys_rest_dos_defense_patch` at `0xe56c` that the same function listing
  exposed. Those were observed, not proven
- Verification boundary, restated for patch scoping: the dynamic evidence is a sink-level replication of the
  recorded `snprintf` plus `system()` construction on an isolated cloud-hosted x86-64 sandbox. No MGate unit
  was driven, no firmware was emulated, and no live HTTP request was sent to device hardware. A vendor
  reproducing this finding should treat the request path as disassembly-derived until they confirm it on
  their own hardware
- Identifier: no CVE identifier is named by the source record for this defect; the record states that no
  known identifier matched it at analysis time, so this advisory publishes it as no identifier assigned

## Impact

- Arbitrary command execution on an industrial protocol gateway, purchased with a credential the attacker was
  already entitled to hold. The injected text runs through `/bin/sh -c` as a sibling of the `iptables` call,
  in the service context that owns packet-filter state, so the finding converts "administrator of the web
  interface" into "operator of the device's operating system"
- Control of the inbound filter, which on this device is the mechanism that decides who may reach the
  management plane at all. The same function that is injectable is the function that writes
  `-A INPUT -s <address>/<mask> -j ACCEPT` rules, so an attacker who can inject there can also add, reorder
  or displace the accept rules that govern administrative reachability. A gateway whose management plane is
  reachable from the plant network can be opened to, or closed against, arbitrary sources
- Lockout and availability impact: because the accessible-IP list is the administrative allowlist, a
  malformed or hostile write can remove the legitimate administrator's own access path to the device, and
  the injected command can stop or restart services in the same context. Recovery may require physical or
  out-of-band access, which on a DIN-rail gateway in a production cell is an operational event
- Exposure of configuration and credential material within the reach of the `sysman` service identity, which
  is the identity that reads `/run/config/system/system.json` and talks to the platform's configuration
  store
- Persistence shaped by the platform rather than claimed here: the address lives in the device configuration
  read at security initialization, so the injected command re-executes whenever that initialization path runs
  again. Whether that survives a reboot, a factory reset or a firmware update was not tested and is not
  claimed
- A repeated trigger surface: the record's own client notes that `sys_man_security_init` rebuilds the rules on
  the next configuration reload, so a stored payload is not a one-shot event but a latent one that fires on
  the schedule the device chooses
- The chain is quiet in product terms. It is an authenticated write to a documented management resource, of
  the same shape as ordinary allowlist maintenance, and it produces no crash, no memory-corruption signature
  and no unusual protocol traffic
- Trust consequence for the product class: an industrial gateway sits at a network boundary that operators
  treat as a security control point. A firewall-editing command injection on that device is not a
  settings-interface defect, it is a defect in the control that the deployment was bought for

## Mitigation / Fix Recommendations

1. Validate the `accessible_ip` (and mask) fields as addresses before they are stored: `inet_pton(AF_INET, ...)`
   for the address, a numeric range check for the prefix length, and a hard reject otherwise. The record's
   own finding is the absence of exactly this call in `scf_set_accessible_ip_list`, so restoring it closes
   the path at the earliest point where the value is still untrusted
2. Remove the shell from the rule-installation path: build the `iptables` invocation as an argument vector and
   execute it with `execve()`-family calls, or manipulate the rule set through `libiptc`/netlink directly.
   `system()` cannot be made safe by quoting the argument, because the defect is that a parser exists at all;
   the durable fix is to stop handing a string to a parser
3. If a shell must remain for one release cycle: single-quote the interpolated address with literal
   single-quote escaping, and assert after construction that the final buffer contains no `;`, `$`, backtick
   or `|` byte, failing the request if the assertion trips. This is a stopgap, not a fix
4. Drop the privilege of the service that performs rule installation. Even with the injection closed, a
   dedicated low-privilege identity for the web-facing handler and a narrowly scoped privileged helper for
   rule changes caps the blast radius of this and any future defect in the same binary
5. Audit the remaining `system()` and `popen()` sites in `sysman`. The sweep that found this chain
   established that `sysman` imports both, and the same function listing exposed more than twenty-five REST
   handlers, several of which manipulate network state. Every site that interpolates request data into a
   command string is the same bug with a different name
6. Add a regression test at the resource level: PATCH `/sys/accessible_ip_list` with an address containing a
   semicolon and assert that the request is rejected or that no shell-out occurs; repeat with a
   command-substitution form and with a backtick form. Run it against the 5121 and the 5123, whose binaries
   are byte-identical, and against the 5192, whose root cause is the same but whose build differs
7. For operators until a patch ships: keep the web management plane off any network that admits untrusted
   stations, treat the administrator credential as an operating-system credential rather than a settings
   password, alert on changes to the accessible-IP list, and verify the list contents after any suspected
   management-plane compromise. Restrict management access at the plant firewall rather than relying on the
   device's own allowlist, which is the component under attack

## References

- https://0day-rubbish.com/blog/accessible-ip-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

No CVE identifier is assigned to this defect by the source record.

---

Written by the 0day Rubbish Research Team.
