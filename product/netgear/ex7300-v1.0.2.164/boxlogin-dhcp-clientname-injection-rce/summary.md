# NETGEAR EX7300 V1.0.2.164 - Unauthenticated boxlogin DHCP Option-12 Hostname Command Injection to Root

Advisory: https://0day-rubbish.com/blog/boxlogin-dhcp-clientname-injection-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

NETGEAR EX7300 is a WiFi extender, and the EX6400 belongs to the same firmware train. The analyzed
release is firmware V1.0.2.164. Its distribution archive, `EX7300-EX6400-V1.0.2.164.zip`, carries the
image `EX7300V1_EX6400V1_V1.0.2.164.img`; the root filesystem inside is squashfs-xz with its
superblock at 0x170080, and the userland is MIPS32 big-endian, uClibc, OpenWrt in layout. The
component at the center of this finding is `/usr/sbin/boxlogin`, md5
`19a2d1553bb7204d6c08e974d46bd2dc`, a MIPS big-endian ET_EXEC object with no section headers,
shipped as the opkg package `boxlogin` Version 4. Its init script `/etc/init.d/boxlogin` carries
`START=60`, so the daemon starts at boot and runs with root authority.

boxlogin is a DHCP observer rather than an administrative service. It consumes LAN-side DHCP frames
and parses them with its own fixed frame offsets. On a DHCPREQUEST - message type 3 in option 53 -
the dispatch function reads option 12, the hostname option, with a byte count taken from the
option's own length field and copies it with `strncpy`; the only byte the copy adds is a terminator.
There is no character allowlist, no escape and no length clamp at the point of use. The same function
also gates the main path on the mere presence of option 54 (the server identifier), computes a
hardware-address string from the frame's chaddr with `ether_sprintf`, and compares that string with
the `bridge_mac` value fetched through the vendor configuration backend, which the record identifies
as a TCP connection to 127.0.0.1:2313. When the client's chaddr differs from bridge_mac - which an
attacker MAC does by construction - the handler formats

    echo <mac> <option-12-hostname> >> /tmp/client_ip_list_tmp

into a 128-byte buffer and passes it to `system()`. `system()` executes the string through
`/bin/sh -c`, so the hostname is parsed a second time, by a shell, and the shell runs with the
identity of boxlogin, which is root. The recorded payload is `a;/bin/touch /tmp/EX7300_C13_TOKEN`:
the semicolon ends the echo statement and the marker command executes; the template's `>>`
redirection attaches to the injected command and creates `/tmp/client_ip_list_tmp`, which is why
that file exists but is empty in the attack run.

Nothing in that path authenticates the sender. The message type, the option-54 value, the client
identifier, the DHCP magic cookie and the chaddr are all fields the sender chooses, and the only
relation the daemon checks between the chaddr and device state is that it must differ from
bridge_mac. The record's attack-surface section states the consequence plainly: the input is any
host's DHCPREQUEST frame, a broadcast suffices, and there is no authentication - the DHCP protocol
is available as soon as a station is on the Ethernet segment or associated to the 802.11 side. The
authentication class of this finding is therefore unauthenticated. No administrator password,
session, token or prior device state is consumed.

The dynamic evidence separates two layers, and the record keeps them separate explicitly. Dynamic
verification ran the original, unmodified vendor binary under `qemu-mips-static` inside a private
network namespace, with a bind-mounted rootfs and a tmpfs `/tmp`; a gdbstub was stopped at main
(0x400d20) after loader relocation, and the registers were set to call the DHCP dispatch function
(0x401628) with a synthetic frame at 0x407fc000, a stack pointer below it and a magic return
address 0x30000000. The frame was VLAN-tagged Ethernet plus IPv4 plus UDP plus a DHCPREQUEST
carrying option 53 = 3, option 54 = 10.0.0.1, option 61, the magic cookie and a chaddr. Two runs
differed only in option 12: the injection payload created the marker and the function returned to
the magic address, while `benign01` created no marker and wrote exactly
`00:00:00:00:00:00 benign01` to `/tmp/client_ip_list_tmp`. The record is candid about transport:
boxlogin's real receive channel is a persistent sniff (netlink/raw) that could not be raised under
qemu-user, so transport arrival was reproduced by seeding the dispatch call from the main
breakpoint rather than by live packet capture; every instruction of the parse-and-execute path,
including the real TCP configuration lookup, actually ran. No physical extender was driven in the
verification.

Two models are covered because they share the image: EX7300v1 and EX6400v1. The record states that
both are in the same zip and the same binary. No other NETGEAR model or firmware version is claimed
by this advisory.

- Component: firmware V1.0.2.164 on the EX7300 (EX7300v1) and EX6400 (EX6400v1) WiFi extenders;
  vulnerable binary `/usr/sbin/boxlogin`, md5 `19a2d1553bb7204d6c08e974d46bd2dc`, MIPS32 big-endian
  ET_EXEC, uClibc; started as root by `/etc/init.d/boxlogin` with `START=60`
- Sink: `sprintf` into a 128-byte stack buffer with the format
  `echo %s %s >> /tmp/client_ip_list_tmp`, followed by `system()`, which runs the string through
  `/bin/sh -c`; the hostname is the second `%s`; the documented injection primitives are `a;<cmd>`,
  `$(...)` and backticks
- Source: DHCP option 12 (hostname) from a DHCPREQUEST (option 53 = 3); the value is copied with
  `strncpy` using the option length byte, with no allowlist or escaping; option 54 is a presence
  gate and the chaddr comparison is an inequality gate
- Sister sinks, same handler and same packet: the DHCPACK branch's
  `echo %s %s >> /tmp/client_ip_list` and the
  `sh /usr/sbin/update_arp %s connected/arp_device %s boxlogin &` concatenation; the record treats
  them as the same root cause, not as separate findings
- Identifier: no identifier assigned; the record names no vulnerability identifier for this issue

## CVSS Score

- Score: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8 (Critical) - a single unauthenticated
  DHCP frame reaches an OS command line executed as root, so the attacker obtains full control of
  the device's confidentiality, integrity and availability
- Attack Vector: Network - the injected value is carried in a network datagram processed by the
  extender's LAN-side daemon; no local console, file access or process capability is a precondition.
  The record's own attack-surface description is a LAN-adjacent broadcast DHCPREQUEST; this advisory
  does not claim any wide-area exposure of a management interface
- Attack Complexity: Low - one well-formed DHCPREQUEST frame; no race, no timing window, no memory
  groom, no multi-step state machine
- Privileges Required: None - the path contains no session, credential, token or signed
  configuration; option 54 is tested only for presence, and the sender chooses its value; the
  chaddr is likewise sender-chosen and is only required to differ from bridge_mac. The verification
  frame itself used a sender-chosen client MAC and option 54 = 10.0.0.1
- User Interaction: None - the attacker emits the frame; no victim action is required
- Scope: Unchanged - the substituted command runs inside the extender, in the authority of the
  boxlogin process whose interface is abused; no crossing into a separate security authority is
  claimed
- Impact C/I/A: all High - command execution with the daemon's root authority yields the device's
  configuration and credential material, the ability to reconfigure its network behaviour, and
  arbitrary service disruption
- CWE: CWE-78

The published arithmetic: ISS = 1 - (1-0.56)^3 = 0.914816; Impact (scope unchanged) = 6.42 x
0.914816 = 5.873119; Exploitability = 8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.887043; sum 9.760162,
rounded up to 9.8.

Rejected reading: an authenticated reading that mistakes the option-54 presence gate for an
authorization check would assign High privileges, `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` =
7.2 High. Its arithmetic: ISS 0.914816; Impact 5.873119; Exploitability = 8.22 x 0.85 x 0.77 x 0.27
x 0.85 = 1.234708; sum 7.107827, rounded up to 7.2. The reading is rejected because the record's
disassembly shows option 54 is checked for existence only - the beqz at 0x401748 bypasses to
0x4018a0 and the paths reconverge - the frame's sender supplies that option, and the chaddr is
compared only for inequality against bridge_mac. There is no principal in the exchange to require
privileges from.

## Affected Products

- NETGEAR EX7300 (EX7300v1) WiFi extender, firmware V1.0.2.164; image
  `EX7300V1_EX6400V1_V1.0.2.164.img` from `EX7300-EX6400-V1.0.2.164.zip`; MIPS32 big-endian,
  uClibc, OpenWrt layout, squashfs-xz rootfs at offset 0x170080; vulnerable component
  `/usr/sbin/boxlogin` (md5 `19a2d1553bb7204d6c08e974d46bd2dc`), opkg package `boxlogin` Version 4,
  started at boot by `/etc/init.d/boxlogin` (`START=60`) as root
- NETGEAR EX6400 (EX6400v1) WiFi extender, same firmware train; the record identifies it as sharing
  the zip, the image and the binary with the EX7300v1. It is covered by the same root cause and the
  same digest, not by inference from a hardware generation
- Not claimed: other models and other firmware versions. The record's scope is this two-model train;
  no other NETGEAR product or release is asserted here
- Verification method and its boundary: the handler, the option parsing, the gates and the sink were
  established from the shipped image's disassembly; execution evidence comes from the original,
  unmodified binary under `qemu-mips-static` in an isolated network namespace and tmpfs, with the
  dispatch function called from a gdbstub main breakpoint using a synthetic frame, plus a benign
  control that differed only in option 12. No physical extender was driven and no live DHCP frame
  was captured from device hardware, so transport-level delivery is not claimed as device-observed;
  the record says the daemon's persistent netlink/raw sniff cannot be raised under qemu-user, and
  that the dispatch call was reproduced exactly
- Privilege ceiling: arbitrary command execution as root, the identity the init script starts
  boxlogin with. Not reached and not claimed: persistence across factory reset or reflash,
  radio-side effects, and the separate stack-overflow primitive the record notes for overlong
  hostnames (it states the 128-byte sprintf target and a stable injection window of roughly 79
  bytes, and does not explore the overflow)

## Impact

- Complete compromise of the extender by an attacker who needs no credential: boxlogin runs as
  root, and the hostname string is interpolated into a command executed by `/bin/sh -c`, so the
  attacker obtains a root shell on the device
- One frame: the record states that a single unauthenticated DHCP request from the LAN triggers the
  command, and that a broadcast suffices. There is no session to obtain, no password to change or
  reuse and no user interaction to arrange
- Full control of the device's configuration and secrets within root's filesystem scope, including
  the configuration backend the daemon itself reads (the record shows it fetching `bridge_mac` over
  127.0.0.1:2313)
- Reconfiguration of the extender's network role: as root the attacker controls the interfaces,
  routing, bridging, DNS and firewall semantics available on the platform, and can therefore
  redirect or observe LAN traffic
- Persistence and expansion at will: with root command execution the record notes there is no
  second gate to a reverse shell or to writing `authorized_keys`; availability can be destroyed by
  command choice or by the very redirection and list files the sink manipulates
- Silent in product terms: the trigger is an ordinary DHCPREQUEST carrying a hostname,
  indistinguishable in shape from normal client traffic; no crash and no memory corruption is
  required for this chain

## Mitigation / Fix Recommendations

1. Apply an allowlist to option 12 before any use: restrict the hostname to `[A-Za-z0-9._-]` and
   reject everything else. The record's first recommendation is exactly this character-class
   allowlist; a blocklist is not acceptable here because the sink's shell grammar admits several
   primitives
2. Remove `system()` from the list-update path: replace the `system("echo ...")` construction with
   `fopen`/`fprintf` writes to `/tmp/client_ip_list_tmp` (or an equivalent file API), so no shell
   ever parses the hostname. The record names this as the second half of the fix
3. Fix the 128-byte `sprintf` stack buffer at the same time: the record notes that an overlong
   hostname reaches a stack overflow in the same `sprintf`, so a length bound and a bounded
   formatter belong in the same patch as the allowlist
4. Fix the sister constructions in the same function: the DHCPACK branch's
   `echo %s %s >> /tmp/client_ip_list` and the `sh /usr/sbin/update_arp ...` concatenation share the
   root cause and must receive the same allowlist, the same removal of shell parsing and the same
   buffer bound
5. Regression-test the exact shape: send a DHCPREQUEST with `option 12 = a;/bin/true` and assert
   that the shell does not run the trailing command, and separately send an overlong hostname and
   assert the bounded write; run the test on both models in the train
6. Until a fixed firmware is available: treat every station on the extender's LAN segment as able to
   trigger this with a single frame, and do not rely on administrative credentials, session state or
   DHCP server configuration as a boundary. Where possible, segment untrusted clients away from the
   extender's primary LAN and watch the sink artifacts (`/tmp/client_ip_list_tmp`,
   `/tmp/client_ip_list`) for hostname fields containing shell metacharacters
7. Defence in depth: if the platform permits, run the DHCP observer with less than full root
   privilege, so that the same class of bug in this daemon no longer maps directly to device-root
   compromise; this does not replace the input handling fix

## References

- https://0day-rubbish.com/blog/boxlogin-dhcp-clientname-injection-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---

Written by the 0day Rubbish Research Team.
