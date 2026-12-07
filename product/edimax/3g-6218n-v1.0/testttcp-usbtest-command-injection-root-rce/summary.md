# Edimax 3G-6218n v1.0 - TestTTCP Handler usbtest.sh Command Injection Executing as the Root Web Daemon

Advisory: https://0day-rubbish.com/blog/testttcp-usbtest-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

The Edimax 3G-6218n is a 3G wireless router from Edimax Technology Co., Ltd., a Taiwan-based
networking vendor, shipped as closed-source firmware. The image analysed for this advisory is
firmware v1.0. Its entire management interface is served by one embedded HTTP daemon, `bin/webs`:
a GoAhead-Webs server built as a 32-bit big-endian MIPS ELF, dynamically linked against uClibc,
stripped of symbols, and started at boot as root (the boot script `etc/profile` launches it at
line 147, and the image's own passwd table maps uid 0 to root). The daemon publishes the vendor's
form-handler API: every handler is registered through `websFormDefine` and answered under
`/goform/`, and the research record counts roughly thirty of them, among them `TestTTCP`, the
diagnostic `formSysCmd`, the L2TP, PPPoE, PPTP and WAN TCP/IP setup handlers, `dhcpClientList` and
`formConnectionSetting`, alongside a set of static `.asp` pages.

The `TestTTCP` handler launches a TTCP throughput test over a USB-attached network adapter, and it
takes its configuration from four request fields. It is registered as
`websFormDefine("TestTTCP", TestTTCP)` from `main` at `0x406284`-`0x40628c`, and implemented at
`0x426bb0` (symbol `sym.TestTTCP` in the stripped image). Inside it, four values are read with
`websGetVar` at `0x426bc4`, `0x426be4`, `0x426c04` and `0x426c24`, from the parameter-name strings
`localip`, `host`, `length` and `number` at `0x46e508`, `0x46e510`, `0x46e518` and `0x46e520`, and
parked in registers s4, s3, s2 and s0. `websGetVar` hands back the request value verbatim. The
handler then formats one string with `sprintf` at `0x426c9c`, into a 100-byte stack buffer at
`sp+0x20`, using the format `"/bin/usbtest.sh %s %s %s %s &"` whose constant lives at `0x46e554`,
and passes that same buffer to `system` at `0x426cd0`.

No validation whatsoever sits between those two calls. The disassembly review found no `isdigit`,
no `inet_addr`, no length check, no character filter and no escaping, and none of the four `%s`
conversions is wrapped in quotes. Because `system()` executes through `/bin/sh -c`, the buffer is
parsed a second time by a shell that was never told the fields were data. A semicolon in any one of
the four fields therefore ends the intended command and starts another one. The worked payload is
`host` = `x;id>/tmp/marker_3g6218_ttcp;#`, which turns the command into three statements: the
`/bin/usbtest.sh` segment fails harmlessly (the script is absent from the rootfs, which carries only
`rftest.sh` and `rftest_old.sh`), the injected segment runs as root, and the trailing fields plus
the `&` are commented out. The missing script is not a mitigation; the shell has already received
the whole string.

Authentication class: Authenticated: an administrator session on the router's web
interface. The gate is the GoAhead user-management `"/"` access limit that `set_user_profile`
registers from `main` at `0x405984` - `umAddAccessLimit("/", method 1, privilege 0,
"administrators")` at `0x465460`-`0x46546c` - combined with the global password protection
`websSetPassword` installs from `main` at `0x40586c`, using the password held in the configuration
structure at `[v0-0x2fac]`. `websSecurityHandler`, registered for the empty URL, consequently
examines every request; `umGetAccessLimit("/")` returns non-NULL, so the framework's no-limit
bypass does not apply and an unauthenticated request is answered with 401. The record's inventory
of reachable unauthenticated handlers is zero. The device also ships the default administrator
credentials `admin`/`admin`, which the research record files as a separate CWE-798 finding and
explicitly does not use as the vector for this chain; this advisory keeps that separation.

The verification boundary must be stated exactly, because it is narrower than an end-to-end
detonation. The dynamic half of this research ran at the sink: the recorded run rebuilt the exact
string `sprintf` produces and handed it to a native `/bin/sh -c` on an isolated cloud-hosted
Ubuntu x86-64 sandbox, executed as root (uid 0) to mirror the identity `bin/webs` runs under. The
device's own shell could not carry the proof, because the MIPS busybox in the extracted rootfs
raises SIGBUS under `qemu-mips-static`, a tooling limitation rather than a property of the
vulnerability, so the shell semantics were taken from the POSIX definition of `system()` as
`/bin/sh -c <string>` rather than from the device's busybox. No HTTP request was ever fired at a physical
router. Everything on the request side - the dispatch path, the four parameter names, the absence
of sanitisation, the format string and both sink addresses - is established by disassembly of
`bin/webs` (SHA256 `02b3d73f102bff675d68e87826ccf19377d7bf0aa3a36d34d7b18abf63ed5c70`), while the
injection behaviour is established by the replication. Three runs anchor the result: the payload in
the `host` slot produced a marker containing `uid=0(root) gid=0(root) groups=0(root)`; the benign
value `1.2.3.4`, identical in every other respect, produced no marker at all; and the payload moved
into the `number` slot produced the same root marker, confirming that all four fields are live.

- Component: the `/goform/TestTTCP` form handler of the GoAhead-Webs daemon `bin/webs` in firmware
  v1.0 for the MIPS 32-bit big-endian platform (uClibc, stripped, SHA256
  `02b3d73f102bff675d68e87826ccf19377d7bf0aa3a36d34d7b18abf63ed5c70`), running as root
- Sink: `sprintf` at `0x426c9c` into a 100-byte stack buffer, immediately followed by `system` at
  `0x426cd0` on that buffer, i.e. execution through `/bin/sh -c`
- Source: the four request fields `localip`, `host`, `length` and `number`, read through
  `websGetVar` and interpolated unquoted into the command string
- Sanitisation: none - no character filter, no escaping, no length or format validation on the
  request path before `system()`
- Authentication: administrator session only, enforced by the `"/"` access limit plus the
  framework password handler; there is no lower-privileged account tier that reaches the handler
- Observed identity: `uid=0(root) gid=0(root) groups=0(root)` from the injected marker under the
  sink-level replication
- Verification: firmware-level disassembly for the request path, sink-level replication for the
  execution behaviour; no live device HTTP request was performed

## CVSS Score

- Score: 7.2 High (`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`). Arithmetic: ISS = 1 - (1-0.56)^3
  = 0.914816; Impact (Scope Unchanged) = 6.42 x 0.914816 = 5.873119; Exploitability = 8.22 x 0.85 x
  0.77 x 0.27 x 0.85 = 1.234708; sum 7.107826, rounded up to the next tenth - 7.2
- Attack Vector: Network - the vulnerable component is the daemon's HTTP service on port 80, which
  the boot script starts by default, so the exploit is a single request over an IP network rather
  than an interaction with a local device
- Attack Complexity: Low - one well-formed authenticated form submission with a semicolon in one
  field; no race, no timing window, no memory-layout grooming and no multi-step state machine
- Privileges Required: High - the handler is behind the framework `"/"` access limit, so the
  attacker must hold a valid administrator session on the web interface. No secondary account class
  with access to the handler exists in the analysed image, which is why no lower value can be
  justified from this evidence
- User Interaction: None - the credential holder issues the request directly; no victim action,
  no planted link and no social step is involved
- Scope: Unchanged - the injected command runs inside the router itself, under the authority of the
  component whose interface was abused; nothing beyond the device's own security authority is
  claimed
- Impact C/I/A: all High - root command execution on the appliance yields its complete
  configuration store, control of its routing, firewall and DNS behaviour, and total control of
  service availability
- CWE: CWE-78 (improper neutralisation of special elements used in an OS command). The record
  names no other class for this chain; its default-credential observation (CWE-798) and the
  reachable diagnostic page (CWE-489) are filed separately and are not part of this finding
- Identifier: no identifier assigned. The research record's sweep of the public vulnerability
  record returned no CVE naming this handler, this parameter set or this sink, and this advisory
  assigns none

A rejected reading belongs beside the published one, in its own paragraph. The research record
notes that if the factory administrator credential is left unchanged, the privilege metric would
collapse and the score would rise to `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8
Critical, whose arithmetic is ISS 0.914816, Impact 5.873119, Exploitability 8.22 x 0.85 x 0.77 x
0.85 x 0.85 = 3.887043, sum 9.760161, rounded up to 9.8. That reading is rejected here. It
describes a different vulnerability: an unauthenticated attacker who logs in with factory
credentials is exercising a default-credential weakness, not the command injection behind the
authentication boundary, and the record files that weakness separately. The injection documented
above survives an administrator password change intact - it consumes a legitimate session rather
than manufacturing one - so 9.8 is not available for this chain and must never be quoted as its
headline rating.

## Affected Products

- Edimax 3G-6218n 3G wireless router, firmware v1.0 - the version analysed end to end at binary
  level here. Platform: 32-bit big-endian MIPS, uClibc, stripped. Affected component: the
  `TestTTCP` form handler of `bin/webs` (SHA256
  `02b3d73f102bff675d68e87826ccf19377d7bf0aa3a36d34d7b18abf63ed5c70`), published at
  `/goform/TestTTCP` and reachable only behind the administrator session
- Root filesystem provenance: the examined rootfs was extracted from the vendor firmware image as a
  SquashFS v2 little-endian volume at offset `0x110000`; the analyses of the handler, the
  registration call and the authentication gate all refer to that extraction
- Not claimed: other Edimax models, other firmware revisions of the 3G-6218n, and sibling
  GoAhead-Webs builds for other Edimax products were not analysed here. The research record
  establishes independence from its earlier Edimax work on other products precisely because those
  devices run different HTTP frameworks - boa on the AR-7167WnA, lighttpd on the IC-3116W, and a
  different daemon again on the BR-6478GN - none of which shares this binary or this handler
- Verification method and its boundary: the request path, the parameter extraction, the missing
  sanitisation and the two sink addresses were established by disassembling the shipped `bin/webs`;
  the execution behaviour was established by a sink-level replication - the exact `sprintf` output
  executed through a native `/bin/sh -c` as root on an isolated cloud-hosted x86-64 sandbox - in
  which the injected `host` slot and the injected `number` slot each produced a marker containing
  `uid=0(root) gid=0(root) groups=0(root)` and a benign `host` value produced none. No physical
  router was driven during verification and no live HTTP request was fired at device hardware; the
  device's MIPS busybox raises SIGBUS under `qemu-mips-static`, so the device shell itself was not
  used to execute the sink string
- Privilege ceiling: arbitrary command execution as root on the router, which is the identity the
  boot script gives `bin/webs`. Not reached and not claimed: escape from the router to attached
  hosts, persistence across a factory reset or reflash, and any memory-corruption primitive. There
  is no buffer overflow in this chain and none is needed: the 100-byte stack buffer is a bound on
  the formatted command, and the defect is purely the metacharacter gap on the request path

## Impact

- Complete operating-system compromise of the router by a credential holder who was only ever
  meant to hold the web console: the handler returns the full authority of the root daemon, which
  is everything the device can do, not a subset of what the management interface advertises
- Exposure of every secret the device holds, within the readable filesystem scope of uid 0 - the
  configuration store, the administrator credential itself, any WAN or 3G credentials the image
  retains, and the values the daemon keeps in memory
- Control of the network's chokepoint: an attacker with root on the device can reconfigure
  interfaces, routes, the firewall and the DNS resolver the LAN depends on, which converts the
  router into an interior attack position against every host behind it
- Persistence consistent with root command execution on an embedded Linux system - startup hooks,
  accounts, scheduled work within the writable filesystem - to the exact limit of that filesystem;
  what survives a factory reset or reflash was not tested and is not claimed
- Availability impact at will, coarse (reboot, service control from the shell) or surgical
  (deleting or corrupting configuration and filesystem state)
- The chain is quiet in product terms: one authenticated form submission inside a legitimate
  diagnostic action, with no malformed-packet signature, no crash and no log line that an ordinary
  management request would not produce
- The finding changes what the administrator credential means: it stops being "operator of a
  settings interface" and becomes "de facto uid 0 on the network's chokepoint device", which is a
  material escalation of what a leaked web password previously bought an attacker

## Mitigation / Fix Recommendations

1. Remove the shell from the handler entirely: replace the `sprintf` plus `system` construction
   with an `execve`-family call and an argument array, so that `host`, `length` and `number` become
   individual arguments rather than text inside a command line. This closes the class on this
   surface instead of chasing today's metacharacter set
2. If the external `/bin/usbtest.sh` helper must stay, invoke it with a path-qualified argument
   array and no shell; a script that is expected on the filesystem should be checked for existence
   at start-up rather than discovered missing at request time
3. Validate the four fields against their meaning before any use: `host` and `localip` as parsed IP
   literals, `length` and `number` as bounded integers with `strtol`-style range checks. Reject on
   failure rather than substituting a default. An allowlist of address and integer syntax is the
   only durable form of this control, because a blocklist of shell characters is provably
   incomplete
4. If a shell-based implementation must survive one release cycle, single-quote every interpolated
   value with literal single-quote escaping, and assert after construction that the command string
   contains none of `;`, `&`, `|`, `$`, the backtick, both parentheses, the redirection operators
   and the newline; fail the request on assertion
5. Drop web-stack privilege: `bin/webs` runs as root only because the boot script starts it that
   way. A dedicated unprivileged identity for the daemon, with the few device nodes and files the
   diagnostics genuinely need, would not fix the injection but would cap the blast radius of this
   and of every future web-plane defect in the image
6. Audit the whole handler family for the same pattern, not just this function: the record counts
   roughly thirty `websFormDefine` handlers in this binary, including the diagnostic `formSysCmd`
   page (a CWE-489 observation in its own right) and the L2TP, PPPoE, PPTP and WAN setup handlers,
   and any of them that builds a command from request fields inherits this defect
7. Until a patch ships: treat the router's administrator credential as the security boundary it is,
   keep the management interface off any wide-area-facing address, change the factory credential
   even though it is not this chain's vector, and disable or filter `/goform/` diagnostics where
   the deployment does not use them. A `/goform/TestTTCP` submission containing a semicolon, a
   backtick or a redirection in any of the four fields should be treated as a
   command-execution indicator rather than as a malformed diagnostic request

## References

- https://0day-rubbish.com/blog/testttcp-usbtest-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---
Written by the 0day Rubbish Research Team.
