# Moxa MGate 5121 series industrial protocol gateway MGate-5121-series-firmware-v2.0 - Accessible IP List Command Injection via iptables system()

Advisory: https://0day-rubbish.com/blog/accessible-ip-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

> **Update - vendor response:** The vendor has investigated these findings and determined that the product is not affected. Moxa's testing on physical MGate 5121 devices running firmware v2.0, together with a review of the source, found the functions involved reachable only with valid authentication and appropriate privileges, and could not reproduce command injection through the inputs described in this advisory. The vendor's statement is reproduced here for the record; the original research below is unchanged.

## 1. Overview

The MGate 5121 series is an industrial protocol gateway from Moxa, an industrial-networking vendor. The
research record identifies the analysed unit as a Modbus gateway and dates the image it examined to firmware
MGate-5121-series-firmware-v2.0. The image is an embedded Linux build for ARM EABI5 on the vendor's Laputa
platform, and it extracts to a squashfs root containing busybox, bash, a web server and a set of vendor
binaries. The two components that matter for this finding sit in the web tier: the front end is
`/usr/bin/civetweb`, an MIT-licensed open-source server, and the back end is `/usr/bin/sysman`, a 105 KB,
not stripped Moxa binary that registers and services the device's REST API.

That split determined where the research looked. CivetWeb is open-source software with a public history of its
own, so a defect inside it would not be a Moxa finding; the record excludes it on exactly that ground. What
remains is `sysman`, the vendor's closed-source handler, and the record's disassembly of it is unusually
legible because the binary was not stripped: function names, sizes and boundaries survive the build. The
function listing exposes the REST registration surface directly - `sys_rest_accessible_ip_list_patch` at
`0xdb64` (708 bytes), `sys_rest_accessible_ip_list_get` at `0xac68` (476 bytes), `sys_rest_network_patch` at
`0xe8a4` (1356 bytes), `sys_rest_ping_get` at `0xa760` (372 bytes), `sys_rest_dos_defense_patch` at `0xe56c`
(750 bytes) among more than twenty-five endpoints. The accessible-IP-list pair is the subject of this
advisory.

The chain is short. The resource `/sys/accessible_ip_list` accepts a PATCH whose JSON body carries an address
string. The handler stores that string in the device configuration without validating it as an address. A
security initialization function later reads the list back and builds one `iptables` command per entry with
`snprintf` and executes each one through `system()`. Because `system()` hands the string to `/bin/sh -c`, the
stored address is parsed a second time by a shell, and a semicolon inside it ends the `iptables` invocation
early, leaving the remainder to run as an independent command.

```
firmware : MGate-5121-series-firmware-v2.0  ->  squashfs-root
arch     : ARM EABI5, embedded Linux, Laputa platform
shell    : busybox, bash
web      : /usr/bin/civetweb      MIT, out of scope
backend  : /usr/bin/sysman        105 KB, not stripped, REST API handler
config   : /run/config/system/system.json
```

This document reconstructs that chain from the record: the authentication boundary that gates the resource,
the attack surface that the binary exposes, the sink and the source in disassembly terms, the data flow
between them, the payload the record used, and the dynamic verification that was actually performed. It also
states the limits of that verification, because the dynamic evidence is a sink-level replication rather than
a live exploit against gateway hardware, and the difference matters to anyone reproducing or patching this.

## 2. Vulnerability Summary

| Field | Value |
|---|---|
| Product | Moxa MGate 5121 series industrial protocol gateway |
| Firmware | MGate-5121-series-firmware-v2.0 (ARM EABI5, Laputa platform) |
| Component | `sysman`, the Moxa closed-source REST API handler at `/usr/bin/sysman` |
| Resource | `PATCH /sys/accessible_ip_list` |
| Handler | `sys_rest_accessible_ip_list_patch` at `0xdb64` (708 bytes) |
| Setter | `scf_set_accessible_ip_list` at `0x6044` (368 bytes) |
| Parameter | JSON field `accessible_ip` (companion `accessible_ip_enable`) |
| Storage | `/run/config/system/system.json` |
| Sink | `system()` inside `sys_man_security_init` at `0x8b00` |
| Construction | `snprintf(buf, 256, "%s -A INPUT -s %s/%s -j ACCEPT", "/sbin/iptables", ip, mask)` |
| Sanitization | none recorded: no `inet_pton`, no `inet_addr`, no metacharacter screen |
| Authentication | administrator session on the device web interface |
| CWE | CWE-78 |
| CVSS | 7.2 High (`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`) |
| Identifier | none assigned |
| Verification | sink-level replication, marker versus control |

The mechanism is a metacharacter breakout across two parsers. The first parser is the JSON reader inside
`sys_rest_accessible_ip_list_patch`; it does nothing but extract a string. The second parser is the shell
started by `system()` inside `sys_man_security_init`; it does what a shell does with a semicolon. Between
them sits a configuration store that preserves the string byte for byte, so there is no place where the
value is interpreted as an address and rejected for not being one. The setter function's name advertises
that it is the write path for the accessible-IP list, and the record's disassembly of it shows the absence
of both `inet_pton` and `inet_addr`, which are the standard ways a C program asserts "this string is an
address before I keep it".

The defect therefore cannot be described as a validation bug in the abstract. It is a specific missing call
at a specific boundary, followed by a specific execution interface that reinterprets the value. Two
preconditions hold the chain together. First, the attacker must be able to write the accessible-IP list,
which requires a session on the management interface. Second, the security initialization path must run
again after the write, which the record's own client expects to happen on the next configuration reload
rather than synchronously inside the PATCH request.

## 3. Authentication Boundary

The resource lives on the device's web management plane. To PATCH it, a caller needs an administrator
session, and the record's client models that requirement explicitly: it takes a session cookie as an
argument, sends it in a `Cookie` header, and distinguishes an HTTP 401 response as "authentication
required" from an HTTP 403 response as a permission failure. That is the shape of a management API that
fails closed: without a session the request does not reach the handler, and with a session the handler
treats the caller as the gateway administrator.

This advisory publishes the authenticated reading. The research record's own summary line labels the chain
as unauthenticated, and that label does not survive contact with the record's other two artefacts: the
exploit client requires a session cookie and treats 401 as the gate, and the recorded CVSS vector prices the
attacker at Low privileges, a value that exists only if some lower-privileged principal can reach the
resource. Neither artefact supports an unauthenticated claim, so the boundary stated here is the one the
evidence shows, and the score is recomputed against it. There is no default-credential component in this
chain, no authentication bypass, and no path from an unauthenticated position to the handler.

The boundary does not soften the impact, and it is worth being precise about why. The gateway administrator
is an operator of a settings interface, not an operating-system user. This finding changes what that
credential buys: a session that was meant to edit firewall allowlists also yields arbitrary command
execution in the service that owns packet-filter state. The relevant threat actors are the ones who
legitimately hold that credential - an owner, a delegated plant administrator, a systems integrator, a
managed-service operator - plus anyone who has obtained it by other means, for whom this is the step from
"web console" to "device shell". The patch scoping consequence is that rotating the administrator password
is not a mitigation; it only removes one class of attacker while leaving the defect intact for the others.

One further boundary property deserves statement. The write and the execution are separated in time: the
PATCH stores the value, and `sys_man_security_init` executes it when the security initialization path next
runs. The record's client describes that as "on the next config reload". The exact trigger - which request,
which timer, whether a reboot is sufficient - was not measured, so this advisory does not claim a specific
one. What is claimed is that a stored payload reaches the sink whenever the initialization path runs, which
makes the finding a latent execution primitive rather than a single-shot one.

## 4. Attack Surface

The device's HTTP surface is split between an open-source server and a vendor handler. CivetWeb terminates
HTTP and forwards the REST resources to `sysman`; the record excludes CivetWeb from the finding on the
grounds that it is MIT-licensed upstream code, so a vulnerability inside it would not be Moxa's to fix. That
leaves `sysman`, and the useful property of `sysman` is that it was shipped not stripped. Function symbols
survive, which converts what would otherwise be a long reverse-engineering exercise into a matter of reading
a registration table.

The registration table is the attack surface inventory. The record's function listing shows the REST callback
family and its sizes, and the sizes are informative in themselves: a 708-byte PATCH handler is a thin
wrapper, while a 1356-byte network handler is doing real work. The listing also shows that the device
exposes far more than the accessible-IP list - ping, DoS defence, network configuration and more than twenty
other resources were registered in the same table.

| Symbol | Address | Size | Role |
|---|---|---|---|
| `sys_rest_accessible_ip_list_patch` | `0xdb64` | 708 bytes | REST PATCH handler for the accessible-IP list |
| `sys_rest_accessible_ip_list_get` | `0xac68` | 476 bytes | REST GET handler for the same list |
| `sys_rest_network_patch` | `0xe8a4` | 1356 bytes | REST PATCH handler for network configuration |
| `sys_rest_ping_get` | `0xa760` | 372 bytes | REST GET handler for the ping utility |
| `sys_rest_dos_defense_patch` | `0xe56c` | 750 bytes | REST PATCH handler for DoS defence settings |

The surface narrowed to the accessible-IP list for a specific reason: it is the resource whose stored value
is later interpolated into a command string. The neighbouring handlers were observed during the same sweep
and are named here because patch scoping should consider them, but none of them is claimed vulnerable. The
record establishes a sink only in the security initialization path that consumes the accessible-IP list, and
that is the only chain this advisory asserts.

The surface also has a component beyond the HTTP plane: the configuration store. `sysman` writes the list to
`/run/config/system/system.json` and reads it back from there. Any other path that can write that file - a
second REST resource, a local process, a provisioning interface - would reach the same sink without going
through the PATCH handler at all. The record does not enumerate such paths and this advisory does not claim
one exists; it is listed as the natural next question for anyone continuing this work.

## 5. Sink Identification

The sink is a `system()` call in `sys_man_security_init` at `0x8b00`. The record pins it with four
independent pieces of evidence, which is what makes the identification solid rather than inferred from
naming alone.

First, the format string sits at `.rodata` `0x11b44` and reads `%s -A INPUT -s %s/%s -j ACCEPT`. Second, the
rule binary path `/sbin/iptables` sits at `.rodata` `0x11594` and is the first substitution. Third, the
`system()` import is present in the PLT at `0x2898`, and the surrounding code carries the error string
`%s, %s line: %d system failed` at `.rodata` `0x10698`, which is the signature of a call site that reports
failures. Fourth, the build path `/builds/moxa/ibg/software/platform/laputa/system/src/bin/sys_iptables.c`
sits at `.rodata` `0x11768`, which places the code in Moxa's own iptables helper source file - the vendor's
code, not a library's.

```
.rodata 0x11b44  "%s -A INPUT -s %s/%s -j ACCEPT"
.rodata 0x11594  "/sbin/iptables"
.rodata 0x10698  "%s, %s line: %d system failed\n"
.rodata 0x11768  "/builds/moxa/ibg/software/platform/laputa/system/src/bin/sys_iptables.c"
sym.imp.system  @ 0x2898 (PLT)
sym.imp.popen   @ 0x2d84 (PLT)
```

The argument order recorded is: first substitution the `iptables` path, second the configured address, third
the mask. Reconstructed as C, with the buffer size the record reports, the call site is:

```c
char buf[256];
snprintf(buf, sizeof(buf), "%s -A INPUT -s %s/%s -j ACCEPT",
         "/sbin/iptables", accessible_ip, mask);
system(buf);
```

Three properties of that snippet carry the whole finding. The address is interpolated into a string literal
without quoting. The finished string goes to `system()`, which is defined as a request to `/bin/sh -c`, so
the shell parses it again. And the three substitutions are positional and unescaped, so any byte the
attacker placed in the address field arrives at the shell with its shell meaning intact. The trailing
`/%s` is not a defence either: it lands after the attacker's terminator and is parsed as the start of the
next command word, which is why the recorded payload ends with a semicolon that leaves the mask fragment
stranded as a doomed command rather than as an appendage to the injected one.

`popen()` is also imported at `0x2d84`, and the record's full-firmware sweep found both imports in `sysman`.
That matters for remediation scope rather than for this finding: the chain established here is the
`system()` sink, and the `popen()` import is evidence that the same binary contains a second family of
shell-outs that this advisory does not characterise.

## 6. Source Identification

The source is the JSON field `accessible_ip` in the body of a PATCH to `/sys/accessible_ip_list`. The
record's client sends it alongside `accessible_ip_enable`, a boolean that appears to arm the list:

```http
PATCH /sys/accessible_ip_list HTTP/1.1
Host: <gateway>
Content-Type: application/json
Cookie: <administrator session>

{"accessible_ip": "1.2.3.4;echo VULN_RCE > /tmp/rce_vuln_marker.txt;", "accessible_ip_enable": true}
```

The handler `sys_rest_accessible_ip_list_patch` at `0xdb64` (708 bytes) parses that body and calls
`scf_set_accessible_ip_list` at `0x6044` (368 bytes). The setter's job is to persist the list into
`/run/config/system/system.json`, and the record's disassembly of it establishes the negative that defines
this vulnerability: there is no `inet_pton` call and no `inet_addr` call anywhere in the function. The
record states the same fact twice, once as an observation from the disassembly and once as the conclusion
of the data-flow trace, which is the right amount of emphasis for a finding that is entirely about an
absent check.

Nothing in the recorded path filters shell metacharacters either. There is no blocklist, no allowlist, no
length clamp reported between the JSON field and the `snprintf`. The value that the administrator supplies
is the value that reaches the shell, minus nothing.

Two details of the source are not established by the record and are not asserted here. The third
substitution, the mask, comes from somewhere in the device's configuration, but the record does not identify
which field or whether it is itself attacker-influenced. And the record does not describe how the JSON
reader handles malformed or oversized input beyond the behaviour observed in the replication; the payload
used is well-formed JSON containing a hostile string, which is the case that matters.

## 7. Data Flow

The flow has six steps and one timing gap.

1. An administrator session issues `PATCH /sys/accessible_ip_list` with a JSON body whose `accessible_ip`
   field contains a semicolon and a command.
2. `sys_rest_accessible_ip_list_patch` at `0xdb64` parses the body and calls `scf_set_accessible_ip_list` at
   `0x6044`.
3. The setter writes the string into `/run/config/system/system.json` with no `inet_pton`/`inet_addr`
   validation and no metacharacter screen.
4. The security initialization path runs again. `sys_man_security_init` at `0x8b00` reads the list from the
   configuration store.
5. For each entry it calls `snprintf(buf, 256, "%s -A INPUT -s %s/%s -j ACCEPT", "/sbin/iptables", ip, mask)`,
   producing a command string that contains the attacker's semicolon.
6. It calls `system()`, which runs `/bin/sh -c` on that string. The shell executes `iptables ... -s 1.2.3.4`,
   then the injected command, then attempts to execute the stranded `/32` fragment and fails on it.

```json
{
  "accessible_ip": "1.2.3.4;echo VULN_RCE > /tmp/rce_vuln_marker.txt;",
  "accessible_ip_enable": true
}
```

The timing gap sits between steps 3 and 4. The PATCH does not itself execute anything; it stores. The
execution happens when the security initialization path next runs, which the record's client describes as
the next configuration reload. That is why the exploit is a two-beat operation in practice: a request that
plants the value, and a device-side event that consumes it. From the attacker's point of view the second
beat requires no further access, which is what makes a single authenticated write sufficient.

The flow also explains why the finding is a firewall-control issue as much as a command-execution issue. The
string being built is an `INPUT` accept rule, so the same function that is injectable is the function that
decides which source addresses may reach the device. The attacker's value is placed inside `-s .../mask`, and
a well-chosen value either injects a command or shifts the rule semantics, or both.

## 8. Exploit Construction

The payload recorded and replicated is:

```
1.2.3.4;echo VULN_RCE > /tmp/rce_vuln_marker.txt;
```

Three features of it are deliberate. It starts with a syntactically valid address so the enclosing command
looks ordinary up to the terminator. It uses a semicolon, which is a command separator in POSIX shell and is
not a character any IP-address parser would accept, so the value is only dangerous because it is never
parsed as an address. And it ends with a second semicolon, which closes the injected command and leaves the
`/%s` fragment to be parsed as a standalone word - a command that does not exist, fails, and does not affect
the injected command that has already run.

Built through the recorded construction, the vulnerable case becomes:

```
/sbin/iptables -A INPUT -s 1.2.3.4;echo VULN_RCE > /tmp/rce_vuln_marker.txt;/32 -j ACCEPT
```

The control case, with a clean address, becomes:

```
/sbin/iptables -A INPUT -s 1.2.3.4/32 -j ACCEPT
```

The difference is entirely the shell's second parse. In the control case the whole string is one command and
`iptables` sees a well-formed source specification. In the vulnerable case the shell splits at the
semicolon, runs `iptables` with a truncated specification, runs the `echo` as a separate process, and then
tries to run `/32` and reports that it cannot.

The shipped PoC is `exploit/moxa_mgate_accessible_ip_poc.py`. It is a single-request client built on the
standard library: `argparse` for the target address, port, transport, session cookie and the marker text,
with a default target of `192.0.2.10` on port `80` over plain HTTP, because the record describes the
management plane as reachable over `HTTP` and `192.0.2.10` is a documentation address rather than a routable
host. Passing `--scheme https` switches the client to TLS and disables certificate verification, which is
what a self-signed appliance certificate requires. Its injected command writes a marker file and nothing
else; there is no command execution argument that defaults to anything destructive, and a `--dry-run` mode
prints the request without sending it. It performs one PATCH and reports the HTTP
status. It does not brute-force credentials, does not attempt to read the marker back over the network, and
does not install persistence - the marker is inspected on the device by an operator who already has access.

What the PoC deliberately does not do is as important as what it does. It cannot verify success by itself:
the record's verification channel is a marker file read on the target filesystem, so an operator confirms
the result by inspecting `/tmp/rce_vuln_marker.txt` on the device, or by observing that the injected command's
side effect occurred. A 2xx response to the PATCH only proves that the value was stored, not that the sink
ran, which is exactly the timing gap described in the previous section.

## 9. Dynamic Verification

The dynamic evidence in the record is a sink-level replication, and the record is explicit about it. The
environment was an isolated cloud-hosted x86-64 sandbox with GCC; the binary under analysis was `/tmp/sysman`,
extracted from the firmware's squashfs root; the reverse engineering was done with r2ghidra on r2 6.2.1.

| Element | Value |
|---|---|
| Method | sink-level replication: a C program reproducing the `snprintf` plus `system()` construction |
| Platform | x86-64 cloud-hosted sandbox, GCC; target binary is ARM EABI5 |
| Replicated element | the recorded format string, the `/sbin/iptables` substitution and the `system()` call |
| Not performed | any live PATCH against MGate hardware, firmware emulation, or full-device execution |
| Observation channel | marker file `/tmp/rce_vuln_marker.txt` read from the harness filesystem |
| Control | the same construction with a clean address `1.2.3.4` |
| Identity captured | none: the marker records that the command ran, not a uid |

The vulnerable run recorded:

```
[C13] Built: /sbin/iptables -A INPUT -s 1.2.3.4;echo VULN_RCE > /tmp/rce_vuln_marker.txt;/32 -j ACCEPT
[C13] system() returned: 32512
[C13 VULN] marker exists: YES
```

`system()` returning 32512 is the encoded exit status of the last command in the pipeline - the failed `/32`
fragment - and it is exactly what the construction predicts: the status of the injected `echo` is superseded
by the status of the command the trailing `/32` produced. The marker file existed afterwards.

The control run recorded:

```
[C13] Built: /sbin/iptables -A INPUT -s 1.2.3.4/32 -j ACCEPT
[C13] system() returned: 0
[C13 CTRL] marker exists: NO (correct)
```

Here `system()` returned 0 because `iptables` ran normally, and no marker was created because no injected
command existed. The record's verdict line is PASS: vulnerable marker true, control marker false, injection
confirmed.

The boundary of this evidence is the part a reader must not lose. No HTTP request was fired at a physical
MGate 5121. The request path, the session gate and the parameter extraction are established from the
disassembly of the binary extracted from the firmware image, and the injection behaviour at the command sink
is established by the replication. The two halves were not joined on real hardware, so a reproducer should
treat the end-to-end request path as disassembly-derived until confirmed on their own unit. The replication
also captured no uid: the marker content is the text `VULN_RCE`, not an identity string, so the landing
privilege is stated in this advisory as the `sysman` service identity - the identity that owns the
`iptables` helper - rather than as a numeric user. And nothing was measured about reboot behaviour,
persistence, factory reset or the exact trigger for the security initialization path.

## 10. Reachability and Security Impact

The resource answers on the web management plane over HTTP, which the record describes as remotely
reachable, and that is what the published vector encodes with `AV:N`. An attacker does not need a position
on the device's local segment to send the PATCH; they need network reachability to the management interface
and a session on it. Deployments usually restrict that interface, and a gateway whose management plane is
segmented away is harder to reach in practice, but the vector describes the component rather than a
particular deployment's firewall.

The impact is command execution in the service context that owns packet-filter state, and the practical
consequences follow from that context rather than from any claim about a shell prompt. Three are worth
naming. The first is firewall control: the same function that is injectable writes `INPUT` accept rules, so
the attacker can change which sources may reach the management plane, including removing the legitimate
administrator's own path and locking the device out of its management network. The second is configuration
and credential exposure within the service's readable scope, since the service reads the device
configuration store as a matter of course. The third is availability: `iptables` state and service control
are both within reach, and on a DIN-rail gateway in a production cell, losing management access is an
operational event that may require physical intervention.

Two impact claims are explicitly not made. The advisory does not assert a specific Unix identity for the
executed command, because the replication did not capture one; it says the command runs as the service that
performs the `iptables` call, which is the strongest statement the evidence supports. And it does not assert
persistence across reboot, reset or firmware update, because none of those transitions was tested. The
configuration value does persist in the configuration store that the security initialization path reads, so
re-execution on the next initialization is expected; what survives a reboot is a separate question the
record leaves open.

Reachability also has a scoping consequence that matters more than the score. The three merged models are
affected by the same code: the MGate 5123 `sysman` is byte-identical to the MGate 5121 one by full MD5
`95a9fceae55f562bf2aba7c780d7b6c0` and by BuildID `73aed7c47ab574429b72f38282bfcdb030517d45`, and the MGate
5192 shares the root cause with a slightly different build (recorded digest beginning `0db5a0a92ab0`) and
byte-identical `scf_set_accessible_ip_list`, `sys_rest_network_patch` and `send_arp_probe_pkt`. A patch
applied to one model only would leave the same defect on the other two.

## 11. Fix Recommendations

1. Validate before storing. `scf_set_accessible_ip_list` should call `inet_pton(AF_INET, ...)` on the address
   and range-check the mask, rejecting anything that fails. The record's own finding is that this call is
   absent, so adding it closes the path where the value is still untrusted rather than at the shell.
2. Remove the shell. Build the `iptables` invocation as an argument vector and execute it with
   `execve()`-family calls, or programme the rule set through `libiptc`/netlink. Quoting an argument fed to
   `system()` is not a fix, because the defect is the existence of the second parser.
3. If a shell must stay for one release: single-quote the address with literal single-quote escaping and
   assert after construction that the buffer contains no `;`, `$`, backtick or `|`, failing the request when
   the assertion trips. Treat this as a stopgap with a removal date.
4. Reduce the privilege of the rule-installation path. A narrowly scoped helper that performs rule changes,
   driven by a lower-privilege web handler, caps the blast radius of this defect and of any future one in the
   same binary.
5. Sweep the rest of `sysman`. The full-firmware scan that found this chain established that the binary
   imports both `system()` at `0x2898` and `popen()` at `0x2d84`, and the registration table exposes more
   than twenty-five REST handlers, several of which manipulate network state. Every site that interpolates
   request data into a command string is the same bug under a different name.
6. Add a resource-level regression test. PATCH `/sys/accessible_ip_list` with an address containing a
   semicolon and assert rejection or no shell-out; repeat with a command-substitution form and a backtick
   form. Run it against the 5121 and the byte-identical 5123, and against the 5192 whose build differs.
7. Until a patch ships, operators should keep the management plane off untrusted networks, treat the
   administrator credential as an operating-system credential, alert on accessible-IP-list changes, and
   enforce management reachability control at the plant firewall rather than relying on the device's own
   allowlist - which is the component under attack.

## 12. CWE

CWE-78, Improper Neutralization of Special Elements used in an OS Command (OS command injection), is the
primary and sufficient classification, and it is the only class the record assigns. Every element of the
chain is that class: a request-controlled string, a command line built by `snprintf` interpolation, an
execution interface that starts a shell, and a metacharacter that the shell honours after the address parser
has been bypassed by simply not existing.

Four alternative readings were considered and are not used. CWE-20, Improper Input Validation, describes the
missing `inet_pton` correctly but stops one step too early: it would also describe an address that was
validated and then mishandled, whereas the defining event here is what the unvalidated value does at the
shell. CWE-88, Argument Injection, does not fit because the value is interpolated into the command string
rather than appended as an argument word; the attacker is not choosing an option, they are terminating the
command. CWE-77, Command Injection, is the parent class and is subsumed by the more specific CWE-78. CWE-284,
Improper Access Control, is rejected because the resource's authorization is what it claims to be - the
defect is not who may call it but what the call does with its parameter.

No CVE identifier is named for this defect by the source record. The record states that the accessible-IP
injection in `sysman` matched no known identifier at analysis time, so this advisory publishes it as no
identifier assigned rather than estimating one.

---

Written by the 0day Rubbish Research Team.
