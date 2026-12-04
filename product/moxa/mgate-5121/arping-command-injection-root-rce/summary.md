# Moxa MGate 5121 series industrial protocol gateway MGate-5121-series-firmware-v2.0 - Unauthenticated arping Diagnostic Command Injection

Advisory: https://0day-rubbish.com/blog/arping-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

> **Update - vendor response:** The vendor has investigated these findings and determined that the product is not affected. Moxa's testing on physical MGate 5121 devices running firmware v2.0, together with a review of the source, found the functions involved reachable only with valid authentication and appropriate privileges, and could not reproduce command injection through the inputs described in this advisory. The vendor's statement is reproduced here for the record; the original research below is unchanged.

## Summary

Moxa's MGate 5121 series is an industrial protocol gateway line. Firmware MGate-5121-series-firmware-v2.0
carries a management daemon, `sysman`, whose REST surface includes the network-configuration handler
`sys_rest_network_patch`. Applying a network configuration change makes the daemon run an ARP probe
against the new address: the internal function `send_arp_probe_pkt` builds the command line
`arping -D -w 1 -c 1 -I %s %s; echo $? > %s` and hands it to `system()`. The second `%s` is the address
the caller supplied. It is interpolated unquoted, so `/bin/sh` parses the
address a second time, in a context the handler never modeled, and command substitution inside the address
runs attacker-chosen command text before `arping` is ever invoked.

The template itself supplies the separator a classic injection needs. The fixed `;` before
`echo $? > %s` means the shell is already being asked to run two commands, and the fixed redirection
shows that a path in this string is interpreted as shell syntax rather than passed as an argument to the
probe. The natural breakout is therefore not the semicolon, which would collide with the template's own
`;`, but `$( )`: an address of the shape `1.2.3.4$(cmd)` is one shell word that expands to text the
attacker chooses, and the probe still runs afterwards. In the recorded path there is no quoting layer and
no sanitizer standing between the JSON field and the shell.

Static evidence anchors the chain at four addresses in the firmware image: the format string at .rodata
0x10e00, the function that references it, `send_arp_probe_pkt`, at 0x6498, the binary path string
`/usr/sbin/arping` at 0x10e48, and the `system()` PLT entry at 0x2898. The recorded reconstruction holds
the constructed command in a 512-byte `snprintf` buffer.

Dynamic evidence is one recorded verification run that reproduced the construction and executed it. The
injected address `1.2.3.4$(echo VULN3_RCE > /tmp/rce_v3_marker.txt)` produced the marker file, and the
recorded verdict for that run was PASS; the control address `1.2.3.4` produced no marker. The boundary of
that evidence is stated in full in the analysis: the record contains no live HTTP exchange against device
hardware, no captured device response and no output of the executing identity, so the source-to-sink path
is established statically and the substitution behaviour is established dynamically at the sink. Nothing
in this advisory claims more than that.

- Component: the network-configuration handler `sys_rest_network_patch` of the `sysman` management daemon
  in firmware MGate-5121-series-firmware-v2.0, reached over the device's REST management interface
  (`PATCH /sys/network`, JSON body, address in the `ip_address` field), and its downstream probe function
  `send_arp_probe_pkt`
- Sink: `system()` (PLT entry at 0x2898) executing the constructed line
  `arping -D -w 1 -c 1 -I %s %s; echo $? > %s` (format string at .rodata 0x10e00), which is re-parsed by
  `/bin/sh` and therefore evaluates `$( )` inside the address argument as command substitution
- Source: the `ip_address` value of the `PATCH /sys/network` request body - a caller-controlled string
  carried from the REST handler into the network-change path and then into the probe's argument slot
- Sanitization: none is recorded on this path. The address is copied into the command template with a
  plain `%s` conversion and no quoting; the record's marker run is itself the proof that the value reaches
  the shell as syntax, since a value that was validated as a strict dotted quad could not have evaluated
  `$( )`

Three models carry the same defect. The MGate 5121 is the analyzed primary: the recorded `sysman` image is
105,500 bytes, full md5 `95a9fceae55f562bf2aba7c780d7b6c0`, build ID
`73aed7c47ab574429b72f38282bfcdb030517d45`. The MGate 5123 ships a `sysman` that is byte-identical to the
MGate 5121 image - same full md5, same build ID, and no difference across the recorded strings - so the
same handler, the same format string and the same sink are present without re-analysis. The MGate 5192
ships a slightly different build (recorded md5 begins `0db5a0a92ab0`) that is merged at root-cause level:
the arping format string is present byte-identically (or root-cause identically, as the record puts it),
and the functions `scf_set_accessible_ip_list`, `sys_rest_network_patch` and `send_arp_probe_pkt` are
recorded as byte-identical, alongside a second dynamically constructed command
`diff %s %s 1>/var/tmp/diff.result 2>&1` in the same family.

This is a command-injection defect, not a memory-safety defect, a credential defect or a cryptographic
defect: no buffer overflow is claimed, no default credential is used, no session is forged, and nothing in
the chain depends on a race or on a memory layout. The defect is a single missing validation step - the
absence of any check that the address placed into a shell command line is an address and nothing more.

No identifier assigned for this finding, and no vendor fix statement is recorded in the source
material; the fix recommendations below are engineering guidance, not a vendor commitment.

## CVSS Score

- Score: 9.8 Critical (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) - an unauthenticated caller who can
  reach the REST management interface converts an ordinary network-configuration change into arbitrary
  command execution in the context of the process that runs the probe
- Attack Vector: Network - the request is an HTTP `PATCH /sys/network` sent to the device's management
  interface, so the attack is delivered across a network boundary rather than by a local login or by
  physical access
- Attack Complexity: Low - one well-formed request with a crafted `ip_address` value is the whole
  detonation; the probe is triggered by the same network change the handler applies, so no race, no
  re-try loop and no multi-step state machine is involved
- Privileges Required: None - the recorded finding classifies the arping diagnostic as reachable without a
  session. No credential, key or prior login is modeled in the chain: the request that carries the address
  is the request that reaches the probe. That is the fact that sets PR to N, and it is the single most
  consequential input to this score
- User Interaction: None - the attacker drives the request directly; no administrator has to click,
  approve or apply anything for the injected command to run
- Scope: Unchanged - the substituted command runs inside the gateway, within the security authority of the
  daemon whose interface was abused; no crossing into another security authority is claimed
- Confidentiality, Integrity, Availability: all High - arbitrary command execution lets an attacker read
  whatever the daemon can read, rewrite the configuration the daemon owns, and terminate or corrupt the
  services it runs; the record's marker demonstrates that a file write through the shell succeeds
- CWE: CWE-78 (improper neutralization of special elements used in an OS command); this is the only
  classification assigned to the finding
- Arithmetic, from the vector: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.887043; base = 5.873119 + 3.887043 = 9.760162,
  rounded up to 9.8. The source record carries no score of its own, so the figure above is derived here
  from the recorded authentication class and the recorded sink behaviour

Rejected reading - a session-gated reading of the same chain:
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 High (ISS 0.914816, Impact 5.873119,
Exploitability 8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255, sum 8.708374 rounded up to 8.8). This variant
prices the finding as if a low-privileged session were required, which is how the recorded exploitation
script is sometimes read because it formats a `Cookie` header. It is rejected as the headline: the
technical record for this finding states the authentication class as unauthenticated, no capture in the
record shows a request being refused for lack of a session, and no account tier is documented on this path.
The 8.8 figure is arithmetic that the evidence does not support, and it is not the published score.

## Affected Products

- Moxa MGate 5121 series industrial protocol gateway, firmware MGate-5121-series-firmware-v2.0 - the
  version analyzed end to end in this research; affected component: the `sysman` management daemon,
  recorded as a 105,500-byte image with full md5 `95a9fceae55f562bf2aba7c780d7b6c0` and build ID
  `73aed7c47ab574429b72f38282bfcdb030517d45`, specifically the network-configuration handler
  `sys_rest_network_patch` and its probe function `send_arp_probe_pkt`
- Moxa MGate 5123, same firmware series - merged because its `sysman` is byte-identical to the MGate 5121
  image (identical full md5 and build ID, no string difference recorded). Same handler, same format string,
  same sink; no separate analysis is required to place it in the affected set
- Moxa MGate 5192 - merged at root-cause level, not at build level. Its `sysman` differs slightly (recorded
  md5 begins `0db5a0a92ab0`) but the arping format string and the functions
  `scf_set_accessible_ip_list`, `sys_rest_network_patch` and `send_arp_probe_pkt` are recorded as
  byte-identical or root-cause identical, and the same family also carries
  `diff %s %s 1>/var/tmp/diff.result 2>&1`
- Not claimed: other MGate models in the same firmware family. The record leaves them explicitly
  unconfirmed rather than assumed, and this advisory does not extend the affected list by inference from a
  shared product name
- Verification method and its boundary: static disassembly established the handler path, the format
  string, its referencing function, the arping binary path and the `system()` sink; the dynamic evidence is
  the recorded sink-level run that reconstructed the construction and executed it, producing a marker for
  the injected address and no marker for a plain address. The record contains no HTTP exchange with a
  live gateway, no device response and no capture of the executing identity - so this advisory states
  command execution as observed and does not assert a measured uid
- Privilege ceiling: the substituted command executes with whatever authority the probing process holds.
  The record demonstrates the write of a marker file under `/tmp`; it does not print the process identity,
  and this advisory therefore makes no measured identity claim even though the finding is published in the
  root-level command-execution series

## Impact

- Command execution without a session on an industrial protocol gateway: an unauthenticated caller who can
  reach the management interface turns the network-configuration form into a shell, with the authority of
  the daemon rather than of any administrative account
- Exposure of the device's own configuration and of any material the daemon can read: firmware settings,
  network and protocol configuration, and whatever credentials or keys the daemon's filesystem scope
  reaches. An attacker who can read the gateway's configuration also inherits its view of the networks it
  bridges
- Integrity of the network configuration itself: the same request that injects the command is a
  network-change request, so the caller can alter addressing, and the injected text can also leave the
  intended probe argument malformed. The result is a gateway that is either reconfigured or left in a
  half-applied state, with the change driven remotely and without authentication
- Availability: the daemon's services are as terminable as any process the shell can signal or replace,
  and the configuration store is as rewritable as the daemon's permissions allow. For a protocol gateway
  this means the loss of the bridging function itself, not only of a management page
- Persistence consistent with command execution on an embedded Linux system - startup hooks, writable
  configuration paths, scheduled jobs - up to the permissions of the daemon. What survives a reboot,
  factory reset or reflash was not tested and is not claimed
- Interior position: a gateway appliance is deployed precisely at the seam between an industrial protocol
  network and the IP network that carries management traffic, so command execution on it is a foothold at
  that seam rather than at an edge workstation
- Silent in product terms: one REST request that looks like ordinary network administration, on a route
  whose normal function is to run a probe. Nothing in the transaction needs a malformed packet, an
  oversized body or a protocol violation

## Mitigation / Fix Recommendations

1. Stop constructing a shell command for the probe. Call `arping` (or the platform's ARP probe primitive)
   through an `execve`-family interface with an argument vector, where the address is one element and can
   never be parsed as syntax. This removes the entire class on this path instead of chasing metacharacters
2. Validate the address before it is used anywhere: parse `ip_address` with `inet_pton(AF_INET)` (or the
   platform equivalent), require that the whole string is exactly one IPv4 literal, and reject anything
   that carries trailing or embedded characters. An address field that accepts `1.2.3.4$(...)` is not
   validating an address
3. Treat shell metacharacters as a defence-in-depth check, not as the fix: reject `$`, backtick, `;`, `&`,
   `|`, `<`, `>`, quotes, backslash, whitespace and newlines in the address field, and log the rejection.
   A blocklist alone would still leave the two-parse problem in place
4. If a shell has to stay in the path in the short term, pass the address as a single-quoted argument with
   literal single-quote escaping, and add an assertion in the handler that the compiled command contains no
   `$` after construction. That is a stopgap, not a repair
5. Drop the daemon's privileges and constrain it: run the management daemon as an unprivileged identity with
   only the capabilities the probe needs, and consider seccomp or an equivalent syscall filter. This does
   not fix the injection but caps what a successful injection can do
6. Sweep the rest of the `sys_rest_*` handler family for the same pattern. The 5192 merge already shows a
   second dynamically constructed command in this family
   (`diff %s %s 1>/var/tmp/diff.result 2>&1`), which is the same defect shape and should be fixed in the
   same change
7. Add a regression test at the handler level: submit a network change whose `ip_address` contains `$(true)`
   and assert that the request is rejected or that no shell-out occurs; repeat with the semicolon and
   backtick forms. Run it against every model in the series, not only the analyzed one
8. Until a fixed firmware exists: keep the management interface off untrusted network segments, restrict it
   to a dedicated administration network or management VLAN, and monitor for `PATCH /sys/network` requests
   whose address field is not a bare IPv4 literal. The record contains no vendor fix statement, so no fixed
   version is named here

## References

- https://0day-rubbish.com/blog/arping-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---

Written by the 0day Rubbish Research Team.
