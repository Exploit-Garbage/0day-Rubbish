# Edimax AR-7284WnA VDSL2 router v1.12 - Hardcoded-Key twmode Web-Shell Backdoor in the webupg shell Action

Advisory: https://0day-rubbish.com/blog/webupg-twmode-webshell-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

Edimax is a Taiwanese vendor of consumer and small-business networking equipment, and the AR-7284WnA
is its VDSL2 wireless router. The administrative web interface is served by `mini_httpd` on ports 80 and
443, which hands every `/cgi-bin/webupg` request to a CGI binary at `/usr/www/cgi-bin/webupg`. That
binary parses a `name` field and dispatches to an action handler; one of the actions it recognises is
`shell`, whose handler is `UPGCGI_WebShell` at `0x40288c`. The action is not a half-guarded debugging
hook: the shipped `factory_mode.html` page contains a live `cmdform` that posts exactly `name=shell`
together with `key` and `cmd` fields.

The handler is gated by a hardcoded string. It tokenises the POST body, extracts `key` and `cmd`, and
compares `key` with the literal `"twmode"` embedded in the binary at `0x4058dc`; that comparison, at
`0x402a14`, is the only check on the credential. When it succeeds, `cmd` is interpolated with no
filtering at all into the format `"%s 2>&1"` at `0x402a44`, and the resulting string is passed to
`popen` at `0x402a6c`, which executes it through `/bin/sh -c`. The handler then reads the child's output
in a `fgets` loop and writes it into the HTTP response. The result is a non-blind web shell: knowledge of
the static word `twmode`, inside an authenticated session, yields arbitrary operating-system command
execution with the output returned to the requester.

Two details matter for classification. First, `twmode` is not a credential that an owner can set or
reset; it is a compile-time constant, which puts the secondary access decision in the hardcoded-key class
(CWE-798) rather than in an authentication-bypass class. The shipped interface does not even exercise
it: the page script sets the `key` field from the MAC address the operator types, and a MAC address can
never equal the literal `twmode`, so the visible diagnostic shell is a decoy and the backdoor is
reachable only by constructing the POST directly. Second, `cmd` reaches `popen` with zero sanitisation;
the record's review of the instruction stream from the `strcmp` gate through the `popen` call found no
validator, no regex and no character loop, so the defect is a plain shell-command execution sink
(CWE-78) that happens to be gated by a static secret.

The authentication boundary was established at disassembly level. `UPGCGI_Main` routes the `shell`
action only after `UPGCGI_CheckAuth` at `0x4046cc`, which validates the `sessionid` cookie through the
device's messaging IPC to the logic daemon; the dispatch site at `0x401a90` is reachable only on the
authenticated branch. There is no pre-authentication path, so the finding is authenticated: an
administrator session on the router's web interface is required. The research record explicitly sets
aside a separate default-credential finding as not being this vector; `twmode` is a second secret
consumed inside an already-authenticated session, not a way around the session gate.

The dynamic evidence is a sink-level replication, not a live-device request. The record states that
`qemu-mips-static` cannot load the no-section-header MIPS `webupg` image, so the exact sink string the
device would construct (`id 2>&1`) was reconstructed and executed under the device shell family:
`busybox sh -c "id 2>&1"`, using busybox ash, which the record identifies as the same shell codebase as
the device's `/bin/sh`. The run returned `uid=0(root) gid=0(root) groups=0(root)` with exit code 0 and,
as recorded, no network or filesystem side effects. No physical device was driven and no live HTTP
request against device hardware appears in the record; the device-side landing identity rests on the
record's statement that the CGI runs as root under `mini_httpd -u root`, not on an observation made on
hardware. Sections 9 and 10 of the technical analysis keep those two halves of the evidence separate.

- Component: `/usr/www/cgi-bin/webupg` (25,212-byte CGI), embedded MIPS 32-bit big-endian, MIPS-I,
  uClibc 0.9.27, dynamically linked, no section headers; web server `mini_httpd` on ports 80 and 443;
  action selected by POST field `name=shell`
- Dispatch: `UPGCGI_Main` at `0x401728`, action comparison at `0x401cc4` against the literal `shell` at
  `0x4056e4`, reaching `UPGCGI_WebShell` at `0x40288c`
- Gate: hardcoded string `twmode` at `0x4058dc`, compared by `strcmp` at `0x402a14`; the `key` and
  `cmd` POST fields are parsed at `0x402954` and `0x402984` against the literals at `0x4058d4` and
  `0x4058d8`
- Sink: `sprintf` at `0x402a48` with the format `"%s 2>&1"` at `0x4058e4`, followed by `popen` at
  `0x402a6c` with the mode letter `r` at `0x4058ec`; output is read by the `fgets` loop at
  `0x402b78`-`0x402ba8` and returned in the HTTP response
- Source: the `cmd` POST parameter, accepted without filtering; the gate protects the action itself but
  does not inspect the command text
- Sanitization: none between the `strcmp` gate and `popen`; the only gate is the key equality check
- Verification: sink-level replication of the exact popen string under busybox ash produced
  `uid=0(root) gid=0(root) groups=0(root)`; no live device request is recorded
- Identifier: no identifier assigned

## CVSS Score

- Score: 7.2 High (`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`)
- Attack Vector: Network - the vulnerable handler sits behind the router's network-facing web server
  (`mini_httpd` on 80 and 443) and is reached by an HTTP POST; the record does not measure whether a
  given deployment exposes that management interface beyond the local network, so no exposure claim
  beyond the measured network-reachable interface is made
- Attack Complexity: Low - a single well-formed authenticated POST is the whole detonation; there is no
  race, no timing window, no memory-corruption groom and no multi-step state machine
- Privileges Required: High - the action is gated by `UPGCGI_CheckAuth` at `0x4046cc`, which requires a
  valid `sessionid` obtained by an administrator login; the `twmode` string is a second secret inside
  that session and not a privilege level, and the record establishes no lower-privileged account tier
  that can reach the CGI
- User Interaction: None - the credential holder drives the request directly; no victim action is
  involved
- Scope: Unchanged - the command executes inside the router, within the authority of the CGI component
  whose interface was abused; the record identifies that CGI's runtime identity as root, so the chain
  does not cross into a separate security authority
- Impact C/I/A: all High - arbitrary root command execution with output returned gives the attacker the
  device's complete configuration store, control of its networking behaviour and the ability to affect
  service availability at will
- CWE: CWE-798 (hardcoded key `twmode`) chained to CWE-78 (OS command execution through `popen`)
- Arithmetic: with all three impact metrics High the impact sub-score is ISS = 1 - (1 - 0.56)^3 =
  0.914816 and Impact = 6.42 x 0.914816 = 5.873119 under Scope Unchanged; Exploitability =
  8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; the sum 7.107827 rounds up to 7.2
- Rejected reading: the research record's header line carries 9.1 without a vector. Recomputation shows
  that 9.1 is the arithmetic of a Scope-Changed reading of the same impact and privilege values:
  `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H` = 9.1. With the same ISS of 0.914816, the Scope-Changed
  Impact is 7.52 x (0.914816 - 0.029) - 3.25 x (0.914816 x 0.9731 - 0.02)^13 = 6.128026, the
  Exploitability term under Scope Changed uses 0.50 for High privileges and is
  8.22 x 0.85 x 0.77 x 0.50 x 0.85 = 2.286496, and 1.08 x (6.128026 + 2.286496) = 1.08 x 8.414522 =
  9.087684, rounding up to 9.1. That reading is rejected here: the command runs inside the router, in
  the authority the CGI already holds, and no boundary to a different security authority is crossed, so
  Scope is Unchanged

## Affected Products

- Edimax AR-7284WnA VDSL2 wireless router, firmware v1.12 (the version analyzed end to end at binary
  level in this research); platform MIPS 32-bit big-endian, MIPS-I, uClibc 0.9.27
- Affected component: the `shell` action of the CGI at `/usr/www/cgi-bin/webupg`, reached through
  `/cgi-bin/webupg` behind the administrator session; the handler is `UPGCGI_WebShell` at `0x40288c`
  within the interval `0x40288c`-`0x402c08` (896 bytes)
- The triggering condition: a POST with `name=shell`, `key=twmode` and an arbitrary `cmd` value, sent
  with a valid `sessionid` cookie
- Not claimed: no other Edimax model and no firmware version other than v1.12 was analyzed in this
  record, and the behavior of other `webupg` actions is not asserted beyond what the record states
- Identifier: no identifier assigned; the record states that no CVE covers this finding. A separate
  command-execution path in the same binary is expressly distinguished in the record by action name,
  handler, parameters, sink and gate, and is not merged into this advisory
- Verification boundary: firmware-level disassembly established the dispatch, the session gate, the
  hardcoded `twmode` gate and the `popen` sink; dynamic evidence comes from a sink-level replication of
  the exact sink string under busybox ash on a cloud-hosted verification host running as root, which
  produced `uid=0(root) gid=0(root) groups=0(root)` with exit code 0. No physical router was driven and
  no live HTTP request was fired at device hardware, so the request path, session gate and parameter
  extraction are disassembly-level while the command-execution behavior at the sink is replication-level
- Privilege ceiling: arbitrary command execution as the identity the record attributes to `webupg`,
  namely root under `mini_httpd -u root`. Not reached and not claimed: escape from the router to
  attached hosts, persistence across factory reset or reflash, and any memory-corruption primitive

## Impact

- Conversion of a legitimate administrator session into arbitrary command execution on the operating
  system with the output returned to the requester: the management interface becomes a non-blind web
  shell that the intended product never offered
- The attacker gains the full authority the record attributes to the CGI: the device's complete
  configuration store, including any credentials retained by the firmware, is readable within the
  device's root filesystem permissions
- Control of the router's core function: an attacker at that authority can change interface, routing and
  name-resolution behaviour according to the platform's own capabilities, turning the network's
  chokepoint device into an interior position
- Availability impact at will, both through the root shell itself and through the destruction the shell
  can cause to the filesystem
- Persistence consistent with root command execution on an embedded Linux system, up to the limits of
  the device's writable filesystem; what survives a factory reset or reflash was not tested and is not
  claimed
- The chain is silent in product terms: one authenticated POST inside a legitimate management-style
  request, with no log-relevant traffic pattern beyond ordinary use of the web interface
- The defect is not removed by changing the administrator password, because the `twmode` string lives in
  the shipped binary and the session gate is consumed, not defeated

## Mitigation / Fix Recommendations

1. Remove the hardcoded `twmode` credential and the diagnostic shell action from production firmware.
   The string is compiled into `/usr/www/cgi-bin/webupg` at `0x4058dc`, so rotating it is not possible
   in the field; the action itself has no legitimate role in a deployed router
2. If a manufacturer-only shell is required, gate it behind an explicit manufacturing or engineering
   mode that is not present in end-user firmware, and authenticate it with per-device, per-session
   material rather than a static string
3. Remove the `shell` action's `popen` path entirely and, where an action must run a helper, use an
   argument-array execution interface (`execve`-family) with no shell parser in the path. The current
   code takes an arbitrary command string, so only a design change removes the sink
4. If any shell-mediated helper must remain, allowlist the exact permitted command instead of accepting
   an arbitrary `cmd`, reject every character outside the allowlist, and run the helper under a
   dedicated unprivileged identity rather than as root
5. Remove the `cmdform` from `factory_mode.html` or strip `factory_mode.html` from production images;
   the shipped form is not merely dead code, it documents the interface and supplies the field names
6. Add a regression test that posts `name=shell` with a wrong key and asserts no command executes, and
   that a corrupt or absent `sessionid` fails closed before dispatch; sweep the remaining `webupg`
   actions for other static gate strings and for other dynamic command constructions
7. Until a patch exists: restrict the web management interface to trusted networks, disable remote
   administration where it is not needed, keep the administrator credential strong and changed from
   default, and treat any unexpected POST to `/cgi-bin/webupg` carrying `name=shell` as an
   arbitrary-code-execution indicator

## References

- https://0day-rubbish.com/blog/webupg-twmode-webshell-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---

Written by the 0day Rubbish Research Team.
