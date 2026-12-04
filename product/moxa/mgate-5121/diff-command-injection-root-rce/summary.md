# Moxa MGate 5121 Series Firmware MGate-5121-series-firmware-v2.0 - Local Log Clear diff Command Injection

Advisory: https://0day-rubbish.com/blog/diff-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

> **Update - vendor response:** The vendor has investigated these findings and determined that the product is not affected. Moxa's testing on physical MGate 5121 devices running firmware v2.0, together with a review of the source, found the functions involved reachable only with valid authentication and appropriate privileges, and could not reproduce command injection through the inputs described in this advisory. The vendor's statement is reproduced here for the record; the original research below is unchanged.

## Summary

Moxa's MGate 5121 series is an industrial protocol gateway, and the firmware covered by this
advisory is MGate-5121-series-firmware-v2.0. The device's management handlers live in a single
program that the research material records under the name `sysman`: a 105,500-byte binary
whose full MD5 is `95a9fceae55f562bf2aba7c780d7b6c0` and whose BuildID is
`73aed7c47ab574429b72f38282bfcdb030517d45`. Every handler inside that program is named after the
resource it serves and the HTTP verb that reaches it, and one of those handlers is
`sys_rest_local_log_clear_post` - the handler behind the local-log clear action of the device's
REST-style management interface.

That action exists to compare log material and show the operator the result. The analyzed image
carries the shape of the comparison in its read-only data: the format string
`diff %s %s 1>/var/tmp/diff.result 2>&1`, next to the companion strings
`cat /var/tmp/diff.result` and `rm -f /var/tmp/diff.result`, which read back the comparison output
for the response and then delete it. Two operands are substituted into that format string, the
whole command line is assembled in a 512-byte buffer with `snprintf`, and the buffer is handed to
`system()` - the C library entry point that runs its argument through `/bin/sh -c`. The `sysman`
binary imports `system()` at PLT offset `0x2898`, and the research record locates call sites at
`0x34d4` and `0x10372`.

The first of the two operands is caller-supplied. The recorded request shape is an HTTPS POST to
`/sys/local_log/clear` carrying a JSON object whose `log_file_path` member becomes that operand.
Nothing in the recorded account places a character filter, an allowlist or a shell-quoting step
between the JSON value and the format string, so the value reaches `system()` as plain text and the
shell performs a second parse of it. A semicolon inside the value ends the `diff` invocation and
begins a new command; the text after the semicolon is executed by the same shell, under the same
identity as `sysman`, with no further gate in the way. The rest of the assembled line - the
`1>/var/tmp/diff.result 2>&1` redirection that the handler intended for the `diff` result - simply
attaches to whichever command the attacker placed last.

The finding's authentication class is Unauthenticated (Target A): the diff action is reachable
without a session. That is what makes this a 9.8 rather than an authenticated-operator issue. The
recorded client script does accept a cookie argument and forwards it as a `Cookie` header, and that
detail is treated honestly below - it describes how the client was written, not a session gate that
the record places in front of the action. The PoC shipped with this advisory sends no cookie at all
and relies on the same request shape.

Verification was a differential marker test at the sink. The research record reproduces the
construction exactly - the same `snprintf` into a 512-byte buffer, the same format string, the same
`system()` call - and runs it twice. With the first operand set to
`/safe1;echo VULN2_RCE > /tmp/rce_v2_marker.txt;` the marker file appears, and the record prints the
command line the shell actually received: `diff /safe1;echo VULN2_RCE > /tmp/rce_v2_marker.txt;
/safe2 1>/var/tmp/diff.result 2>&1`. With two benign operands, `/safe1` and `/safe2`, no marker
appears. The verdict recorded for that pair is PASS, marker present for the injected operand and
absent for the control. The boundary is stated as recorded: the proof is a sink-level reproduction
of the construction, and no live HTTP request against MGate hardware is part of the record. The
request-side facts - the endpoint, the JSON member, the action that consumes it - come from the
recorded client and from the static strings, not from a packet capture of a device.

- Component: `sysman` (105,500 bytes, MD5 `95a9fceae55f562bf2aba7c780d7b6c0`, BuildID
  `73aed7c47ab574429b72f38282bfcdb030517d45`) in firmware MGate-5121-series-firmware-v2.0, handler
  `sys_rest_local_log_clear_post`, reached by HTTPS POST to `/sys/local_log/clear`
- Sink: `snprintf(buf, 512, "diff %s %s 1>/var/tmp/diff.result 2>&1", path, other)` followed by
  `system(buf)`, i.e. execution through `/bin/sh -c`; `system()` imported at PLT `0x2898`, call
  sites recorded at `0x34d4` and `0x10372`
- Source: the `log_file_path` JSON member of the request body, delivered to the first `%s`
- Sanitization: none recorded on this path - no character filter, no allowlist, no quoting between
  the JSON member and the assembled shell command line
- Authentication: Unauthenticated; the action is reachable without a session
- Verification boundary: sink-level differential reproduction (injected operand produces
  `/tmp/rce_v2_marker.txt`, benign operands produce nothing); no live device request was performed
  and none is claimed
- Affected siblings per the record: MGate 5123 (byte-identical `sysman`, identical MD5 and BuildID)
  and MGate 5192 (different build `0db5a0a92ab0`, root-cause-identical strings)
- Identifier: no identifier assigned

## CVSS Score

- Score: 9.8 Critical (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
- Attack Vector: Network - the action is an ordinary HTTPS request to a service the device exposes
  on its management interface, and the recorded client addresses it with a URL and a port, so the
  attacker's position is a network position rather than a local console
- Attack Complexity: Low - one well-formed JSON body with a semicolon in one member is the entire
  detonation; there is no race, no heap groom, no multi-step state machine and no dependency on
  device state
- Privileges Required: None - the finding's authentication class is Unauthenticated; the diff
  action is reachable without a session, so no account, token or credential is part of the exploit
  path, and the recorded payload needs nothing that a session would supply
- User Interaction: None - no operator action is involved; the request is sent by the attacker and
  the handler runs on arrival
- Scope: Unchanged - the substituted command executes inside the gateway, within the authority of
  the `sysman` process whose command line was abused; no crossing into another security authority
  is claimed
- Impact Confidentiality: High - command execution in the device's own context exposes whatever the
  process can read, which on a gateway includes its management configuration
- Impact Integrity: High - the same execution can write to the device's writable paths, and the
  handler itself rewrites `/var/tmp/diff.result` on every invocation
- Impact Availability: High - arbitrary command execution on an embedded device puts every service
  the device provides within reach of the attacker
- Vector arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816
- Vector arithmetic: Impact = 6.42 x 0.914816 = 5.873119
- Vector arithmetic: Exploitability = 8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.886443
- Vector arithmetic: Base = 5.873119 + 3.886443 = 9.759562, rounded up to 9.8
- Why PR is N: the score follows the authentication class recorded for this finding. The diff
  action is reachable without a session, so the attacker brings no privilege to the request, and
  the `PR:N` weighting of 0.85 applies. The recorded client's optional `Cookie` header does not
  change that reading: it is a property of how that script was written and it is not a check the
  handler is recorded as performing

Rejected reading, stated separately so that it is never quoted as the headline: the authenticated
variant of this same impact profile, `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`, computes to
8.8. Its impact term is identical - ISS 0.914816, Impact 5.873119 - while its exploitability term
uses the low-privilege weight of 0.62: 8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255, and
5.873119 + 2.835255 = 8.708374, rounded up to 8.8. It is rejected because it presumes a session in
front of the diff action, and the authentication class recorded for this finding says there is
none. The recorded client's cookie argument is the only trace in the material that could suggest
otherwise, and a client-side argument is not a server-side gate.

## Affected Products

- Moxa MGate 5121 series industrial protocol gateway, firmware MGate-5121-series-firmware-v2.0.
  This is the version analyzed end to end: the `sysman` binary in that image is 105,500 bytes with
  MD5 `95a9fceae55f562bf2aba7c780d7b6c0` and BuildID
  `73aed7c47ab574429b72f38282bfcdb030517d45`, and it contains the format string, the two
  companion strings, the `system()` import at PLT `0x2898` and the handler
  `sys_rest_local_log_clear_post`
- Moxa MGate 5123, same firmware generation, merged at build identity: the research record reports
  the `sysman` binary of that model as byte-identical to the 5121 one - the same full MD5
  `95a9fceae55f562bf2aba7c780d7b6c0` and the same BuildID - so the defect is present by identity of
  code rather than by inference from similar strings
- Moxa MGate 5192, merged at root-cause level only: its `sysman` is a different build, recorded as
  `0db5a0a92ab0`, and the record reports the identical `diff %s %s 1>/var/tmp/diff.result 2>&1`
  string together with the same handlers. The merge is stated as root-cause identity, not as byte
  identity, and the difference in build is stated rather than smoothed over
- Not claimed: the record lists further units of the same device family as unconfirmed, with the
  confirmation step recorded as a byte comparison that had not been run. No other firmware version,
  no other Moxa product line and no other handler in `sysman` is claimed by this advisory
- Verification boundary, restated for this list: component, strings, offsets and handler names come
  from static analysis of the image; the execution result comes from a sink-level differential
  reproduction of the `snprintf` and `system()` construction. The record contains no live request
  against MGate hardware, so device-side behaviour beyond what those two evidence classes support
  is not claimed here

## Impact

- Unauthenticated remote command execution on an industrial protocol gateway. Because the diff
  action is reachable without a session, an attacker who can open a TCP connection to the device's
  management interface needs no credential and no user action; one HTTPS POST with a semicolon in
  the `log_file_path` member is enough to have the shell run attacker-chosen text as `sysman`
- The gateway is the wrong device to lose. A protocol gateway sits between industrial networks and
  is trusted by both sides of that boundary, so command execution on it is a position from which
  the segments it joins can be reached, not merely a single-host compromise
- Full read and write within the process's authority on the device's filesystem: the device's
  management configuration, and any material the log subsystem keeps under its working directories
- A destructive primitive that requires no tooling: the handler already removes
  `/var/tmp/diff.result` as part of its normal flow, and command text placed after the semicolon can
  remove or overwrite anything the process may touch
- An audit-evasion channel of exactly the kind a log action invites. The action's purpose is to
  produce and then delete a diff artefact, so the traffic pattern it generates is ordinary
  management traffic, and the artefacts it would leave behind are removed by design
- Availability impact at the attacker's discretion, from stopping the management service to
  rebooting the device, bounded only by what the `sysman` identity may do
- A multi-model footprint. MGate 5123 shares the analyzed binary by MD5 and BuildID, and MGate 5192
  shares the construction and the handlers; a fix applied to one model image leaves the other two
  reachable
- Not claimed: escape from the gateway into the industrial protocols it bridges, persistence across
  a factory reset or reflash, and the exact privilege level of the `sysman` process. The advisory
  slug characterises the outcome as root-level, and the record does not contain a separate
  measurement of the process identity, so this document states execution in the `sysman` context
  and adds no privilege measurement of its own

## Mitigation / Fix Recommendations

1. Remove the shell from the path. The comparison should be executed as a program with an argument
   vector - `execve`-family calls, or a library diff - so that no shell parser ever sees the
   caller-supplied operand. This eliminates the class on this action instead of filtering
   characters, and it is the only recommendation here that cannot be defeated by a metacharacter
   the filter forgot
2. If a shell must stay in the path in the short term, stop interpolating the operand into the
   format string. Quote the value with single quotes and escape literal single quotes, and reject
   any operand containing `;`, `&`, `|`, `$`, backtick, newline, `<`, `>` or both quote characters
   before it reaches the buffer
3. Replace the shell redirection `1>/var/tmp/diff.result 2>&1` with an `open()` plus `dup2()` pair
   in the handler. The redirect is the second half of the injection surface: it is one more piece
   of shell syntax on a line that is built from request data, and the original intent is preserved
   more honestly by doing the redirection in C
4. Validate the source value as a path rather than as a string. Restrict `log_file_path` to an
   allowlist such as `[A-Za-z0-9._/-]+`, resolve it, and assert that the resolved path stays inside
   the log directory the action is meant to read. A path that fails the check should be rejected
   with an error, not repaired
5. Decide whether the action is administrative and enforce that decision. The recorded
   authentication class for the diff action is unauthenticated; if reading and diffing logs is
   intended to be an operator capability, put a session in front of it, and if it is intended to be
   pre-session, keep the value handling above at least as strict as an authenticated path
6. Drop privileges for `sysman` if the platform allows it. A dedicated unprivileged identity would
   not fix the injection, but it caps what any injection into this daemon can reach, and it makes
   the root-level characterisation of this finding a non-event rather than the headline
7. Audit the two recorded `system()` call sites at `0x34d4` and `0x10372` and every other
   dynamically constructed command line in `sysman`; the same `snprintf`-then-`system()` pattern in
   a sibling handler is a separate finding with the same fix
8. Rebuild and re-release the sibling images, not only the 5121 one. MGate 5123 is byte-identical
   and MGate 5192 shares the construction, so a single-model patch leaves the family exposed
9. Add a regression test at the handler level: submit a clear request whose `log_file_path` carries
   `/safe1;echo MARKER > /tmp/marker;` and assert that no marker appears and the request is
   rejected, then repeat with a benign path and assert the action still works
10. Until a fix ships, restrict the management interface of these gateways to management networks,
    do not expose it to any untrusted segment, and treat unexpected POSTs to `/sys/local_log/clear`
    in the device log as a signal worth investigating

## References

- https://0day-rubbish.com/blog/diff-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com
- Vendor advisory: none appears in the research material behind this advisory, and none is invented
  here. The record contains no Moxa security notice, no patch reference and no fix confirmation, so
  none is cited
- Identifier: no identifier assigned
- Exploit code for this advisory: `exploit/moxa_mgate_diff_poc.py` in the repository path above

---

Written by the 0day Rubbish Research Team.
