# Edimax AR-7284WnA v1.12 - webupg newmac Command Injection Executing as Root Through tbsSystem

Advisory: https://0day-rubbish.com/blog/webupg-mac-command-injection-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

The Edimax AR-7284WnA is a closed-source commercial VDSL2 wireless router. The firmware release analyzed in this research is v1.12, whose root filesystem carries a 32-bit big-endian MIPS-I userland linked against uClibc 0.9.27, with the vendor's CGI programs at their factory addresses. The router's management web plane is a mini_httpd instance serving ports 80 and 443 and invoking the CGI program `/usr/www/cgi-bin/webupg` for firmware upload and factory diagnostics. That program implements a small action-dispatch interface reached by an HTTP POST to `/cgi-bin/webupg`, and the record contains a full dispatch table extracted from the binary at instruction level.

Among the actions the binary recognizes is `mac`, which dispatches to `UPGCGI_ModifyMac` at `0x40268c`. The handler walks the URL-encoded POST body, decodes each field in place with `UrlUnEsc`, and for a field named `newmac` takes the decoded value and interpolates it into the command format `echo %s>/proc/llconfig/macaddr`. The completed string is handed to `tbsSystem`, a helper in `/lib/libssap.so` that forks and executes the command through `/bin/sh` with `-c`, making it behaviorally equivalent to `system()`. Because the `newmac` value is placed into that string without quoting or validation, the shell re-parses it, and any metacharacter it carries becomes shell syntax. A `newmac` value of `;id>/tmp/marker;#` turns the device's command into `echo ;id>/tmp/marker;#>/proc/llconfig/macaddr`: the leading `;` ends the empty `echo`, the injected `id>/tmp/marker` runs, and `#` comments out the trailing redirection into `/proc/llconfig/macaddr`.

The record establishes the absence of any validator on this path at several levels rather than by the absence of a familiar check. The complete import table of the binary was enumerated and contains no MAC, IP, host or regular-expression checker and none of the conversion helpers such as `inet_aton`, `inet_addr` or `sscanf`; the only string routines imported are `strchr`, `strcmp`, `strdup`, `strlen`, `strncasecmp`, `strncmp`, `strncpy`, `strstr`, `strtok`, `sprintf` and `vsnprintf`, none of which sanitizes shell metacharacters. Between the instruction that assigns the `newmac` pointer at `0x402770` and the `sprintf` that builds the command at `0x4027c8`, the only intervening instructions are the loop-continuation `strtok` and the `bnez` that guards the sink: no call instruction occurs. `UrlUnEsc` is a decoder, not a sanitizer, and turns percent escapes back into the very metacharacters that matter. The record's refutation pass also found no length cap that would block the short payload and no metacharacter filter loop.

The authentication class is Authenticated (an administrator session on the router's web interface). The binary reads `HTTP_COOKIE` and extracts a `sessionid` value; `UPGCGI_CheckAuth` submits that session to the device's logic daemon with the message `sessionid=<value>` and `action=control`, validates the reply's magic and module fields, compares the returned result against the expected value, and returns success only on an exact match. The dispatch point is reachable through exactly one cross-reference, the authenticated branch, so the record finds no pre-authentication path. mini_httpd is launched without the Digest flag, which means this in-process session check is the single hard gate on the action rather than one of two. The record separately notes that default credentials, where present, are a different finding and are not the vector for this chain; no credential bypass is claimed here, and the request chain documented in this advisory consumes a legitimate administrator session.

The verification boundary is a sink-level replication, not a live-device run. The MIPS binary has no section headers, and the record's attempt to run it under qemu-user failed at the ELF loader; the dynamic work therefore constructs the exact command string the disassembled handler builds (`echo ;id>/tmp/marker_webupg_mac;#>/proc/llconfig/macaddr`) and executes it with the device's shell family, busybox ash, on a cloud-hosted server. That run created a marker whose content was `uid=0(root) gid=0(root) groups=0(root)` with owner `0/0`. The static evidence establishes that the device builds this string and calls `tbsSystem`; the dynamic evidence establishes that this shell semantics execute the injected command as root. The record contains no live-device observation: no physical router was driven, and the HTTP request recorded as the live-device interface is documented with its expected outcome rather than an observed one. The root identity on the device is separately supported by the record's note that the CGI runs under `mini_httpd -u root`; the replication host also ran as root, so the marker demonstrates the shell behavior and the sink construction, while the device-side privilege level rests on that artifact.

No identifier has been assigned to this finding; the record names no CVE. The material below restates the recorded evidence and keeps the verification boundary explicit.

- Component: the `webupg` CGI program at `/usr/www/cgi-bin/webupg` on Edimax AR-7284WnA firmware v1.12 (25,212-byte ELF, 32-bit big-endian MIPS-I, uClibc 0.9.27, no section headers), served by mini_httpd on ports 80 and 443
- Action: `name=mac`, dispatched to `UPGCGI_ModifyMac` at `0x40268c`; the action string is compared at `0x401c80` against the literal `mac` at `0x4056e0`
- Source: the `newmac` field of the POST body, URL-decoded by `UrlUnEsc`, assigned at `0x402770`, and never validated before the sink
- Sink: `sprintf` into `echo %s>/proc/llconfig/macaddr` with the format string at `0x4058b4`, followed by `tbsSystem` at `0x4027dc`, which executes through `/bin/sh -c`
- Authentication class: Authenticated (an administrator session on the router's web interface)
- Verification boundary: disassembly plus sink replication under busybox ash; no live router, no emulation of `webupg` itself

## CVSS Score

- Score: CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H = 7.2 (High)
- Attack Vector: Network - the request is an HTTP POST to the router's management interface (`/cgi-bin/webupg`), and the record describes no other delivery path; no separate claim is made here about wide-area exposure of that interface
- Attack Complexity: Low - one authenticated POST with a short body is the entire action; there is no race, no heap groom and no multi-step state machine
- Privileges Required: High - the action is behind the sessionid check described above, and the record establishes that the dispatch point has no other incoming path; no lower-privilege account tier that reaches this action is described, so the smallest privilege consistent with the evidence is the administrator session
- User Interaction: None - the credential holder sends the request directly, and no victim action is part of the chain
- Scope: Unchanged - the injected command executes within the router, under the authority of the CGI process whose interface was abused
- Impact C/I/A: all High - arbitrary command execution inside the router produces the device's full configuration and control authority within the boundaries of the privilege the CGI runs at
- Published arithmetic (headline): ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119; Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; sum 7.107827, rounded up to 7.2
- CWE: CWE-78

The record's header line carries a score of 8.8 with no vector attached, so that figure cannot be reconstructed uniquely. Under the network vector used in this advisory, the same all-High impact profile with the Low-privileges term produces 8.8: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 (High), whose Exploitability = 8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255 and whose sum is 8.708373, rounded up to 8.8. That reading is rejected here because the recorded authentication boundary is an administrator session with a single hard gate and no lower-privilege account tier reaching the action; the 8.8 figure cannot be reproduced from any vector whose privilege requirement matches that boundary. The published score is therefore 7.2 High, and the 8.8 header value is recorded here as a rejected reading.

## Affected Products

- Edimax AR-7284WnA VDSL2 router, firmware v1.12 (the release analyzed end to end in this research), containing the affected `webupg` CGI at `/usr/www/cgi-bin/webupg`
- The affected action is `mac` with its `newmac` parameter, reached by HTTP POST to `/cgi-bin/webupg` with a valid administrator `sessionid` cookie
- The vulnerability is present in the web upload/diagnostics CGI served by mini_httpd on ports 80 and 443; no additional service, port or package is required
- Not claimed: other firmware versions, other router models, other `webupg` actions not described in the record, or any hardware generation not represented by the analyzed image
- Verification method and its boundary: firmware-level disassembly established the dispatch, the session gate, the `newmac` parse and the `tbsSystem` sink, while dynamic evidence comes from a sink-level replication of the constructed command string under busybox ash. No live-device HTTP round trip was performed

## Impact

- A holder of an administrator session on the router's web interface can convert that legitimate session into arbitrary command execution running as the device's CGI identity; the record states that this identity is root because `mini_httpd` is launched with `-u root`
- The impact is arbitrary shell interpretation rather than a narrow edit of the MAC address: every metacharacter of `/bin/sh -c` is available, so the injected command is limited only by the shell and the privileges of the CGI process
- The action is blind: `tbsSystem` does not return command output to the HTTP response, so an operator or attacker must confirm execution through a side effect such as the marker file used in the replication
- The finding does not bypass authentication, and it does not alter the administrator credential requirement; its significance is that a credential which should only manage settings buys operating-system command execution
- The record does not enumerate post-exploitation effects beyond root command execution, and this advisory does not extend the claim to persistence, lateral movement, hardware effects or other services

## Mitigation / Fix Recommendations

1. Validate `newmac` as a MAC address before any command construction: accept only the separator form the device actually needs, enforce a strict length bound, and reject anything outside the allowlist. The allowlist must be the control, not the absence of a few known characters
2. Remove the shell from the MAC-write path entirely. Write the value to `/proc/llconfig/macaddr` with ordinary file I/O, or invoke the kernel interface through an argument-array `execve` that never reads request data as shell text. This closes the class on this sink instead of chasing metacharacter sets
3. If a command line must remain temporarily, pass the value only through a rigorously escaped, single-quoted expansion and add a direct assertion that the final command string contains no shell operator or substitution syntax; fail the request when the assertion trips
4. Drop the CGI's privilege. The record places `webupg` under `mini_httpd -u root`; running the web stack and its CGI handlers as a dedicated unprivileged user would not fix the injection but would cap what any web-plane defect can reach
5. Audit the other `webupg` actions that build command strings, and treat every request-derived value that reaches `tbsSystem` or any other shell-executing helper as a candidate for the same class of defect
6. Keep the router's management interface on trusted networks and off any wide-area-facing surface. This is exposure control, not a fix, and it should not be mistaken for removing the defect
7. Add a regression test that submits a `newmac` value containing shell metacharacters and asserts that the handler rejects it or performs no shell-out; keep the test against every firmware image that ships this CGI
8. Until a fix ships, treat the router administrator credential as equivalent to command execution on the device and rotate it wherever the management interface has been reachable by untrusted parties

## References

- https://0day-rubbish.com/blog/webupg-mac-command-injection-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---
Written by the 0day Rubbish Research Team.
