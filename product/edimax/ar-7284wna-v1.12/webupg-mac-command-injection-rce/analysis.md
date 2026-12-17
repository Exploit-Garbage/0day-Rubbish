# Edimax AR-7284WnA v1.12 - webupg newmac Command Injection Executing as Root Through tbsSystem

## 1. Overview

This document sets out the evidence for an authenticated OS command injection in the management web plane of the Edimax AR-7284WnA VDSL2 router, firmware v1.12. The defect lives in the CGI program `/usr/www/cgi-bin/webupg`. The program recognizes a small set of actions and, for one of them, takes a request field named `newmac` and interpolates it into a shell command executed through a `system()`-equivalent helper. The record classifies the finding as CWE-78 and the authentication class as Authenticated (an administrator session on the router's web interface). This document follows the record's own evidence and does not widen its claims.

The record describes the AR-7284WnA as a Taiwan, closed-source commercial VDSL2 wireless router. Firmware v1.12 ships in the archive `AR-7284WnA_v112.zip`, and the analyzed binary is `/usr/www/cgi-bin/webupg`, a 25,212-byte ELF of 32-bit big-endian MIPS-I type, dynamically linked against uClibc 0.9.27. The executable carries no section headers; the record's dynamic attempt to load it under qemu-user was rejected by the ELF loader, which is why the static work was performed on raw disassembly and the dynamic work was a sink-level replication. The web server in front of the CGI is mini_httpd, listening on ports 80 and 443, and the program is described as the firmware-upload and factory-diagnostics CGI.

The action interface is reached by an HTTP POST to `/cgi-bin/webupg`. A request body carries a `name=` prefix whose value selects the action. The dispatch chain includes actions for system-event-log download, configuration download, the vulnerable `mac` action and a shell action; only the `mac` action is analyzed here. For `mac`, the binary calls `UPGCGI_ModifyMac`, which parses the request body into fields keyed by name, decodes each value, looks for `newmac`, and passes the value to a format string that is then executed. The format `echo %s>/proc/llconfig/macaddr` is built with `sprintf` and handed to `tbsSystem`, a library helper that forks and `execv`s `/bin/sh` with `-c`. The value is unquoted, so the shell parses it a second time, and shell metacharacters inside `newmac` become executable syntax.

Three facts make this a command-injection finding rather than a functional quirk. First, the record found no validation: the binary imports no MAC, IP, host, regular-expression or numeric-conversion helper, and no call instruction sits between the parse of `newmac` and the `sprintf`. Second, the record shows that the string decoder in the parse loop is `UrlUnEsc`, which is a percent-decoder rather than a filter and restores the very bytes an attacker needs. Third, the execution helper is shell-based: `/lib/libssap.so` builds an argument vector of `{"sh", "-c", cmd, NULL}` and calls `execv("/bin/sh", argv)`, so `/bin/sh` performs a full second pass over the constructed string. The chain therefore delivers arbitrary shell command execution to a caller who already holds the administrator session, and the record's replication shows the injected `id` running as root.

The verification boundary must be stated before the details. The record's dynamic evidence is a sink-level replication, not a live-device exploit. Because the MIPS binary cannot be loaded by qemu-user, the researcher constructed the exact command string the handler would build for a given `newmac` value and ran that string under busybox ash, the shell family recorded for the device, on a cloud-hosted server. The result was a marker containing `uid=0(root) gid=0(root) groups=0(root)` with owner `0/0`. The static analysis proves that the device builds this string and calls `tbsSystem`; the dynamic run proves that the string, under the device's shell semantics, executes the injected command as root. The record contains no live-device observation: no physical router was driven, and the record's description of the live-device request is written in terms of the expected outcome. This advisory preserves that boundary throughout.

## 2. Vulnerability Summary

The record's material maps onto the following elements:

| Element | Recorded value |
|---|---|
| Product | Edimax AR-7284WnA VDSL2 router |
| Firmware | v1.12 |
| Component | `/usr/www/cgi-bin/webupg`, 25,212-byte ELF, 32-bit MSB MIPS-I |
| Action | `mac`, dispatched to `UPGCGI_ModifyMac` at `0x40268c` |
| Source | the `newmac` request field |
| Sink | `sprintf` into `echo %s>/proc/llconfig/macaddr`, then `tbsSystem` at `0x4027dc` |
| Execution helper | `/lib/libssap.so` `sym.tbsSystem` at `0x2bce8`, fork plus `execv("/bin/sh", argv)` |
| Authentication class | Authenticated (an administrator session on the router's web interface) |
| CWE | CWE-78 |
| CVSS | 7.2 High |
| Identifier | no identifier assigned |

The chain is a straight line of data movement: the request body is parsed; the `name=` field selects `mac`; the handler parses `newmac`; the value is URL-decoded; it is interpolated into a format string; the resulting string is executed through a shell. There is no transformation at any point that constrains shell syntax. The record's import-table enumeration shows that no validator is linked into the binary, and its instruction trace shows that the code path from the assignment of the `newmac` pointer to the `sprintf` call contains no call at all. The finding therefore does not depend on a missing branch or a rare state; the sink is reached on the normal path for a well-formed `name=mac` request.

The record also rules out two alternative explanations that would reduce the finding. `UrlUnEsc` is not a sanitizer: it decodes `%XX` sequences in place, so a value that arrives percent-encoded is restored to its literal bytes before the sink. And the record's refutation pass found no length cap that would prevent the short payload, so a payload that fits comfortably in a request body remains viable. The only authentication barrier in front of the dispatch is the sessionid check described in the next section; the action is not reachable before that gate.

The record separately notes that default credentials, where present, are a different finding and are not the RCE vector used here. This advisory makes no credential claim and does not present the chain as an authentication bypass. It consumes a valid administrator session and, for that reason, the privilege requirement in the published score is High.

## 3. Authentication Boundary

The authentication logic sits in `UPGCGI_Main` and in `UPGCGI_CheckAuth`. The record's trace shows `getenv("HTTP_COOKIE")` at `0x401930`; when the variable is absent the program reaches `0x401a78` and exits through an "Authentication failed" path. When a cookie is present, `0x4019c4` looks for `sessionid` and `strchr(token, '=')` isolates its value. The value is passed to `UPGCGI_CheckAuth` at `0x401a0c`.

Inside `UPGCGI_CheckAuth`, a null sessionid is rejected at `0x404704`. The function builds a message of the form `sessionid=%s` at `0x4047d0` and a companion string `action=control` at `0x404800`, then sends them toward the device's logic daemon with `MSG_SendMessage` at `0x40481c`. It reads the response with `MSG_ReceiveMessage` at `0x40488c`, validates the reply's magic value `0x803a` and module identifier `0x272e` at `0x4048f8` and `0x404910`, and compares the returned result string against the expected value at `0x404a40`. Success is an exact match, returned as zero.

The caller uses that zero as the only switch. At `0x401a28` the flag is set to one only when `UPGCGI_CheckAuth` returns zero, and at `0x401a70` a `bnez` on that flag is the single edge into the dispatch block at `0x401a90`. The record states that the dispatch point has only one cross-reference, this authenticated branch, and therefore finds no pre-authentication path. The web server itself adds no second gate: mini_httpd is launched without the `-a` Digest option, so the in-process sessionid check is the single hard gate rather than one of two independent checks.

This boundary is what makes the authentication class Authenticated (an administrator session on the router's web interface). The record does not describe any lower-privilege account tier that can reach the action, and it does not describe any request path that reaches the dispatch without a valid session. For the score, that is the basis for the High privilege requirement: the attacker must hold a router administrator session, not merely network reachability. For the impact discussion, it means the defect is a post-authentication escalation from the settings interface to shell command execution, not a bypass of the interface's access control.

## 4. Attack Surface

The surface is the router's management web plane: mini_httpd on ports 80 and 443 serving the CGI program `/usr/www/cgi-bin/webupg`. The record identifies the program as handling firmware upload and factory diagnostics. The CGI interface is reached by POST to `/cgi-bin/webupg`, and its dispatch table is keyed by a `name=` field in the request body.

The action extraction in `UPGCGI_Main` is simple enough to state directly. `strstr(body, "name=")` at `0x401b5c` uses the literal `name=` stored at `0x405698`; the result is advanced five bytes at `0x401b78` so that it points past the prefix; `strtok` at `0x401b8c` with the delimiter `&` at `0x4056a0` yields the first token; and `strdup` at `0x401ba4` keeps that action string. A string comparison chain follows at `0x401bc4` and onwards. The comparison for `mac` is at `0x401c80`, against the literal `mac` at `0x4056e0`, and its target is `UPGCGI_ModifyMac` at `0x40268c`.

The dispatch chain also recognizes actions for system-event-log download, configuration download and a shell action. Those actions are outside this analysis; the record's evidence for this advisory concerns only the `mac` branch and its `newmac` parameter. The attack surface claimed here is therefore narrow on purpose: an authenticated POST to the management CGI, with `name=mac` and a `newmac` value. The record does not establish any additional pre-condition, such as a particular content type, a particular HTTP verb beyond POST, or a particular network position beyond reachability of the management interface.

## 5. Sink Identification

The sink handler is `UPGCGI_ModifyMac`, whose recorded range is `0x40268c` to `0x402888`, 512 bytes. Its parse loop begins at `0x4026e4` with `strtok(querystring, "&")`, decodes each token at `0x402708` with `UrlUnEsc`, locates the separator with `strchr(s0, '=')` at `0x402724`, and compares the field name against `newmac` at `0x402754`, using the literal at `0x4058ac`. On a match, `0x402770` sets the value pointer to one byte past the equals sign, and `0x402784` fetches the next token. The loop ends at `0x40279c`.

The sink path begins at `0x4027a0`, where a branch on the found value leads to the construction block at `0x4027b0`. The function loads the format string `echo %s>/proc/llconfig/macaddr`, confirmed in the record at `0x4058b4`. The call to `sprintf` builds the command with the raw `newmac` value; the record's detailed instruction trace places this `sprintf` call at `0x4027c8`, while the result record and the exploit script's banner cite the same `sprintf` construction at `0x4027bc`. The three sources agree on the format, on the absence of validation and on the next call, so the discrepancy is one of address labeling between records rather than a difference in behavior. Immediately after construction, `tbsSystem` is called at `0x4027dc`.

`tbsSystem` is in `/lib/libssap.so` at symbol offset `0x2bce8`. The record's trace shows `fork()` at `0x2bd48`; the child builds the argument vector `{"sh", "-c", cmd, NULL}` at `0x2bd7c` and `0x2bd9c`; and `execv("/bin/sh", argv)` follows at `0x2bdf4`. The practical meaning is full shell interpretation of the command string. Semicolons, pipes, ampersands, backticks, dollar-parenthesis substitutions, redirections, newlines and comments are all interpreted by `/bin/sh -c`, and the handler applies no allowlist, blocklist, length restriction or escaping to the interpolated value.

The record's negative evidence is as important as the trace. The binary's complete import table contains no `tbsCheckIp`, `tbsCheckHost`, `tbsCheckHostIpEx`, `tbsCheckMac`, `regcomp`, `regexec`, `inet_aton`, `inet_addr` or `sscanf`. The only string functions imported are `strchr`, `strcmp`, `strdup`, `strlen`, `strncasecmp`, `strncmp`, `strncpy`, `strstr`, `strtok`, `sprintf` and `vsnprintf`; none sanitizes shell metacharacters. Between `0x402770` and `0x4027c8`, the record finds only the loop-continuation `strtok` and the `bnez` sink guard, with no call instruction. That is the strongest form of the validator claim available: the code that the record inspected contains neither a call to a sanitizer nor an inline filter between source and sink.

## 6. Source Identification

The source is the `newmac` field of the POST body. Its selection happens in the parse loop at `0x4026e4` through `0x40279c`. Each token is decoded by `UrlUnEsc` at `0x402708`, the equals sign is located at `0x402724`, and the field name is compared with `newmac` at `0x402754` against the literal at `0x4058ac`. On match, `0x402770` sets the value pointer to the bytes after the equals sign. That value is the string the handler later places into the format string at `0x4027c8` and executes at `0x4027dc`.

The source is attacker-controlled within the limits of an authenticated request. The request body is form-encoded, and the recorded exploit sends it URL-encoded; the handler's own `UrlUnEsc` then decodes the value. Because the decoder runs before the sink and does not remove shell syntax, a percent-encoded metacharacter and a raw metacharacter both arrive at the shell as syntax. The record's refutation pass states that `UrlUnEsc` is not a sanitizer and that no length cap blocks the short payload; both points are consistent with the parse-loop trace.

Two details of the source matter for reproducing the finding. First, the action selector is also sourced from the body: `UPGCGI_Main` extracts the `name=` value at `0x401b5c` and compares it against `mac` at `0x401c80`. Second, the session is supplied by the `sessionid` cookie and validated before dispatch, as described in section 3. The source of the command text is the `newmac` field; the source of authorization is the administrator session. Both are required, and they are separate inputs.

## 7. Data Flow

The end-to-end path, with the record's addresses, is as follows.

1. The administrator session exists and is presented in `HTTP_COOKIE` as a `sessionid` value.
2. An HTTP POST to `/cgi-bin/webupg` carries the body `name=mac&newmac=<value>`.
3. `UPGCGI_Main` at `0x401728` runs `UPGCGI_CheckAuth` at `0x4046cc`; success is required before the dispatch block.
4. `get_line_from_post` at `0x401b2c` reads the body. `strstr` at `0x401b5c`, pointer arithmetic at `0x401b78`, `strtok` at `0x401b8c` and `strdup` at `0x401ba4` produce the action string.
5. The comparison at `0x401c80` matches the action against `mac`, and control moves to `UPGCGI_ModifyMac` at `0x40268c`.
6. The parse loop at `0x4026e4` decodes tokens with `UrlUnEsc` at `0x402708`, isolates names at `0x402724`, and finds `newmac` at `0x402754`. `0x402770` sets the value pointer.
7. `0x4027bc` loads the format string and `0x4027c8` builds `echo %s>/proc/llconfig/macaddr` with the raw value.
8. `tbsSystem` at `0x4027dc` forks and executes `/bin/sh -c` on the built string.
9. The shell parses the string a second time. A value beginning with `;` terminates the original `echo`, the following text runs as a command, and a trailing `#` comments out the original redirection into `/proc/llconfig/macaddr`.

The exact construction recorded for the payload is:

```text
newmac value : ;id>/tmp/marker_webupg_mac;#
sprintf result: echo ;id>/tmp/marker_webupg_mac;#>/proc/llconfig/macaddr
shell parse   : echo        ; id>/tmp/marker_webupg_mac ; #>/proc/llconfig/macaddr
```

The first `echo` has no argument, the injected `id` writes its output to the marker, and the `#` starts a comment so the handler's intended write to `/proc/llconfig/macaddr` never happens. The record's payload does not require spaces around the operators, which is why the same string survives both the form encoding and the handler's tokenization. The record's falsifier examined the URL decode and the absence of a length cap, and concluded that neither prevents this short form.

## 8. Exploit Construction

The complete interface recorded for a live authenticated request is:

```text
POST /cgi-bin/webupg HTTP/1.1
Host: <target>
Cookie: sessionid=<valid_authenticated_session>
Content-Type: application/x-www-form-urlencoded
Content-Length: <len>

name=mac&newmac=<PAYLOAD>
```

The recorded payload is `;id>/tmp/marker;#`, and the corresponding URL-encoded body is `name=mac&newmac=%3Bid%3E%2Ftmp%2Fmarker%3B%23`. The record also shows the short form with the URL-encoded hex characters in a live request example. The leading semicolon is the injection separator; the trailing `;` and `#` close the shell statement and comment out the handler's own redirection. No filtering of `;`, `>`, `#`, space or newline is applied by the handler, so the construction does not need to avoid them.

The sessionid is obtained by logging in as the router administrator and taking the session cookie from the login exchange; the exploit script's header records that this is a separate login step (the record names a `webproc` login endpoint) and that the session is the prerequisite for the request. The record treats default credentials as a distinct issue and not as the vector; this advisory does not rely on them. The sessionid must be valid for the current administrator session, and the record's expected failure mode for an invalid or expired session is the authentication boundary described in section 3.

The request is blind. `tbsSystem` executes the command but does not return command output to the HTTP response, and the record's own expected-outcome note says the injected `id` runs as root and writes the marker. Confirmation therefore comes from a side effect: in the recorded replication, the marker's content and ownership. The accompanying PoC adapts the recorded request use to an argument-based interface; it keeps the request shape, the cookie, and the payload construction, and it writes only an identity marker under `/tmp`. It does not provide a command parameter beyond that marker behavior.

## 9. Dynamic Verification

The dynamic evidence is a sink-level replication. The record states that qemu-mips-static cannot load the no-section-header MIPS `webupg` binary because the ELF loader rejects it. The work was therefore degraded to constructing the exact sink string and executing it under the device's shell family. The host was a cloud-hosted server running as root on native x86-64; the shell used was busybox ash, located at `/usr/sbin/busybox` in the recorded run, with the record's rationale that the device `/bin/sh` is busybox ash.

The exact sink string constructed for the run and the observed result were:

```text
[*] newmac payload      : ;id>/tmp/marker_webupg_mac;#
[*] Constructed sink str: echo ;id>/tmp/marker_webupg_mac;#>/proc/llconfig/macaddr
[*] Device sink         : sprintf(buf, "echo %s>/proc/llconfig/macaddr", newmac)
[*] Device exec         : tbsSystem(buf) = /bin/sh -c buf
[*] sh exit code: 0
[+] Marker content      : uid=0(root) gid=0(root) groups=0(root)
[+] Marker owner uid/gid: 0/0
[+] ROOT EXECUTION CONFIRMED (uid=0). Command injection succeeds under the device shell.
```

The result record's own self-verify run reports the same marker content and the same `0/0` ownership, and reports the shell exit code as zero. The marker was created by the injected `id` under the reconstructed command. The record does not describe a benign control request for this finding; the falsification pass was a static refutation attempt rather than a negative dynamic control, and the record's dynamic claim is limited to the root marker above.

The important boundary is the split between what the static and dynamic evidence each prove. The static evidence proves that the device constructs this exact string from `newmac` and calls `tbsSystem`, whose implementation is the `/bin/sh -c` execution shown in section 5. The dynamic evidence proves that the string, when executed by busybox ash, runs the injected `id` and produces a root-owned marker. The dynamic run does not prove that the router's CGI process was driven, and the record does not claim that a live request was sent to the device. The record's web plane note that `webupg` runs under `mini_httpd -u root` supplies the device-side privilege identity; the replication host was run as root, so the root marker should be read as proof of shell semantics and sink construction, not as a separate measurement of the device's uid.

The record also carries an independent re-derivation and a refutation attempt over the same binary. The re-derivation confirmed the absence of a validator, the empty interval between source and sink, and the shell-based helper; the refutation attempt did not refute the chain and reached the same authenticated classification. This supports the static conclusion without changing the verification boundary above.

## 10. Reachability and Security Impact

Reachability is defined by the authentication boundary and by the web interface. The action is reached through an HTTP POST to `/cgi-bin/webupg` on the management web plane that mini_httpd serves on ports 80 and 443. The record does not document a separate reachability experiment from outside the management network, and this advisory does not add one. What the record does establish is that, once a request reaches the dispatch with a valid administrator session, the `mac` action is reachable on the normal path and the `newmac` value reaches the shell without a validator. The published score's Network attack vector is consistent with the recorded HTTP interface; the record does not make a wide-area exposure claim.

The security impact follows from the execution identity. The record places the CGI under `mini_httpd -u root`, so the injected command runs with root authority on the device. That converts the administrator's web session into general command execution; the attacker is no longer limited to the MAC address write the action was designed for. The record's marker content, `uid=0(root) gid=0(root) groups=0(root)`, is the measured replication result for the shell semantics, and the artifact note above supplies the device-side privilege context. The record does not enumerate downstream effects such as persistence or lateral movement, and this advisory does not extend the claim beyond root command execution on the device.

The action is blind, which matters for both exploitation and detection. `tbsSystem` does not return output to the HTTP response, so an attacker must use a side effect and an operator must look for one. A device that logs the CGI request may show an ordinary authenticated firmware-diagnostics POST with a `newmac` value, and the marker file is the proof used in the record rather than a response. The finding does not create a pre-authentication path and does not remove the administrator credential requirement; its significance is the escalation available to a holder of that credential, and the defect is present on the normal handling path of the action.

## 11. Fix Recommendations

1. Validate `newmac` as data. Accept only a strict MAC-address form with an explicit length limit, and reject everything else before any file or command use. A blocklist of characters is not sufficient here; the record's evidence is that no validator exists at all, and the class is best closed with an allowlist.
2. Do not build a shell command for this write. Use ordinary file I/O against `/proc/llconfig/macaddr`, or an argument-array `execve`-family call, so request data never becomes shell text. This removes the vulnerability rather than filtering today's metacharacters.
3. If a shell path must remain for a release, single-quote the value with correct single-quote escaping and add an assertion that the final command string contains no shell operators, substitution syntax or comments; fail the request when the assertion fails.
4. Run the CGI under a dedicated unprivileged identity. The record places `webupg` under `mini_httpd -u root`; reducing that user does not fix the injection but limits the reach of this and any other web-plane defect.
5. Audit the other actions recognized by `webupg`, and any other call site that passes request-derived data to `tbsSystem`, for the same interpolation pattern. The record's import-table enumeration is a model for the audit: look for the absence of validators and for string-to-shell helpers, not only for known vulnerable function names.
6. Keep the management interface on trusted networks and off wide-area-facing exposure. This is containment, not remediation, and the administrator session should be treated as command-level access until a patch is available.
7. Add a regression test that submits a `newmac` value containing shell metacharacters and asserts rejection or no shell-out, and run it against every firmware image that ships this CGI.

## 12. CWE

The recorded classification is CWE-78 (Improper Neutralization of Special Elements used in an OS Command, OS command injection). The evidence fits the class directly: a request-derived value is written into a command string, the string is passed to an execution helper that runs `/bin/sh -c`, and the shell interprets part of the value as syntax. The handler's format `echo %s>/proc/llconfig/macaddr`, the `sprintf` at `0x4027c8` and the `execv("/bin/sh", argv)` at `0x2bdf4` are the three links that make it a command-injection chain.

No secondary CWE is recorded for this finding, and this advisory does not assign one. The absence of a validator is not recorded as a separate class; it is the condition that makes the command injection reachable. The authentication gate is not part of the CWE classification: the action is legitimately restricted to an administrator, and the defect is what the action does with the administrator's input, not who is allowed to call it.

---
Written by the 0day Rubbish Research Team.
