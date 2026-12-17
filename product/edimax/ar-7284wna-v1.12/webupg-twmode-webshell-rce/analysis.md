# Edimax AR-7284WnA VDSL2 router v1.12 - Hardcoded-Key twmode Web-Shell Backdoor in the webupg shell Action

## 1. Overview

The Edimax AR-7284WnA is a closed-source commercial VDSL2 wireless router. Its administrative web
interface is served by `mini_httpd` on ports 80 and 443, which dispatches requests under `/cgi-bin/` to
CGI programs in `/usr/www/cgi-bin/`. The CGI that carries this finding is `/usr/www/cgi-bin/webupg`, a
25,212-byte binary built for MIPS 32-bit big-endian (MIPS-I), dynamically linked against uClibc 0.9.27,
and shipped without section headers. The record analyzes firmware v1.12, obtained as the image
`AR-7284WnA_v112.zip` and unpacked to a root filesystem for review.

The finding is a diagnostic web shell that was shipped in production firmware and left gated by a static
word. The CGI's main dispatcher, `UPGCGI_Main` at `0x401728`, recognises a `shell` action by comparing
the `name` field against the literal `shell` at `0x4056e4`, with the comparison at `0x401cc4`; a match
enters `UPGCGI_WebShell` at `0x40288c`. That function parses the POST body, takes two fields named `key`
and `cmd`, and compares `key` against the compile-time string `twmode` stored at `0x4058dc` (comparison
at `0x402a14`). A match sends `cmd` unfiltered into `sprintf(buf, "%s 2>&1", cmd)` at `0x402a48`, and
the resulting buffer to `popen(buf, "r")` at `0x402a6c`. The child's output is read by a `fgets` loop at
`0x402b78`-`0x402ba8` and printed into the HTTP response. Nothing in that path inspects the command text;
the key equality check is the only guard.

The second piece of context is that the shipped web interface advertises the action. The
`factory_mode.html` page contains a form that posts `name=shell` with a `key` field and a `cmd` field to
`/cgi-bin/webupg`. The page's script fills the `key` field from the MAC address the operator entered, and
a MAC address cannot equal the literal `twmode`; the visible diagnostic shell therefore never activates
the backdoor through normal interaction. The static string is a hardcoded credential (CWE-798), and the
unfiltered `cmd` flow into `popen` is a shell command execution sink (CWE-78). The two are chained: the
hardcoded key is the gate, the shell execution is the effect.

The authentication boundary is post-authentication and was established from the binary. `UPGCGI_Main`
reaches the action dispatch at `0x401a90` only on the branch guarded at `0x401a70`, after
`UPGCGI_CheckAuth` at `0x4046cc` has validated the `sessionid` cookie through the device's messaging IPC
to the logic daemon. The record finds no pre-authentication path for the `shell` action. The attacker in
this chain is therefore an administrator holding a legitimate session; `twmode` is a secondary secret
inside that session, not an authentication bypass.

One boundary statement belongs at the top of any reading of this advisory. Verification was a sink-level
replication on a cloud-hosted verification host, not a live device. The record states that
`qemu-mips-static` cannot load the no-section-header MIPS `webupg` image, so the popen sink was
reproduced by constructing the exact command string the device would build and executing it under the
device shell family, busybox ash. No physical router was driven, no live HTTP request appears in the
record, and the request path, session gate, parameter extraction and sink location are disassembly-level
while the command-execution behavior is replication-level. Section 9 keeps those halves separated. No
identifier has been assigned to this finding; the record states that no CVE covers it.

## 2. Vulnerability Summary

| Item | Value established by this research |
|---|---|
| Vendor | Edimax, Taiwan, closed-source commercial networking vendor |
| Product | AR-7284WnA VDSL2 wireless router |
| Version analyzed | firmware v1.12 |
| Platform | MIPS 32-bit big-endian, MIPS-I, uClibc 0.9.27, dynamically linked, no section headers |
| Web server | `mini_httpd` on ports 80 and 443 |
| Vulnerable CGI | `/usr/www/cgi-bin/webupg`, 25,212 bytes |
| Action | `name=shell`, compared at `0x401cc4` against the literal at `0x4056e4` |
| Handler | `UPGCGI_WebShell` at `0x40288c`, interval `0x40288c`-`0x402c08`, 896 bytes |
| Gate | hardcoded string `twmode` at `0x4058dc`; `strcmp` at `0x402a14` |
| Source parameters | `key` (matched at `0x402954`, literal at `0x4058d4`) and `cmd` (matched at `0x402984`, literal at `0x4058d8`), both parsed from the POST body |
| Sink | `sprintf` at `0x402a48` with format `"%s 2>&1"` at `0x4058e4`, then `popen` at `0x402a6c` with mode `r` at `0x4058ec` |
| Output channel | `fgets` loop at `0x402b78`-`0x402ba8`, printed into the HTTP response; non-blind |
| Session gate | `UPGCGI_CheckAuth` at `0x4046cc`, `sessionid` cookie validated through device messaging IPC |
| Reachability of action | authenticated branch only, dispatch at `0x401a90` guarded at `0x401a70` |
| Published score | 7.2 High - `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` |
| CWE | CWE-798 (hardcoded key) chained to CWE-78 (OS command execution) |
| Identifier | no identifier assigned |

### Vulnerability Summary mechanics

The reconstructed handler reads:

```c
/* UPGCGI_WebShell @0x40288c, 0x40288c-0x402c08, 896 bytes */
key = NULL;
cmd = NULL;
/* parse loop 0x4028e4-0x4029dc: strtok by "&", UrlUnEsc, strchr '=' */
if (field is "key") key = value;             /* compare @0x402954, literal @0x4058d4 */
if (field is "cmd") cmd = value;             /* compare @0x402984, literal @0x4058d8 */

if (key == NULL) goto exit;                  /* 0x4029e4 */
if (cmd == NULL) goto exit;                  /* 0x4029ec */
if (strcmp(key, "twmode") != 0) goto exit;   /* 0x402a14, literal @0x4058dc */

sprintf(buf, "%s 2>&1", cmd);                /* 0x402a48, format @0x4058e4 */
p = popen(buf, "r");                         /* 0x402a6c, mode @0x4058ec */
while (fgets(line, sizeof(line), p))         /* 0x402b78-0x402ba8 */
    printf("%s", line);                      /* output returned to the HTTP response */
```

Three decisions carry the finding. The handler gates on a compile-time string and treats knowing it as
sufficient authority within the session. It hands an arbitrary command value to `popen`, whose execution
model is `/bin/sh -c`. It then returns the command's output to the requester, so the flaw is an
interactive shell rather than a blind action.

### Vulnerability Summary preconditions

1. The attacker holds an administrator session on the router's web interface, obtained through normal
   login, and sends the request with that session's `sessionid` cookie.
2. The attacker knows the hardcoded string `twmode`. The string is present in the shipped firmware image
   and is not a user-configurable secret.
3. Nothing else. No memory grooming, no reboot window, no specific client software and no separate
   exploit prerequisite is recorded.

The record also notes an important distinction. A separate command-execution path exists in the same
binary; the record distinguishes it from this `shell` action by action name, handler function, parameter
set, sink function, gate and output visibility. The `twmode` gate and the `key` plus `cmd` parameter pair
are specific to this finding, and the two are not merged here.

## 3. Authentication Boundary

### Authentication Boundary - what the gate is

The action is reachable only behind `UPGCGI_CheckAuth` at `0x4046cc`. The record describes that check as a
hard gate: the CGI extracts the `sessionid` cookie, passes it through the device's messaging IPC to the
logic daemon, and proceeds only when the daemon validates it. In `UPGCGI_Main` at `0x401728`, the action
dispatch is reached at `0x401a90` along a path guarded at `0x401a70`; the record states that no
pre-authentication path exists. This fixes the authentication class as authenticated, with an
administrator session on the router's web interface as the required credential.

### Authentication Boundary - what the chain does not do

- It does not bypass authentication. The `sessionid` gate is consumed, not defeated.
- It does not use a factory default credential as the vector. The record expressly sets aside its
  separate default-credential finding and says the default credentials are not the RCE vector here.
- It does not treat `twmode` as a way around the session. The static word is a second, independent
  secret that is checked inside the already-authenticated request.
- It does not attack the messaging IPC or session handling. The request carries a valid session and the
  CGI's own validation confirms it.

### Authentication Boundary - why that boundary still matters

An administrator can already change settings, so the question is what the injection adds. The product's
intended administrative surface is a finite set of management operations; none of them is "run an
arbitrary command and return its output". The `shell` action crosses that boundary: it converts the web
session into an operating-system shell whose identity the record attributes to `webupg`, namely root under
`mini_httpd -u root`. A deployment that treats the administrator's password as the limit of the web
interface's authority must now treat a leaked session, or a request crafted with session knowledge, as a
path to the device's operating system. Because the gate is a string that cannot be rotated in the field,
changing the administrator password does not remove the backdoor's value to an attacker who obtains a
session.

## 4. Attack Surface

### Attack Surface - the web plane

The router's administrative interface is `mini_httpd` on ports 80 and 443. Requests to `/cgi-bin/webupg`
are handled by `/usr/www/cgi-bin/webupg`. The record identifies `UPGCGI_Main` at `0x401728` as the dispatch
entry point and shows the action selection at `0x401cc4`, where the parsed `name` field is compared with
`shell` at `0x4056e4`. A match calls `UPGCGI_WebShell` at `0x40288c`.

The shipped `factory_mode.html` page contains a live form for this action:

```html
<form id="cmdform" method="post" action="/cgi-bin/webupg">
    <input type="hidden" name="name" value="shell" />
    <input type="hidden" name="key" id="key" value="" />
    <input type="hidden" name="cmd" id="cmd" value="" />
</form>
```

### Attack Surface - why the surface is post-authentication

The form is not a pre-auth surface. It belongs to an administrative page, and the action it posts to is
reachable only after `UPGCGI_CheckAuth` at `0x4046cc` has accepted the session. The vulnerable interface
is therefore the authenticated management plane, and the attack surface is exactly the set of principals
that can hold an administrator session on the router's web interface.

### Attack Surface - the decoy problem

The form's own script sets the `key` field to the MAC address the operator types. A MAC address consists
of hexadecimal characters and can never equal the literal `twmode`, which is not a MAC address. The
shipped interface therefore never calls the backdoor through normal use: an operator who submits the form
as designed fails the `strcmp` at `0x402a14` and exits. This is what makes the static word a backdoor
credential rather than a feature toggle. The action remains live in the binary, and the parameter names
need only be discovered by reading the form or the binary to reach it.

## 5. Sink Identification

### Sink Identification - the exact sink

`UPGCGI_WebShell` at `0x40288c` is 896 bytes, spanning `0x40288c`-`0x402c08`. Its sink sequence is:

```c
sprintf(sp + 0x18, "%s 2>&1", s3);   /* 0x402a48, format @0x4058e4 */
popen(sp + 0x18, "r");               /* 0x402a6c, mode @0x4058ec */
```

The record confirms the format string at `0x4058e4` as `"%s 2>&1"` and the mode string at `0x4058ec` as
`"r"`. The first argument is the `cmd` value, named `s3` in the record's register analysis. The `fgets`
loop from `0x402b78` through `0x402ba8` reads the child's output and `printf`s it to the HTTP response,
which is why the record calls the result non-blind.

### Sink Identification - no command filtering

The record searched the instruction stream from the `strcmp` at `0x402a14` to the `popen` at `0x402a6c`
and found no sanitization of `s3`. It also records that the binary contains no `tbsCheck*` helper, regex
routine or character loop that would filter the command. The helper name `tbsSystem` appears elsewhere in
the record's comparison of this action with another path, but this handler does not call it; the sink here
is `popen`. A separate dead branch at `0x402a0c` (`beqz a1, 0x402a30`) is a no-op because `a1` holds the
address of the `twmode` literal and is never zero; the real gate is the comparison at `0x402a14`.

### Sink Identification - execution identity

`popen` runs its argument through `/bin/sh -c`. The record states that `webupg` runs as root under
`mini_httpd -u root`, so the shell and the command inherit that identity on the device. The dynamic
verification did not observe a device; it reproduced the sink string under busybox ash on a verification
host that was itself running as root, and the resulting `uid=0(root)` line is the measured replication
result. The mapping to the device therefore rests on the record's statement about the CGI's runtime
identity, not on a live-device observation, and the advisory keeps that boundary labeled.

## 6. Source Identification

### Source Identification - the two parameters

The handler parses the POST body with `strtok` on `&`, unescapes each value with `UrlUnEsc`, and splits on
`=` with `strchr`. Two matches are retained. The comparison at `0x402954` against the literal `key` at
`0x4058d4` captures the value into the variable the record calls `s2`; the comparison at `0x402984`
against the literal `cmd` at `0x4058d8` captures the value into `s3`. The record identifies `s3` as the
command that reaches the sink.

### Source Identification - the gate sequence

The checks in order are: if no key was supplied, exit (`0x4029e4`); if no command was supplied, exit
(`0x4029ec`); load the literal `twmode` (`0x402a04`, string at `0x4058dc`); compare with `strcmp` at
`0x402a14`; if the result is zero, branch to the sink at `0x402a38`, otherwise exit. The equality check
is the only condition on the key. The record confirms that the `strcmp` is an
equality gate on the credential and not a sanitizer, and that the command is not filtered anywhere
downstream.

### Source Identification - the hardcoded credential

The string `twmode` is compiled into the binary at `0x4058dc`. Because it is not configurable, it cannot
be rotated by an owner, and because the form fills the field with a MAC address, the visible interface
does not invoke it. An attacker who reads the form's field names and the binary's literal can post
`key=twmode` directly. In CWE terms the defect is use of a hard-coded credential: knowledge of a static
secret grants access to the dangerous function. The session gate still applies, so this is not a
credential that replaces authentication; it is a second, embedded credential that unlocks the shell.

## 7. Data Flow

### Data Flow - end to end

```
[ADMINISTRATOR SIDE]                    [ROUTER, mini_httpd + webupg]
administrator logs in -> sessionid cookie
        |
        |  POST /cgi-bin/webupg
        |  body: name=shell&key=twmode&cmd=<shell command>
        v
mini_httpd (:80/:443) -> /usr/www/cgi-bin/webupg
UPGCGI_Main @0x401728 -> strcmp(action, "shell") @0x401cc4 -> UPGCGI_WebShell @0x40288c
key "twmode" @0x402a14 passes; cmd has no filter
        |
        |  sprintf(buf, "%s 2>&1", cmd) @0x402a48
        |  popen(buf, "r") @0x402a6c -> /bin/sh -c "<cmd> 2>&1"
        v
fgets loop @0x402b78-@0x402ba8 -> output written to HTTP response (non-blind)
```

### Data Flow - properties worth naming

- The taint is plain string data carried from the POST field into a stack buffer and then into the
  command interpreter. There is no overflow in this chain and none is needed.
- The decisive re-parse is performed by the component the handler itself invokes: `popen` uses
  `/bin/sh -c`, so the product supplies the shell parser between the CGI and the command.
- The output path is the same channel as the request. A single HTTP response contains the command's
  stdout and stderr, which the record calls non-blind.
- Nothing in the chain depends on validator byte quirks, HTTP framing oddities or SOAP-style envelope
  parsing; the request is an ordinary form POST.

## 8. Exploit Construction

The exploit is a single authenticated POST. The complete interface recorded in the research record is:

```http
POST /cgi-bin/webupg HTTP/1.1
Host: <target>
Cookie: sessionid=<valid_authenticated_session>
Content-Type: application/x-www-form-urlencoded
Content-Length: <len>

name=shell&key=twmode&cmd=<PAYLOAD>
```

The path is `/cgi-bin/webupg` on the router's web server. The only credential the request needs is the
administrator's `sessionid` cookie, which is obtained by logging in to the web interface normally. The
`key` field is the static `twmode`; the `cmd` field is the command to run.

### Exploit Construction - payload

The record's example payload is `cmd=id`, which the device would build into the sink string `id 2>&1` and
hand to `popen` at `0x402a6c`. The reproduction under busybox ash returned `uid=0(root) gid=0(root)
groups=0(root)` for that string. Any shell command works, because nothing filters `s3`: the record lists
`cat /etc/passwd`, `uname -a` and a netcat reverse shell among the possible commands. The output is
returned, so the operator does not need a callback channel to confirm execution; the response body carries
the result.

### Exploit Construction - the shipped PoC

The PoC in this package's `exploit/` directory adapts the recorded exploit. It accepts `--target` and
`--port` (default target `192.0.2.10`, default port 80), a required `--sessionid`, and a `--command`
argument whose default writes and reads back a non-destructive marker under `/tmp`. It URL-encodes the
command, sends `name=shell&key=twmode&cmd=<command>` to `/cgi-bin/webupg` with the session cookie, and
prints the HTTP status and response body. It performs one request and reports the raw response; it does
not interpret device state, install persistence or open an interactive channel. The default marker
command is `id>/tmp/webupg_twmode_marker;cat /tmp/webupg_twmode_marker`, which is confined to a marker
file and performs no destructive action.

### Exploit Construction - what the PoC deliberately does not do

- It does not brute-force, guess or collect a session; the `sessionid` is supplied by the operator.
- It does not use default credentials; the chain does not require them, and the record separates that
  finding from this one.
- It does not try to enumerate the session gate or bypass authentication.
- Its default is a marker under `/tmp`; the operator overrides the command explicitly for authorized
  testing.

## 9. Dynamic Verification

### Dynamic Verification - environment and method, stated exactly

| Element | Value |
|---|---|
| Verification method | sink-level replication of the exact command string constructed by the handler, executed under the device shell family |
| Environment | cloud-hosted verification host, running as root, native x86-64 |
| Shell | `/usr/sbin/busybox` used as `busybox sh -c`; the record identifies busybox ash as the same shell codebase as the device's `/bin/sh` |
| Command | `id`, producing the sink string `id 2>&1` |
| Observed result | shell exit code 0; popen output `uid=0(root) gid=0(root) groups=0(root)` |
| Side effects | the record states no network or filesystem side effects |
| Not performed | no live HTTP request against device hardware; the no-section-header MIPS image could not be loaded by `qemu-mips-static`, so the handler itself was not emulated |

### Dynamic Verification - recorded output

```text
[*] Command            : id
[*] Constructed sink   : id 2>&1
[*] Device sink        : sprintf(buf, "%s 2>&1", cmd) @0x402a44
[*] Device exec        : popen(buf, "r") @0x402a6c = /bin/sh -c buf (output returned)
[*] Using busybox ash: /usr/sbin/busybox
[*] sh exit code: 0
[*] popen output (stdout): uid=0(root) gid=0(root) groups=0(root)
[+] ROOT EXECUTION CONFIRMED (uid=0). The popen sink runs the command as root
    and the output is returned to the attacker (non-blind web shell).
```

One address attribution in the record should be named rather than smoothed over. The handler trace places
the format-string reference at `0x402a44` (literal at `0x4058e4`) and the `sprintf` call at `0x402a48`;
the recorded exploit output labels the device sink itself as `0x402a44`. Both references describe the same
instruction region. This advisory uses `0x402a48` for the `sprintf` call in its reconstruction and keeps
`0x402a44` for the format-string site, while quoting the recorded output exactly as the record prints it.
Likewise, the record's section titled as target-side verification reports the busybox replication result;
no target-side execution was performed, and the `uid=0(root)` line is the replication output, with the
device-side identity supported by the record's statement that the CGI runs as root.

### Dynamic Verification - negatives, stated

- No end-to-end HTTP round trip against device hardware was performed. The request-side claims (dispatch
  path, session gate, parameter extraction, sink location) are disassembly-level.
- The handler was not emulated: the record states that `qemu-mips-static` cannot load the
  no-section-header MIPS binary, which is why the sink string was replicated instead.
- No persistence, no post-reset survival and no memory-corruption behavior was tested or claimed.
- Firmware versions other than v1.12 were not analyzed.

## 10. Reachability and Security Impact

### Reachability and Security Impact - network position and privileges

The vulnerable handler is reached through the router's web server, which `mini_httpd` exposes on ports 80
and 443, so the published vector uses `AV:N`. The record does not measure whether a particular deployment
exposes that interface beyond the local network, and the advisory makes no exposure claim beyond the
network-reachable management interface. The other metric boundary is privilege: `UPGCGI_CheckAuth` is a
hard gate and there is no pre-authentication path, which is why the published vector uses `PR:H`. The
`twmode` key does not lower that; knowing it changes what a session can do, not who can obtain a session.
`AC:L`, `UI:N` and `S:U` follow the record: one well-formed POST, no victim action, and a command
executing inside the router within the CGI's own authority.

The record's header carries 9.1, and recomputation attributes that to a Scope-Changed reading of the same
values: `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H` = 9.1. That reading is rejected for the same
reason the published score is 7.2: the handler is inside the router, `popen` runs the command there, and
no separate security authority is crossed, so Scope is Unchanged. The published arithmetic is ISS
0.914816, Impact 5.873119, Exploitability 1.234708, sum 7.107827 rounded up to 7.2.

### Reachability and Security Impact - concrete effects

At the measured sink, the command's identity is the one the record attributes to `webupg`: root. The
consequences follow from that authority inside the device. The attacker can read the device's
configuration store and any credentials the firmware retains, within root filesystem permissions; change
interface, routing and name-resolution behaviour the router provides; and degrade or stop services at
will. Because the response returns command output, the access is interactive: the attacker can issue
follow-up commands and read their results without a separate callback. The finding therefore changes the
meaning of an administrator credential: it is no longer only access to a settings page, it is full
control of the network's chokepoint device.

The boundary of the claim is the device. The record does not claim reach to attached hosts, survival
across factory reset or reflash, or any memory-corruption primitive, and the advisory keeps those out of
scope. The claim that is made is narrow and measured: an authenticated HTTP request with the hardcoded
key reaches `popen`, and the replicated command under the device shell family returned `uid=0(root)`.

## 11. Fix Recommendations

1. Remove the `shell` action and the hardcoded `twmode` credential from production firmware. Because the
   string is compiled into `/usr/www/cgi-bin/webupg` at `0x4058dc`, there is no field rotation that fixes
   a shipped device; the action itself is diagnostic and has no role in a deployed router.
2. If the manufacturer needs such an action, gate it behind an explicit engineering mode absent from
   end-user firmware, and authenticate it with per-device or per-session material rather than a static
   string. Keep the session gate; do not add a second shared secret on top of it as the only guard.
3. Remove the `popen` path from the action's implementation. Where a helper must run, use an
   argument-array execution interface (`execve`-family) with no shell parser, and accept only the
   specific arguments that operation needs. The current code takes an arbitrary command string; only a
   design change removes the sink.
4. If a shell-mediated helper must remain for one release, allowlist the permitted commands instead of
   accepting arbitrary `cmd`, reject characters outside the allowlist, and run the helper as an
   unprivileged dedicated identity rather than as root.
5. Remove the `cmdform` from `factory_mode.html` or strip `factory_mode.html` from production images. The
   form supplies the action name and field names to anyone who can read the page.
6. Add regression tests: a wrong key must not execute a command, a missing or invalid `sessionid` must
   fail closed before dispatch, and any dynamic command construction in the CGI's remaining actions must
   be enumerated and secured. The record already treats another command-execution path in the same binary
   separately; the sweep should cover the whole `webupg` action set.
7. Until a patch exists: keep the web management interface on trusted networks, disable remote
   administration where not needed, maintain a strong administrator credential (while noting the chain
   survives a password change), and treat an unexpected POST to `/cgi-bin/webupg` with `name=shell` as an
   arbitrary-code-execution indicator.

## 12. CWE

The primary chain is CWE-798 (Use of Hard-coded Credentials) to CWE-78 (Improper Neutralization of
Special Elements used in an OS Command, commonly OS command injection). CWE-798 covers the `twmode`
string compiled into the binary at `0x4058dc` and checked at `0x402a14`: the access decision depends on
knowledge of a secret that ships in every copy of the firmware and cannot be changed by the owner. The
shipped form's behaviour reinforces that reading, because the intended interface sets the field to a MAC
address and therefore never satisfies the check; the credential exists only for whoever learns it from
the binary or the page source.

CWE-78 covers the rest of the chain: the `cmd` value is interpolated into `sprintf(buf, "%s 2>&1", cmd)` at
`0x402a48` and executed by `popen` at `0x402a6c` through `/bin/sh -c`, with no filtering between the gate
and the shell. The record's review of that instruction window found no sanitizer, so the sink is OS
command execution in its direct form. The two weaknesses are chained rather than co-equal: CWE-798 is the
gate that makes the dangerous function reachable with a static secret, and CWE-78 is the effect once the
gate is passed.

Two nearby classes were considered and not applied. CWE-306 (Missing Authentication for Critical
Function) does not describe this path, because `UPGCGI_CheckAuth` at `0x4046cc` is a real session gate
and the record found no pre-authentication route; the defect is a second, hardcoded credential inside the
authenticated boundary, not a missing authentication check. CWE-284 (Improper Access Control) is also
not the primary reading: the management plane's authorization works as designed, and the problem is what
the `shell` action does once an administrator invokes it, not who is allowed to call it. The
classification is therefore CWE-798 chained to CWE-78, with the hardcoded key and the unfiltered `popen`
sink as the two load-bearing facts.

---

Written by the 0day Rubbish Research Team.
