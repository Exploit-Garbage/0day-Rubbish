# Edimax 3G-6218n v1.0 - TestTTCP Handler usbtest.sh Command Injection Executing as the Root Web Daemon

## 1. Overview

### Overview of the finding

The Edimax 3G-6218n is a 3G wireless router sold as closed-source firmware by Edimax Technology
Co., Ltd., a Taiwan-based networking vendor. Firmware v1.0 is the image analysed here, and its
entire administrative plane is a single embedded HTTP daemon: `bin/webs`, a GoAhead-Webs server
built as a 32-bit big-endian MIPS ELF, dynamically linked against uClibc, stripped of symbols, and
started at boot as root. The boot script `etc/profile` launches it at line 147 (`webs&`), and the
image's passwd table maps uid 0 to root, so every handler this daemon dispatches inherits device
root.

The daemon publishes a form-handler API rather than a CGI tree. Handlers are registered with
`websFormDefine` and answered under `/goform/`; the record counts roughly thirty of them, among them
`TestTTCP`, the diagnostic `formSysCmd`, the L2TP, PPPoE, PPTP and WAN TCP/IP setup handlers,
`dhcpClientList` and `formConnectionSetting`, plus a set of static `.asp` pages. `TestTTCP` launches
a TTCP throughput test over a USB-attached network adapter. It is registered as
`websFormDefine("TestTTCP", TestTTCP)` from `main` at `0x406284`-`0x40628c`, and it takes four
request fields - `localip`, `host`, `length` and `number` - reading each with `websGetVar` and
formatting all four, unquoted, into one shell command that it then hands to `system()`.

The defect is the whole distance between those two calls. There is no validator, no escaping and no
quoting: the fields are text, they stay text, and `system()` executes through `/bin/sh -c`, which
parses them as shell grammar. A semicolon in any one of the four fields ends the intended command
and starts another, and that other command runs as root. The dynamic half of the research proved
exactly that at the sink, with a marker containing `uid=0(root) gid=0(root) groups=0(root)`, a clean
benign control and a second slot proving that the injection is not specific to one field.

### Overview of the product, platform and web stack

The analysed component is a 551 KB stripped MIPS big-endian binary (the size the record notes for
`bin/webs`), digest `02b3d73f102bff675d68e87826ccf19377d7bf0aa3a36d34d7b18abf63ed5c70`. The root
filesystem it lives in was extracted from the vendor image as a SquashFS v2 little-endian volume at
offset `0x110000`. Three properties of this stack shaped the audit and need stating, because they
explain why the finding sits where it does:

- The daemon is a framework, not a set of one-off scripts. A single dispatch table maps form names
  to C functions, so a defect that appears in one handler is a statement about a family of
  handlers, and the audit had to classify each handler's use of request data rather than trust the
  framework.
- The framework exposes the raw request value. `websGetVar` returns whatever the client sent; any
  filtering a handler wants, the handler has to do itself. In `TestTTCP` no filtering was written.
- The daemon runs as root from boot. There is no privilege drop between the socket and the handler,
  so the landing identity of injected command text is uid 0 without any escalation step.

### Overview of public-record independence

Before drafting this advisory the research record checked the public vulnerability sources for prior
identification of this issue, and that check returned zero CVE matches for the product - so none
names this handler, this parameter set or this sink. That is why this advisory carries no identifier
and assigns none. The record's independence argument against its own earlier Edimax work is
structural rather than nominal: those findings sit on different HTTP frameworks - boa on the
AR-7167WnA, lighttpd on the IC-3116W, and a different daemon again on the BR-6478GN - so none of
them shares this binary, this dispatch table or this handler. Nothing here is a repackage of an
earlier result.

### Overview of the verification boundary

The evidence has two halves and neither substitutes for the other. The request side - the dispatch
path, the four parameter names, the order of the reads, the absence of sanitisation, the format
string, and both sink addresses - is established by disassembly of the shipped `bin/webs`. The
execution side is established by a sink-level replication: the exact string `sprintf` produces,
executed through a native `/bin/sh -c` as root on an isolated cloud-hosted Ubuntu x86-64 sandbox.
No HTTP request was fired at a physical router. The device's own shell could not carry the proof,
because the MIPS busybox in the extracted rootfs raises SIGBUS under `qemu-mips-static` - a tooling
limitation - so the shell semantics were taken from the POSIX definition of `system()` as
`/bin/sh -c <string>` rather than from the device's busybox. Section 9 keeps the two halves apart
explicitly.

Two adversarial reviews preceded publication and are part of the record: a refutation attempt that
worked the seven strongest falsifiers (hidden sanitiser, field controllability, whether the trailing
`&` could break the `;` chain, handler liveness, the authentication gate, whether the missing
`usbtest.sh` blocks exploitation, and prior public identification) and returned NOT-REFUTED with
0.92 confidence on all seven, and an independent re-analysis that re-ran the disassembly from the
binary and returned CONFIRMED at 0.95. They did not diverge.

## 2. Vulnerability Summary

### Vulnerability Summary table

| Item | Value established by this research |
|---|---|
| Vendor | Edimax Technology Co., Ltd., Taiwan |
| Product | Edimax 3G-6218n 3G wireless router |
| Version analysed | firmware v1.0 |
| Platform | MIPS 32-bit big-endian, uClibc, stripped |
| Daemon | `bin/webs`, GoAhead-Webs, runs as root, SHA256 `02b3d73f102bff675d68e87826ccf19377d7bf0aa3a36d34d7b18abf63ed5c70` |
| Route | `POST /goform/TestTTCP` |
| Handler | `sym.TestTTCP` at `0x426bb0`, registered from `main` at `0x406284`-`0x40628c` |
| Parameters | `localip`, `host`, `length`, `number` |
| Sink | `sprintf` at `0x426c9c`; `system` at `0x426cd0` |
| Format string | `"/bin/usbtest.sh %s %s %s %s &"` at `0x46e554` |
| Breakout | `;` - the fields are interpolated without quotes |
| Observed identity | `uid=0(root) gid=0(root) groups=0(root)`, sink-level replication |
| Session gate | GoAhead UM `"/"` access limit plus the framework password handler |
| Primary CWE | CWE-78 |
| Identifier | no identifier assigned |
| Published score | 7.2 High - `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` |

### Vulnerability Summary mechanics

The handler's control flow, reconstructed from the disassembly of the stripped image, is short
enough to read in full:

```c
/* handler sym.TestTTCP @0x426bb0, reconstructed from the disassembly */
char buf[100];

localip = websGetVar(wp, "localip", "");    /* 0x426bc4, name @0x46e508 -> s4 */
host    = websGetVar(wp, "host",    "");    /* 0x426be4, name @0x46e510 -> s3 */
length  = websGetVar(wp, "length",  "");    /* 0x426c04, name @0x46e518 -> s2 */
number  = websGetVar(wp, "number",  "");    /* 0x426c24, name @0x46e520 -> s0 */

/* two system() calls with fixed literals (usbnet.ko, asix.ko), then sleep(2) */

sprintf(buf, "/bin/usbtest.sh %s %s %s %s &", localip, host, length, number);
printf("Run TTCP Test: %s\n", buf);
system(buf);                                /* root, no sanitisation */
```

Four decisions carry the finding:

1. `websGetVar` returns the request value without transformation, so the four fields are fully
   attacker-controlled strings.
2. The `%s` conversions are not wrapped in single or double quotes, so shell metacharacters inside
   a field act as shell syntax rather than as data.
3. The only sanitisation on the path is none: no `isdigit`, no `inet_addr`, no `strncpy` filter, no
   escape routine and no integer validation sits between the reads and the `sprintf`.
4. The formatted buffer is passed straight to `system()`, which on this platform runs
   `/bin/sh -c <buffer>`, guaranteeing a second parse by a shell.

The two `insmod` calls and the `sleep` are hardcoded and irrelevant to the chain; they are named
here only so that a reader comparing against the disassembly does not mistake them for user-influenced
sinks.

### Vulnerability Summary preconditions

1. The attacker holds a valid administrator session on the web interface. This is the entire
   privilege story - there is no bypass, no session forgery and no credential leak in this chain.
2. The attacker can reach the daemon's HTTP port, which the boot script starts by default.
3. Nothing else. No memory groom, no reboot window, no specific client software, and no dependency
   on the factory credential: changing the administrator password does not narrow this finding by
   one character.

## 3. Authentication Boundary

### Authentication Boundary - what the gate is

The `TestTTCP` handler is not reachable anonymously, and the record establishes that from the
daemon's own start-up sequence rather than by inference. Two mechanisms are installed from `main`:

- `websSetPassword` is called at `0x40586c`, switching on the framework's global password
  protection. The password itself is loaded from the configuration structure at `[v0-0x2fac]`, so it
  is the device's configured credential, not a hardcoded constant.
- `set_user_profile` is called at `0x405984` and, at `0x465460`-`0x46546c`, registers
  `umAddAccessLimit("/", method 1, privilege 0, "administrators")` - a user-management access limit
  on the URL prefix `"/"`, which matches every path the daemon serves.

`websSecurityHandler` is registered for the empty URL, so it runs on every request before dispatch.
Because `umGetAccessLimit("/")` returns a non-NULL entry for any path, the framework's no-limit
bypass does not apply, and a request without an administrator session is answered with 401. The
record's inventory of unauthenticated interfaces is therefore zero: the whole `/goform/` surface,
`TestTTCP` included, sits behind the same gate. The record classifies the chain accordingly, as
authenticated - an administrator session on the router's web interface - and that classification is
the one used throughout this advisory.

### Authentication Boundary - what the chain does not do

- It does not bypass authentication. The session gate is consumed, not defeated.
- It does not depend on default credentials. The image ships `admin`/`admin`, and the record files
  that as a separate CWE-798 finding with its own disclosure; it explicitly does not use the
  default credential as the vector for this chain, and neither does this advisory.
- It does not attack the request parser, the session format or the transport. The submission is an
  ordinary form-encoded POST with one field carrying shell syntax.
- It does not require a second request, a state change, or a value planted in earlier configuration.

### Authentication Boundary - why that boundary does not soften the impact

An administrator of a consumer router can already change settings, so it is fair to ask what the
injection adds. The answer is the difference between the product's intended administrative surface
and the operating system beneath it. The management plane exposes a finite set of operations:
change a WAN mode, start a diagnostic, list clients. None of them is "run arbitrary commands as
uid 0". The chain crosses that boundary and returns with the full authority of the root daemon -
filesystem access, credential material, process control, the ability to reconfigure the interfaces
and the resolver the network depends on. A well-run deployment assumes the person who administers
the settings is not, by that fact alone, root on the appliance; this finding is exactly the collapse
of that assumption.

## 4. Attack Surface

### Attack Surface - the daemon and its dispatch model

`bin/webs` terminates HTTP itself on port 80 and dispatches form submissions by name. The record
establishes the port and its default state from the boot script: `etc/profile` line 147 starts
`webs&` unconditionally, so the administrative service is up on every boot unless the operator
disables it. Handlers are registered with `websFormDefine` and published under `/goform/`; the
record counts roughly thirty, among them `TestTTCP`, `formSysCmd`, `formL2TPSetup`, `formPPPoESetup`,
`formPPTPSetup`, `formWanTcpipSetup`, `dhcpClientList` and `formConnectionSetting`, alongside static
`.asp` pages that carry no server-side logic.

### Attack Surface - why the audit narrowed here

Because the framework hands every handler the raw request value, the audit could not treat "the
framework validates input" as a control; it had to classify each handler that reaches a command
execution interface. That classification produced three groups:

- Handlers that build commands from fixed literals. Nothing in the request reaches the command
  text, so they are not injection candidates no matter how many `system()` calls they contain.
- Handlers that manipulate request data but never hand it to a shell or to a filesystem call with
  attacker-chosen paths.
- The handlers that interpolate request fields into shell command lines - the group this finding
  belongs to.

`TestTTCP` is in the third group, and it is the one this advisory reports. The neighbouring
diagnostic `formSysCmd` page is a separate concern of its own: the record notes it as a reachable
debug surface (CWE-489) and does not count it as an independent remote-code-execution finding, so it
is named here for completeness and not claimed as a second vulnerability.

### Attack Surface - what narrows out

- No unauthenticated handler exists in the analysed image. The `"/"` access limit covers the whole
  URL space, there is no per-URL exemption and no `AM_NONE` exception recorded, `/cgi-bin` is empty
  and no unauthenticated daemon - telnet, an alternate HTTP port, SNMP, UPnP - is started by default
  with a command sink behind it.
- The static `.asp` pages are served without server-side processing and reach no sink.
- The default credential is real but is a different weakness on a different decision path; using it
  would be a login, not an injection, and the record keeps the two apart.

## 5. Sink Identification

### Sink Identification - the construction, instruction by instruction

The record's disassembly of `sym.TestTTCP` at `0x426bb0` gives the construction directly:

```asm
0x426bc4  jalr  websGetVar        ; "localip" @0x46e508
0x426be0  move  s4, v0            ; localip -> s4
0x426be4  jalr  websGetVar        ; "host"    @0x46e510 -> s3
0x426c04  jalr  websGetVar        ; "length"  @0x46e518 -> s2
0x426c24  jalr  websGetVar        ; "number"  @0x46e520 -> s0
0x426c80  move  a2, s4            ; arg2 = localip (user)
0x426c84  move  a3, s3            ; arg3 = host    (user)
0x426c90  sw    s2, (sp+0x10)     ; stack arg4 = length (user)
0x426c94  sw    s0, (sp+0x14)     ; stack arg5 = number (user)
0x426c98  addiu a0, sp, 0x20      ; a0 = stack buffer, 100 bytes
0x426c9c  jalr  sprintf           ; sprintf(buf, "/bin/usbtest.sh %s %s %s %s &", ...)
0x426ca0  addiu a1, ... -0x1aac   ; a1 = format string @0x46e554 (delay slot)
0x426cc8  lw    t9, -system(gp)
0x426cd0  jalr  t9                ; system(buf)
0x426cd4  addiu a0, sp, 0x20      ; a0 = the same buffer
```

Two properties make this a reliable sink rather than merely untidy code. The four `%s` conversions
consume the four user strings with no quoting, so the shell's own word splitting and metacharacter
handling apply to them in full; and the execution interface is `system()`, which guarantees a shell
parser between the handler and the kernel. The separator does not need to be clever: a single `;`
ends the `/bin/usbtest.sh` command and starts a new one.

### Sink Identification - the absent script is not a control

`bin/usbtest.sh` does not exist in the extracted rootfs, which carries only `rftest.sh` and
`rftest_old.sh`. That absence looks like a mitigating accident and is not one. `system()` passes the
entire string to `/bin/sh -c`, so the shell parses the whole line before executing any of it: the
first segment fails with a file-not-found and a non-zero status, which is harmless, and the segment
after the `;` runs regardless. The record lists this as one of the falsifiers the refutation attempt
tested, and it did not refute the chain.

### Sink Identification - execution identity

`system()` children inherit the identity of the calling daemon. `bin/webs` is started as root by
`etc/profile`, and the image's passwd table maps uid 0 to root, so injected command text lands as
uid 0 without an escalation step. That is what the replication measured under the same identity, and
it is why the advisory title carries the root claim with the replication evidence beside it.

One address detail differs between two passages of the record: its attack-surface section names
`0x426b84` as the handler entry while its disassembly section names `0x426bb0` as `sym.TestTTCP`.
The disassembly section is the one the instruction-level analysis was performed against, so its
address is used throughout this advisory and the other is not repeated.

## 6. Source Identification

### Source Identification - four fields, four registers

The source is the set of four form fields the handler reads. Each read is a `websGetVar` call whose
parameter-name string is a constant in the image:

| Field | Name string | Read at | Register |
|---|---|---|---|
| `localip` | `0x46e508` | `0x426bc4` | s4 (moved at `0x426be0`) |
| `host` | `0x46e510` | `0x426be4` | s3 |
| `length` | `0x46e518` | `0x426c04` | s2 |
| `number` | `0x46e520` | `0x426c24` | s0 |

All four values are then consumed by the same `sprintf`, which is why there is no privileged field:
any one of them can carry the breakout. The replication demonstrated this by moving the payload from
`host` to `number` and reproducing the root marker.

### Source Identification - what the path does not do

The record's falsifier work and the independent re-analysis both checked for a hidden sanitiser on
the path and both found none. Concretely: no `isdigit` or `strtol` on `length` and `number`, no
`inet_addr` or `inet_aton` on `localip` and `host`, no `strncpy` filter into an intermediate buffer,
no escape routine, and no per-character scan of the kind seen in other Edimax handlers. GoAhead's
`websGetVar` does the minimum - locate the variable and return its value - and leaves validation to
the caller. The caller validates nothing.

### Source Identification - what the payload must respect

Nothing. The fields are not length-checked, not character-checked and not format-checked; the
`100`-byte buffer bounds how long the *formatted* command can be, not what the field may contain,
and a `;` plus a short command fits comfortably. A payload author therefore has full freedom in
command selection and needs no quoting tricks, no encoding and no separator smuggling. The only
practical constraint is that the injected command must survive inside one form value, which the
transport's percent-encoding handles for it.

## 7. Data Flow

### Data Flow - end to end

```text
[ADMINISTRATOR SIDE]                        [ROUTER, bin/webs as root]
admin session (GoAhead UM "/" access limit)
        |
        |  POST /goform/TestTTCP
        |  localip, host, length, number (form fields)
        v
        websSecurityHandler (registered for "")   -> 401 without a session
        websFormDefine dispatch                   -> sym.TestTTCP @0x426bb0
        websGetVar("localip") @0x426bc4           -> s4
        websGetVar("host")    @0x426be4           -> s3
        websGetVar("length")  @0x426c04           -> s2
        websGetVar("number")  @0x426c24           -> s0
        |
        sprintf(sp+0x20, "/bin/usbtest.sh %s %s %s %s &", s4, s3, s2, s0)  @0x426c9c
        |
        system(sp+0x20)                                                    @0x426cd0
        |
        /bin/sh -c "/bin/usbtest.sh 192.168.1.1 x;id>/tmp/marker_3g6218_ttcp;# 100 1 &"
                  |
                  +-- /bin/usbtest.sh 192.168.1.1 x   (absent from rootfs, fails harmlessly)
                  +-- id>/tmp/marker_3g6218_ttcp      (executes, uid=0)
                  +-- # 100 1 &                       (commented out by the shell)
```

### Data Flow - properties worth naming

- The taint never crosses a memory-safety boundary. It is plain string data carried from the request
  into a register, from the register into `sprintf`, and from the buffer into the shell. There is no
  overflow in this chain and none is needed; the defect is grammar, not memory.
- The decisive re-parse is performed by the component the handler itself invokes. `system()` is the
  product's own choice of execution interface, so the second parse is not an attacker artefact.
- Every one of the four fields is on the same path. There is no field that is read and validated
  before the others; the four `websGetVar` results go straight into one `sprintf`.
- Nothing depends on trailing bytes, encoding subtleties or HTTP-layer oddities. The submission is
  an ordinary form POST whose single field happens to contain a semicolon.

## 8. Exploit Construction

The PoC shipped with this advisory is
`exploit/edimax_3g6218n_testttcp_poc.py`. It has two jobs, matching the two halves of the evidence:
by default it rebuilds the exact string `sprintf` produces and executes it through `/bin/sh -c`,
reproducing the recorded verification with a benign control; with `--print-request` or `--send` it
drives the device route, refusing to transmit without an administrator session cookie.

### Exploit Construction - request shape

```http
POST /goform/TestTTCP HTTP/1.1
Host: 192.0.2.10
Content-Type: application/x-www-form-urlencoded
Cookie: <administrator session>

localip=192.168.1.1&host=x%3Bid%3E%2Ftmp%2Fmarker_3g6218_ttcp%3B%23&length=100&number=1
```

The shape is reconstructed from the handler, not captured from a live request: the record
establishes the route, the four parameter names and the administrator gate, and the transport is
ordinary form encoding. Percent-encoding is needed only to keep `;`, `>` and `#` inside a single
form value; the server decodes them before `websGetVar` hands the raw string to `sprintf`, so the
string that reaches the sink is exactly the payload.

### Exploit Construction - payload engineering

The payload is three shell statements in one field:

```
x;id>/tmp/marker_3g6218_ttcp;#
```

The leading `x` gives the `/bin/usbtest.sh` segment a well-formed second argument, so the failing
segment looks like an ordinary mis-typed diagnostic rather than a truncated command. The `;` then
terminates it, `id>/tmp/marker_3g6218_ttcp` runs as root and writes the identity marker, and `#`
comments out the remaining fields and the trailing `&` that the format string appends. The `id`
command writes to a file rather than to the socket because the handler's output path is not part of
the evidence; a file marker is observable through any authenticated channel the tester already has.

The same payload works in `localip`, `length` or `number`; the replication exercised `host` and
`number`, which is enough to establish that the field choice is free. For longer command text, the
only bound is the 100-byte formatted buffer, which is a reason to stage rather than to inline - a
short write of a second-stage file is the standard idiom - but the PoC does not ship a stager
because the recorded verification did not need one.

### Exploit Construction - what the PoC deliberately does not do

- It does not guess, spray or brute-force credentials. `--send` refuses without a session cookie
  the operator supplies.
- Its injected command writes one identity file and nothing else: no reverse shell, no callback
  listener, no persistence, no destructive file operation.
- The replication runs in a private scratch directory and removes everything it created; the
  injected path is a per-run scratch path, not a system location on the operator's machine.
- It is explicit about its own limit: the default run states that no request was transmitted, so an
  operator cannot mistake a successful replication for a successful detonation.

## 9. Dynamic Verification

### Dynamic Verification - environment and method, stated exactly

| Element | Value |
|---|---|
| Verification method | sink-level replication on an isolated cloud-hosted Ubuntu x86-64 sandbox |
| Replicated element | the exact `sprintf` output of the handler, executed through a native `/bin/sh -c` |
| Not used | the device's own shell: the MIPS busybox in the extracted rootfs raises SIGBUS under `qemu-mips-static`, a tooling limitation |
| Not performed | any HTTP request against device hardware; no physical 3G-6218n was driven or emulated end to end |
| Privilege model | the harness ran as root (uid 0), mirroring the identity `bin/webs` runs under |
| Observation channel | marker file written by the injected command, read from the harness filesystem |
| Control | a benign `host` value with no metacharacter, traversing the identical construction |

### Dynamic Verification - vectors and results

```text
[1] exploit sink string (host slot):
    /bin/usbtest.sh 192.168.1.1 x;id>/tmp/marker_3g6218_ttcp;# 100 1 &
[2] benign control (host=1.2.3.4, no metacharacter):
    /bin/usbtest.sh 192.168.1.1 1.2.3.4 100 1 &
    marker after benign control = NONE
[3] exploit payload (host=x;id>/tmp/marker_3g6218_ttcp;#):
    ROOT COMMAND INJECTION CONFIRMED
    marker content: uid=0(root) gid=0(root) groups=0(root)
[4] alternate slot (number field payload):
    /bin/usbtest.sh 192.168.1.1 1.2.3.4 100 1;id>/tmp/marker_3g6218_ttcp;# &
    ROOT COMMAND INJECTION CONFIRMED (any user slot injects)
    marker content: uid=0(root) gid=0(root) groups=0(root)
=== RESULT: root RCE reproduced (uid=0). ===
EXIT=0
```

The control run is the load-bearing negative. An ordinary `host` value traversed the identical
construction and created no marker, so the marker in the third run is attributable to the injected
content and not to the surrounding `/bin/usbtest.sh` line. The fourth run is the load-bearing
positive for field independence: the same payload in `number` produced the same root marker, which
rules out the reading that only one field is interpolated.

### Dynamic Verification - why the replication is faithful, and where it is not

The faithful part is the part that matters for this defect: the bytes handed to `/bin/sh -c` are
exactly the bytes `sprintf` produces from the format string at `0x46e554`, and the shell's handling
of `;`, `#` and redirection is POSIX-standard behaviour, not a property of any particular busybox
build. The replication therefore exercises the real sink input against a conforming shell.

The part that is not faithful is the identity of the shell binary and the transport. The device runs
busybox `sh`; the replication ran the host's `/bin/sh`, because the device's busybox could not be
executed under `qemu-mips-static` without SIGBUS. And no request was sent to a device, so the
session gate, the form decoding and the dispatch path are disassembly-level claims. Both limits are
stated here rather than smoothed over, and both are recorded in the disclosure status.

### Dynamic Verification - negatives, stated

- No end-to-end HTTP round trip against device hardware was performed; the request side is static
  evidence.
- No persistence, no 3G-radio behaviour and no hardware-adjacent effect was tested or claimed.
- No firmware revision other than v1.0 was analysed, and no other Edimax model was surveyed for this
  handler.

## 10. Reachability and Security Impact

### Reachability - network position

The vulnerable component is the daemon's HTTP service on port 80, which `etc/profile` starts on
every boot. Reachability therefore reduces to whether the management interface is reachable from the
attacker's position, and the vector published with this advisory takes the network-reachable case:
`AV:N`. The credential requirement defines the affected population precisely - every legitimate
holder of the administrator session on any station the router admits, plus any party who has already
obtained that credential by other means, for whom this finding converts web-console access into
operating-system shell in a single request. An operator who binds the management plane to a trusted
segment narrows that population but does not remove the defect; the handler remains reachable to
anyone on that segment who can log in.

### Reachability - impact in concrete terms

Command execution as uid 0 means: the complete configuration store, including the administrator
credential and whatever WAN or 3G material the image retains; the ability to add accounts, startup
hooks and scheduled work within the writable filesystem; reconfiguration of interfaces, routes, the
firewall and the DNS resolver the LAN depends on; and the ability to degrade or destroy service at
will. On a device that sits at the chokepoint of every packet the network sends, that is not a
device-local outcome - it is an interior position from which the hosts behind the router become
reachable in ways the network's own policy forbids.

The finding also changes the meaning of the administrator credential. Before it, a leaked web
password bought a settings interface. After it, the same password buys uid 0 on the network's
chokepoint device, which is a materially different risk to price when deciding how strongly that
credential is protected.

## 11. Fix Recommendations

1. Remove the shell from the handler: replace the `sprintf` plus `system` construction with an
   `execve`-family call and an argument array, so `localip`, `host`, `length` and `number` are
   arguments rather than text inside a command line. This closes the class rather than the instance.
2. If the external `/bin/usbtest.sh` helper must stay, invoke it path-qualified with an argument
   array and no shell, and check for its presence at start-up instead of discovering it missing when
   a request arrives.
3. Validate the four fields against their meaning: `localip` and `host` as parsed address literals,
   `length` and `number` as bounded integers with explicit range checks, rejecting the request on
   failure rather than substituting a default. An allowlist of address and integer syntax is the
   only durable control here; a blocklist of shell characters is provably incomplete.
4. If a shell-based implementation survives one release cycle, single-quote every interpolated value
   with literal single-quote escaping, and assert after construction that the command string
   contains none of `;`, `&`, `|`, `$`, the backtick, both parentheses, the redirection operators or
   the newline; fail the request when the assertion trips.
5. Drop the daemon's privilege. `bin/webs` runs as root because the boot script starts it that way;
   a dedicated unprivileged identity with the few device nodes the diagnostics need would not fix
   the injection, but it caps the blast radius of this defect and of every future web-plane defect
   in the image.
6. Sweep the handler family, not the function: the record counts roughly thirty `websFormDefine`
   handlers in this binary, including the diagnostic `formSysCmd` page and the L2TP, PPPoE, PPTP and
   WAN setup handlers. Any of them that builds a command from request fields carries the same
   defect, and a build-time rule against `system()`/`popen()` calls with interpolated request data
   is the only form of that control that stays true as handlers are added.
7. For operators until a patch ships: keep the management interface off wide-area addresses, change
   the factory credential even though it is not this chain's vector, disable unused diagnostics, and
   treat a `/goform/TestTTCP` submission containing a semicolon, a backtick or a redirection as a
   command-execution indicator rather than a malformed diagnostic.

## 12. CWE

### CWE - classification rationale

- CWE-78 (Improper Neutralization of Special Elements used in an OS Command, "OS command injection")
  is the primary class and the only one this chain needs. The attacker-supplied value reaches a
  command line built by string interpolation, the execution interface is `system()`, and shell
  parsing turns part of the value into executed command text. Every element of the definition is
  present: unquoted interpolation, a shell-mediated execution path, and a metacharacter-class
  breakout.
- CWE-20 (Improper Input Validation) describes the surrounding condition rather than the defect:
  nothing validates the four fields. It is not counted as a separate class here, because the
  actionable statement is the missing argument-array execution, not the missing validator.
- CWE-88 (Argument Injection) was considered and not applied: the value is interpolated into the
  command string, not appended as an argument word, so no option-injection primitive is at issue.
- CWE-426 (Untrusted Search Path) was considered and not applied: the handler does not resolve an
  executable through the supplied value. The absent `/bin/usbtest.sh` is a separate robustness
  problem that happens not to block the injection.
- The record's two neighbouring observations are different classes on different decision paths and
  are not merged into this advisory: the factory `admin`/`admin` credential is CWE-798, and the
  reachable `formSysCmd` diagnostic page is CWE-489. Both are named where they belong and neither
  raises any metric above.

---
Written by the 0day Rubbish Research Team.
