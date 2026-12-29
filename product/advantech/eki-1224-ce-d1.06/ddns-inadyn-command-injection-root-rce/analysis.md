# Advantech EKI-1224-CE Serial Device Server D1.06 - Authenticated DDNS inadyn Command Injection Root RCE

## 1. Overview

The Advantech EKI-1224-CE is a serial device server, described in the research record as an EKI-1200-series
Modbus gateway. Its firmware image in this research is D1.06. Two programs make up the
part of the image that matters here. The first is the BoA 0.93.15 web server, which dispatches the
configuration user interface to `/cgi-bin/index.cgi`, a 202,164-byte ELF 32-bit ARM EABI5 program that is
not stripped and still carries debug information (SHA256
`e0f6eecca3968744035d17fb5e855edaa1f2e49c3e8db46c581aedd364c65065`). The second is `edgserver`, a
270,808-byte stripped ELF 32-bit ARM EABI5 hard-float boot daemon (SHA256
`44b01f74f29eb12431f9a34be59722f9692ed9b0f4f6723d15b591db8beb8593`) that re-reads the configuration store
at runtime and runs the DDNS thread that acts on it.

The configuration store is the bridge between the two programs and the source of this finding. The web
handler imports a configuration document, the daemon reads keys from that document and formats them into
shell command lines. Among the daemon's consumers is the Dynamic DNS (DDNS) thread. It reads three
free-form keys - `ddnsuser`, `ddnspasswd` and `ddnsalias` - and builds the command line of the `inadyn`
client with `sprintf`, with no quoting or metacharacter screen, then calls `system()`. The provider
argument is not free-form: it is an index into three fixed strings. The three credential and alias fields
are the injectable inputs.

The write side is the `doimport` function of `/cgi-bin/index.cgi` at `0x13250`. It writes the uploaded
document to the configuration store and runs four family validators (`ValidateSys`, `ValidateNet`,
`ValidateSecurity`, `ValidatePort`) but no `ValidateDdns`. An administrator can therefore make the store
carry arbitrary bytes in the three DDNS keys. The daemon's DDNS config-read routine at `0x382d0` copies
those bytes to the DDNS structure with plain `strcpy`, and the DDNS thread at `0x4aa44` interpolates them
into `/bin/sh -c` semantics through `system()` at `0x4ab50`. A semicolon in `ddnsuser`, `ddnspasswd` or
`ddnsalias` terminates the `inadyn` word and starts a command of the attacker's choice, running as root
because `edgserver` is a root boot daemon.

The DDNS sink is a separate code path from the ping-target command construction elsewhere in the same
product. The recorded comparison is specific: this chain uses `system()` at `0x4ab50` and the format
`inadyn -u %s -p %s --update_period_sec 600 --dyndns_system %s --alias %s` at `0x5152c`, the DDNS keys
and the DDNS structure at `*(0x64164)`, the `doimport` entry, and the DDNS thread; the ping-target path
uses `popen()` at `0x32b4c`, the format `ping %s`, PPP configuration keys and a ping-watchdog thread. The
shared elements are the configuration store as an intermediate layer and the single BoA authentication
layer, which are product-level surfaces rather than one vulnerability. The root-cause locations differ and
the two findings require separate fixes.

Two boundary statements belong at the top. First, this is an authenticated finding: the import endpoint is
behind BoA authentication, and no unauthenticated vector is claimed. Second, the dynamic evidence is a
sink-level replication on an isolated root sandbox, not a live device. The request path, the missing
validator, the daemon's read and the sink location are established by disassembly; the shell-reparse
behavior is established by replaying the command line through `/bin/sh -c`. No HTTP request was sent to
device hardware and no physical EKI-1224-CE was driven. Section 9 keeps those halves separate.

## 2. Vulnerability Summary

| Item | Value established by this research |
|---|---|
| Vendor | Advantech |
| Product | EKI-1224-CE serial device server, EKI-1200 series |
| Version | D1.06 |
| Web server | BoA 0.93.15 |
| Web entry | HTTP POST `/cgi-bin/index.cgi`, `func=doimport` |
| Setter | `doimport` at `0x13250` in `/cgi-bin/index.cgi` |
| Missing check | no `ValidateDdns`; DDNS keys are written raw |
| Configuration keys | `ddnsuser`, `ddnspasswd`, `ddnsalias` |
| Configuration store | `edg.conf`; the record names `/var/edg.conf` at the import call and `/var/other1/edg.conf` in the broader store context |
| Daemon reader | DDNS config-read at `0x382d0` in `edgserver` |
| Structure offsets | user at `+0x00`, pass at `+0x40`, alias at `+0x80`, provider index at `+0x100` |
| Sink | `sprintf` at `0x4aac8` into format string `0x5152c`, then `system()` at `0x4ab50` |
| Trigger | DDNS thread at `0x4aa44`, created by `pthread_create` from `0x4abb0`, polling every 10 seconds |
| Authentication | administrator session over HTTP Basic; BoA `Auth / /var/other1/passwd` |
| Privilege | `edgserver` root daemon; marker `uid=0(root) gid=0(root) groups=0(root)` in replication |
| Published score | `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2 (High) |
| Published CWE | CWE-78 |
| Identifier | none assigned |

The published score is `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2 (High). Arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119; Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; sum = 7.107827, rounded up to 7.2. PR is High because the import endpoint is behind the BoA administrator authentication layer and no lower-privilege web principal that reaches this handler is recorded for this firmware.

The source record's header lists 8.8, but that is a Low-privilege reading and is rejected here. Printed separately so it cannot be quoted as the rating: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 (High), with ISS 0.914816, Impact 5.873119, Exploitability 2.835255 and sum 8.708374 rounded up to 8.8. It is rejected because `PR:L` assumes a low-privilege principal that this firmware does not offer for this handler.

The mechanics are short. The import handler stores the uploaded INI text; the DDNS keys are not
validated; the store is later read by a root daemon; the daemon concatenates the values into a shell
command; the shell re-parses the concatenation. The attacker chooses one of three values. The exploit
needs an administrator session but no lower role, no crafted memory state and no second request.

The public-record position recorded in the source is that CVE-2023-2573 and CVE-2023-2574, the related
CyberDanube advisory entries, cover EKI-1521, EKI-1522 and EKI-1524 serial servers and only NTP and
password injection. Those entries do not list EKI-1224, do not mention DDNS, `inadyn` or the `doimport`
sink, and therefore do not describe this chain. No identifier has been assigned to this finding. The
finding is an authenticated operating-system command injection, not an authentication bypass and not a
default-credential finding. The factory-default `admin/admin` pair is a separate CWE-798 weakness
disclosed on its own terms; it is not the vector and the injection survives any password change.

## 3. Authentication Boundary

The authentication layer is BoA 0.93.15 with the directive `Auth / /var/other1/passwd`. The recorded
configuration applies authentication to `/`, which covers `/cgi-bin/` and the static tree, and the layer
fails closed when credentials are absent or wrong. The `doimport` endpoint consequently requires HTTP
Basic credentials. The source record's unreachability analysis treats the unauthenticated direction as
architecturally unreachable: the entire management surface is behind that directive, and no BoA 0.93.15
authentication bypass is recorded in the research record.

The credential is the administrator's. The firmware's default pair is `admin/admin`, but that fact is a
credential weakness separate from this vulnerability. It does not create a lower-privilege principal that
can reach `func=doimport`; it is an instance of the same administrator role with a weak secret. The chain
therefore consumes a legitimate administrator session and is not an authentication bypass. For CVSS this
is the distinction that fixes `PR:H`: a party holding the administrator credential is required, and the
firmware is not shown to expose a secondary account class with web access to this handler.

The reachability reading must not be widened in either direction. The source records no unauthenticated
network entry into this device web plane, no alternate non-HTTP inbound path, and no authentication
bypass in BoA 0.93.15. The package therefore claims an authenticated attacker and nothing more. The
default administrator password matters to the practical population of affected devices, but it does not
change the attack's authorization boundary.

## 4. Attack Surface

The attack surface is the configuration-import capability of the web plane. BoA dispatches to
`/cgi-bin/index.cgi`, whose function table at `0x4b2e4` has 34 entries, is NULL-terminated and ends with
`setsyslogd`. The DDNS settings form associated with `ddnsinfo.htm` uses `func=setddns`; that action has no
handler in the table, so the form is not a usable write path and lands on the error page at `0x14ab4`.
The reachable write path is `func=doimport`, which accepts an uploaded configuration document. The record
reports that the export path `WriteDdnsConfig` at `0x2f5dc` is also unfiltered, but the ingress for this
finding is the import path.

`doimport` opens the configuration store at `0x13628`, writes the uploaded bytes at `0x1367c`, and calls
`IniParserLoad` at `0x136c0`. It checks the `model=` header against `1361` or `1362` and checks the
`version=` header, then runs `ValidateSys` at `0x13714`, `ValidateNet` at `0x1375c`, `ValidateSecurity` at
`0x137a4` and `ValidatePort` at `0x137fc`. Those checks cover other configuration groups. There is no
`ValidateDdns` in the import sequence, so the three DDNS fields are accepted as raw text.

The request shape is an ordinary form post. The research script sends `func=doimport` and a `config`
part containing an INI document. The exact body is URL-encoded because the payload contains semicolons
and other shell characters:

```text
POST /cgi-bin/index.cgi HTTP/1.1
Authorization: Basic <base64 of admin:admin>
Content-Type: application/x-www-form-urlencoded

func=doimport&config=<url-encoded INI document>
```

The admin requirement is the only precondition before the store is written. Because the import accepts a
whole document, the request can set all three injectable fields in one file and can also alter other
configuration keys in the same file. This advisory counts only the DDNS sink. The DDNS thread in
`edgserver` is the other half of the attack surface: it polls every 10 seconds, so the execution is
asynchronous with respect to the HTTP response.

## 5. Sink Identification

The sink is in `edgserver` at `0x4ab50`, where the DDNS thread calls `system()` on a stack buffer. The
function `inadyn` at `0x4aa44` is created as a persistent thread by `pthread_create` at `0x4abb0`; the loop
sleeps for 10 seconds and retries. It is runtime-reachable, not dead code. The command buffer is built
with `sprintf` at `0x4aac8` using the format string at `0x5152c`:

```text
0x4aa50  movw r2, 0x414c; movt r2, 6; ldr r2,[r2,#0x18]   ; DDNS structure from *(0x64164)
0x4aa5c  add r1, r2, 0x100; ldrh r1,[r1]                   ; provider index
0x4aa64  cmp r1, 3; b 0x4aaa0                              ; jump table default
0x4aa80  movw r3, 0x14e8; movt r3, 5                       ; default@freedns.afraid.org @0x514e8
0x4aa8c  movw r3, 0x1504; movt r3, 5                       ; default@no-ip.com @0x51504
0x4aa98  movw r3, 0x1518; movt r3, 5                       ; custom@dyndns.org @0x51518
0x4aaa0  add r1, r2, 0x80; str r1,[sp,#4]                  ; arg4 = alias at +0x80
0x4aaa8  str r3,[sp]                                       ; arg3 = provider fixed string
0x4aaac  add r3, r2, 0x40                                  ; arg2 = pass at +0x40
0x4aab0  movw r1, 0x152c; movt r1, 5                       ; arg1 = format string @0x5152c
0x4aab8  add r0, sp, 0x480; add r0, r0, 8                  ; r0 = sp+0x488 output buffer
0x4aac8  blx 0x11e88                                       ; sprintf(sp+0x488, fmt, user, pass, provider, alias)
0x4aafc  blx 0x11e40                                       ; popen("cat /etc/resolv.conf","r")
0x4ab38  cmp r0, 0; beq 0x4ab54                            ; system only when DNS is reachable
0x4ab50  blx r3                                            ; system(sp+0x488) - the sink
0x4ab90  mov r0, 0xa; blx sleep                            ; sleep(10)
0x4aba0  b 0x4aaec                                         ; retry loop
```

The format string is `inadyn -u %s -p %s --update_period_sec 600 --dyndns_system %s --alias %s`. The
provider placeholder is the third substitution and is always one of the three fixed strings selected by
the switch; it cannot carry shell metacharacters. The first, second and fourth substitutions are
`struct+0x00`, `struct+0x40` and `struct+0x80`, the three values read from `ddnsuser`, `ddnspasswd` and
`ddnsalias`. None of them is quoted. The `sprintf` import at `0x11e88` resolves through `.rel.plt` to the
GOT entry at `0x61a68`; the `system` import at `0x11c60` resolves through `.rel.plt` to the GOT entry at
`0x619b0`. The `popen` at `0x11e40` is not the sink in this chain; the thread uses it to read
`/etc/resolv.conf` and then pings the nameservers as a connectivity check.

`system()` hands its argument to `/bin/sh -c`, which parses the whole string again. A semicolon is a
command separator at that second parse. The injection needs no quoting breakout: the field values are
already bare words in the command line. The `inadyn` binary does not need to exist for the injected
segment to run; the shell treats the command-not-found status of the first segment as independent of the
next semicolon-separated segment. The source records the benign control exiting 127 for that reason while
the injected cases still created their markers.

The DNS gate at `0x4ab38` is part of the sink path and belongs in the record. The thread reads the
resolv.conf nameservers and only reaches `system()` when its connectivity check reports a reachable server.
The record treats this as trivially satisfied on a real deployment. It was not measured against live
device hardware; the gate is
identified statically.

## 6. Source Identification

The source is the `doimport` handler and the DDNS config-read routine, joined by the configuration store.
The import handler's relevant sequence is:

```text
0x13628  fopen("/var/edg.conf", "w")        ; string at 0x6ff4
0x1367c  fwrite(uploaded content)           ; content becomes the store
0x136c0  IniParserLoad
0x13714  ValidateSys
0x1375c  ValidateNet
0x137a4  ValidateSecurity
0x137fc  ValidatePort
         no ValidateDdns
```

The daemon's DDNS config-read at `0x382d0` loads the DDNS structure pointer from `0x64164` (or allocates
`0x102` bytes when the pointer is NULL), then reads four keys through the INI parser:

```text
0x382dc  ldr r3,[0x64164]                  ; DDNS structure, malloc 0x102 if NULL
0x38320  "ddnsprovider" @0x4efdc -> IniParserGetValue -> strh [struct+0x100]
0x38384  "ddnsuser"    @0x4efec -> IniParserGetValue -> strcpy(struct+0x00)  ; no sanitization
0x383d8  "ddnspasswd"  @0x4eff8 -> IniParserGetValue -> strcpy(struct+0x40)  ; no sanitization
0x38430  "ddnsalias"   @0x4f004 -> IniParserGetValue -> strcpy(struct+0x80)  ; no sanitization
```

The four key strings are in `edgserver` read-only data: `ddnsprovider` at `0x4efdc`, `ddnsuser` at
`0x4efec`, `ddnspasswd` at `0x4eff8` and `ddnsalias` at `0x4f004`. The copies use `strcpy` at `0x11bf4`.
No character screen and no shell escaping occurs between the parser and the DDNS
structure. The provider index is stored as a halfword at `+0x100`; the three strings are placed at
`+0x00`, `+0x40` and `+0x80`.

The export side is `WriteDdnsConfig` at `0x2f5dc`, called by the save-all-config flow at `0x32028`. It
writes the same four keys with `IniParserSetValue` at `0x25064` and the key strings at `0x3a304`,
`0x3a314`, `0x3a320` and `0x3a32c`. Per field it performs a `strlen` at `0x11658`, substitutes an empty
string at `0x36ee4` when the field is empty, copies with `strcpy` at `0x11574`, and calls
`IniParserSetValue`. That path has the same absence of shell-metacharacter filtering, but this finding's
entry is the import path.

One source-record notation needs to be kept visible rather than silently reconciled: the import call site
is recorded as opening `/var/edg.conf`, while the configuration store is named `/var/other1/edg.conf`
elsewhere in the record and the authentication file is `/var/other1/passwd`. Both spellings appear in the source; the analysis
above reproduces the import spelling at the call site and the store spelling where the record uses it.
No live filesystem was inspected to establish whether the two names resolve to the same file, so no such
claim is made.

## 7. Data Flow

The chain has six stages: a form post, a file write through the import handler, a configuration read by
the daemon, a `sprintf` into the `inadyn` command line, a `system()` call, and a second parse by the
shell. The import validates `model=` and `version=`, but not the DDNS group. The daemon reads the DDNS
group without validation. The thread concatenates the strings without quoting. Nothing in the chain
checks for shell characters.

```text
HTTP POST /cgi-bin/index.cgi                 (administrator with Basic auth)
  func=doimport + uploaded INI document
        |
        v
index.cgi doimport @0x13250
  fopen("/var/edg.conf", "w") @0x13628
  fwrite(uploaded content) @0x1367c
  IniParserLoad @0x136c0
  ValidateSys / ValidateNet / ValidateSecurity / ValidatePort
  no ValidateDdns
        |
        v
edgserver DDNS config-read @0x382d0
  IniParserGetValue("ddnsuser")    -> strcpy(struct+0x00)
  IniParserGetValue("ddnspasswd")  -> strcpy(struct+0x40)
  IniParserGetValue("ddnsalias")   -> strcpy(struct+0x80)
        |
        v
edgserver DDNS thread @0x4aa44           (pthread_create from 0x4abb0, 10 second loop)
  sprintf(sp+0x488, "inadyn -u %s -p %s --update_period_sec 600 "
                    "--dyndns_system %s --alias %s",
          user, pass, provider, alias) @0x4aac8
  DNS reachability check (popen "/etc/resolv.conf" + ping) @0x4aafc
  system(sp+0x488) @0x4ab50
        |
        v
/bin/sh -c "inadyn -u <user> -p <pass> ... --alias <alias>"
  ; in any free-form field terminates the inadyn word
  the following text is executed as root
```

The asynchronous timing is important for exploitation. The import returns the CGI response after writing
the store; the DDNS thread may execute the injected command up to one polling interval later. A marker
written by the command is the observable result in the dynamic record. The DDNS thread remains active
because it is a persistent thread, not a one-shot configuration step.

## 8. Exploit Construction

The exploit is a configuration document. Its headers must satisfy the two import checks (`model` must be
`1361` or `1362`; a `version` header is present) and the DDNS group is free-form. The provider index is
`2`, selecting `custom@dyndns.org`, although the provider value is not part of the injection. The marker
payload is placed in one of the three fields and the rest of the command line is treated as a comment.

```text
model=1362
version=1.0
ddnsprovider=2
ddnsuser=x;id>/tmp/marker;#
ddnspasswd=pass
ddnsalias=host
```

The resulting sink string for this document is:

```text
inadyn -u x;id>/tmp/marker;# -p pass --update_period_sec 600 \
  --dyndns_system custom@dyndns.org --alias host
```

The shell parses `inadyn -u x`, then `id>/tmp/marker`, then treats the remainder beginning with `#` as a
comment. The same construction works with the payload moved to `ddnspasswd` (at the `-p %s` position) or
`ddnsalias` (at the `--alias %s` position). The leading ordinary words in the three variants are
illustrative; the only required element is the `;` followed by the command. The `#` is useful because it
comments out the rest of the command line, but it is not required for the command to execute.

The probe shipped with this advisory is `exploit/advantech_eki1224_ddns_poc.py`. It is a single-request
client using only the Python standard library, with `--target` defaulting to the documentation address
`192.0.2.10`, `--port` defaulting to 80, HTTP Basic credentials, a choice of `ddnsuser`, `ddnspasswd` or
`ddnsalias`, and a marker path restricted to `/tmp/[A-Za-z0-9_.-]+`. The command it sends is always
`id>marker`; it does not accept arbitrary shell text and does not attempt persistence or any destructive
action. It URL-encodes the INI document and reports the raw HTTP status and response head. The marker is
written by the device's DDNS thread, so the operator must wait at least one polling interval before
checking the target filesystem.

```http
POST /cgi-bin/index.cgi HTTP/1.1
Authorization: Basic <base64 admin:admin>
Content-Type: application/x-www-form-urlencoded

func=doimport&config=model%3D1362%0Aversion%3D1.0%0Addnsprovider%3D2%0Addnsuser%3Dx%3Bid%3E%2Ftmp%2Fmarker%3B%23%0Addnspasswd%3Dpass%0Addnsalias%3Dhost%0A
```

The exploit does not need `inadyn` to be installed, and it does not depend on the DDNS update succeeding.
It depends on the store write, the daemon read, the command construction and the shell parse. The
authenticated session is the only access precondition. The underlying chain is the same whether the
payload is delivered in the user, password or alias field; the three variants exercise the three
unquoted interpolation points.

## 9. Dynamic Verification

The verification method is a sink-level replication, not a device exploit. Static disassembly established
`doimport` at `0x13250`, the missing `ValidateDdns`, the daemon read at `0x382d0`, the structure offsets,
`sprintf` at `0x4aac8`, the format string at `0x5152c`, the DNS gate at `0x4ab38` and `system()` at
`0x4ab50`. The record used capstone 5.0.7 and pyelftools 0.33 to disassemble the ARM 32-bit binaries; an
earlier attempt with a different disassembler misidentified the Thumb mode of this hard-float ARM EABI5
image and was discarded. The function at `0x4aa44` was confirmed reachable as a persistent thread created
by `pthread_create` at `0x4abb0`.

| Element | Value |
|---|---|
| Verification method | sink-level replication of `system()` semantics with `/bin/sh -c` |
| Dynamic environment | isolated root sandbox, native x86-64, POSIX /bin/sh |
| Replicated inputs | `ddnsuser`, `ddnspasswd`, `ddnsalias` as separate vectors |
| Observation channel | marker files created by the injected `id` redirection |
| Control | clean `validuser` / `validpass` / `validhost` fields |
| Result | all three injected fields produced `uid=0(root) gid=0(root) groups=0(root)`; control produced no marker |
| Not performed | a live HTTP request to device hardware; a physical EKI-1224-CE was not driven |

The replication ran the exact sink string for each field. For the user vector it ran
`inadyn -u x;id>/tmp/marker;# -p pass --update_period_sec 600 --dyndns_system custom@dyndns.org --alias host`;
for the pass vector it moved the same payload to `p;id>/tmp/marker;#`; for the alias vector it moved it to
`h;id>/tmp/marker;#`. In all three cases the first segment failed because `inadyn` was not installed, the
second segment created the marker, and the remainder was commented out. The benign control produced exit
code 127 and no marker. The shell's behavior is the one `system()` itself relies on: `/bin/sh -c` re-parses
the semicolon, and the POSIX shell semantics are the same on the ARM target's busybox shell. A local
non-root self-test reproduced the same three vector results with its own non-root identity and a clean
control.

The record also reports that full-device HTTP emulation was blocked by the target's AM335x Cortex-A8
hard-float platform, its UBIFS filesystem and its private MTD and driver requirements. That is why the
dynamic evidence stops at the sink. No HTTP request was fired at device hardware, no physical device was
driven and no end-to-end run from the import request through the daemon to the real `system()` call was
observed. The request path, the session gate, the store write and the daemon read are static findings;
the injection behavior at the sink is the replicated finding. The DNS reachability gate is likewise a
static finding and was not measured on a live resolver.

The record's adversarial review converged on the same chain. One pass searched for a refutation of the
static chain and recorded the sink confidence; a second, independent pass re-derived the chain from the
binaries and identified `func=doimport` at `0x13250` as the reachable write path, rather than the
unavailable `setddns` form. Both passes agreed that the provider is an index into fixed strings, that the
three free-form fields are the injectable inputs, and that the authentication class is authenticated
administrator. No divergent device behavior was recorded.

## 10. Reachability and Security Impact

The published vector treats the device management plane as network-reachable (`AV:N`), and the exploit
request is an HTTP POST to `/cgi-bin/index.cgi`. The finding still requires the administrator session
(`PR:H`). The unauthenticated direction is therefore not claimed; the BoA authentication layer is the
recorded architectural boundary. The attack complexity is low because a single import document is enough
to place the payload; the daemon's 10-second poll does not add a race, it only sets the observation
delay.

Root on an EKI-1224-CE is root on an industrial Modbus gateway. The record's impact analysis identifies
the complete configuration store, including credentials and DDNS settings, as readable and modifiable at
that authority. It records that root on the gateway can therefore tamper with the Modbus/TCP-facing
stream and use the device as a position for lateral movement into the operational-technology network. The package reports that
analysis as the record's impact statement; no live lateral-movement test was performed. Root also gives
the usual embedded persistence surface, startup scripts, accounts and scheduled tasks, within the
writable filesystem, and the ability to stop services or damage the filesystem at will. What survives a
factory reset or reflash is not tested and is not claimed.

The import accepts a complete configuration document, so one request can set all three DDNS fields and
can also write other configuration groups. This advisory counts only the DDNS sink; the broader import
surface is noted because it is the vector. The default `admin/admin` password is a separate CWE-798
finding and is not the vector, although the source notes that the default credential raises the practical
reachability of the authenticated chain. The default-credential issue must not be presented as a
precondition that removes the administrator-session requirement.

## 11. Fix Recommendations

1. Add a `ValidateDdns` check to the import handler at the same level as `ValidateSys`, `ValidateNet`,
   `ValidateSecurity` and `ValidatePort` before the DDNS values are accepted into the store.
2. Define the DDNS credential character set as an allowlist of letters, digits, `.`, `-` and `_`, and
   reject `;`, `|`, `&`, `$`, `(`, `)`, backtick and `#`. These values are DNS credentials and an alias;
   they have no legitimate need for shell syntax. The source's fix list explicitly calls for rejecting
   those metacharacters.
3. Remove the shell from the sink. Replace the `system(sprintf(...))` construction with an
   argument-array `execve()` that runs `inadyn` directly. The command line's four arguments can be passed
   as separate vector elements without allowing `/bin/sh -c` to re-parse them.
4. If the shell invocation must remain during a transition, wrap each interpolated field in single quotes
   and escape literal single quotes, and add a post-construction assertion that the command contains no
   unquoted shell separator. Quoting is a mitigation; removing the shell is the fix.
5. Apply the same screen to `WriteDdnsConfig` at `0x2f5dc` and the save-all-config path at `0x32028`,
   since both write the DDNS keys with only `strlen` and `strcpy`. Audit and add a regression test for the
   import endpoint with `;id`, `|id`, backtick and `$(...)` forms.
6. Review every other path that reads `edg.conf` keys and passes them to `system()` or `popen()` in
   `edgserver`. The DDNS thread shows that the root daemon treats configuration values as command input;
   the same review should look for other free-form fields that reach a shell.
7. Operator guidance until a patch exists: do not expose the web management plane to untrusted networks,
   replace the default administrator password, and treat unexpected DDNS values as a possible
   command-injection indicator. The absence of the `inadyn` binary on a given image does not prevent the
   injected segment from running.

## 12. CWE

The published classification is CWE-78 (Improper Neutralization of Special Elements used in an OS
Command, also called OS command injection). The source record assigns CWE-78. The element is the
unquoted interpolation of the DDNS values into an operating-system command line that is then parsed by
`/bin/sh -c`. The `system()` call at `0x4ab50` is the execution point; the `sprintf()` at `0x4aac8` is
where the untrusted values enter the command line; the import handler at `0x13250` is where the values
enter the configuration store. The missing `ValidateDdns` is the input-validation gap on the setter side,
but the security consequence is the shell command injection class, not a generic validation error.

CWE-88 (Argument Injection) is not the published label: the value is not merely appended as an argument
word to a safely invoked program, it is concatenated into a shell-parsed string and can break out with a
command separator. CWE-20 (Improper Input Validation) is a contributing description of the missing
validator, not the label for the chain. No identifier has been assigned to this finding, and the related
CVE-2023-2573 and CVE-2023-2574 entries cover different models and different mechanisms, as recorded in
Section 2.

---

Written by the 0day Rubbish Research Team.
