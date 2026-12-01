# Advantech EKI-1221-CE D1.06 r5772 (v2.1.2) - NTP Server Parameter Command Injection

## 1. Overview

### Overview of the finding

The Advantech EKI-1221-CE is an industrial serial device server of the EKI-1200 Modbus gateway
generation: a device that bridges serial Modbus equipment onto Ethernet. Its management plane is
a boa 0.93.15 web server serving a single configuration CGI, `/cgi-bin/index.cgi`, behind HTTP Basic
authentication. Its configuration lives in `/var/other1/edg.conf`, on a UBIFS volume the boot sequence
attaches as mtd8. Its clock is kept by a stripped root daemon, `edgserver` - a 32-bit ARM EABI5
hard-float ELF of 272 KB - which the boot script starts with `edgserver &` and which runs an NTP
synchronization thread that shells out to the platform's `ntpdate` utility.

The device setting that this thread consumes is the NTP server address, and the setting is writable
through the ordinary system-settings form: an authenticated POST with `func=setsys` and an `ntp_name`
value. The CGI stores the submitted string, after URL decoding and without any address validation, in
the configuration file. The daemon reads it back, checks only that it is not empty, formats it into the
command template `ntpdate -b %s` with `sprintf`, and executes the result with `system()`. `system()`
runs its argument through `/bin/sh -c`; the shell therefore parses the stored value a second time, and
a stored value containing a semicolon terminates the intended `ntpdate` invocation and starts a second
command with the daemon's authority. The daemon is root, so that second command is root command
execution on the gateway.

Three code facts carry the finding, and each is a place where a control that looks present is not:

1. `DecodeUrlData` at `0x122d0` in `index.cgi` is a URL decoder and nothing else. It converts `%3B`
   to `;` and `%20` to a space; the record finds no `inet_aton`, `inet_pton` or `isdigit` call on the
   write path, so the decoder is not a sanitizer and the semicolon arrives intact.
2. The daemon's only check on the stored string is `strlen` at `0x40e50`, which establishes
   non-emptiness and no property of the content.
3. `sprintf(buf, "ntpdate -b %s", ntpserver)` at `0x40e74` interpolates the value unquoted into a
   command template whose destination is `system()` at `0x40e7c`, which means the shell, not the
   formatting code, decides what is a command.

### Overview of the product and platform

The analyzed image is EKI-1221-CE firmware D1.06 r5772, which the record also gives as v2.1.2. The
platform is an AM335x Cortex-A8 running a hard-float ARM userland from UBIFS, with vendor-private MTD
handling. Two structural properties of that image shape the whole audit:

- The web plane is small and centralised. One boa instance serves the CGI tree and the static content,
  one `Auth` directive protects both, and the credential file is generated at boot from the device
  configuration rather than shipped as a separate account database. There is no second web account
  tier in the image.
- Configuration is a file, not a message. The CGI writes `edg.conf`; the daemons read `edg.conf` at
  their own pace. That indirection is why the write path and the read path can each look defensible in
  isolation while the pair is not: the writer has no reason to think its value will reach a shell, and
  the reader has no reason to think its value came from an untrusted source.

### Overview of public-record independence

The vendor's NTP command injection has a public history, and it is important to state exactly how far
it reaches. CVE-2023-2573 (NTP server command injection) and CVE-2023-2574 (password handling) were
assigned for the EKI-1500 serial device server series, and the models named in that work are the
EKI-1521-CE, the EKI-1522-CE and the EKI-1524-CE. The EKI-1221-CE is a different product line - the
EKI-1200 Modbus gateway generation - and it does not appear in that set. The firmware analyzed here
also predates the 2023 patch generation. On the record available to this research, therefore, the NTP
sink on the EKI-1221-CE is a live, undisclosed defect, and this advisory states plainly that no
identifier has been assigned to it.

The finding is also independent of the sibling syslog sink in the same firmware image, which the same
research enumerated. Those are different write functions (`SaveSyslogdInfo` at `0x2291c` against
`savesysinfo` at `0x21824`), different HTTP parameters (`syslogremoteip` against `ntp_name`), different
configuration storage (an in-memory monitor structure against the `timesrv` key in `edg.conf`),
different sinks (the syslogd invocation against the NTP thread), different format strings
(`"syslogd -n %s %s &"` at `0x4b3d4` against `"ntpdate -b %s"` at `0x4f27c`) and different triggers
(a syslogd restart against the periodic NTP synchronization). Two constructions that differ at every
one of those points require two fixes and are two defects; this advisory covers only the NTP one.

### Overview of the research boundary

The verification boundary is narrower than a device detonation and is stated here in the same terms the
record uses, because every downstream claim inherits it. The device half of the evidence is
disassembly: the writer path in `index.cgi` and the sink in `edgserver` were recovered from the
extracted firmware with radare2 6.2.1 on a separate analysis host. The dynamic half is a sink-level
replication: the exact string the daemon would hand to `system()` was executed through `/bin/sh -c` on
a local macOS Darwin 25.2.0 x86-64 host, where the injected statement created a marker file and a
benign control did not. Full-device HTTP emulation was attempted and not achieved - the target is an
AM335x Cortex-A8 hard-float image with UBIFS and private MTD drivers, and no ARM user-mode emulation
was available on the analysis host - so no HTTP request was ever sent to device hardware. The request
path, the session gate and the parameter extraction are disassembly-level claims. The root identity of
the executing command is read from the boot script that starts `edgserver` as root, not from the marker,
which proves the shell re-parse and nothing about the device's own uid. Section 9 keeps those halves
explicitly separated, and section 10 refuses any reading that goes beyond them.

## 2. Vulnerability Summary

| Item | Value established by this research |
|---|---|
| Vendor | Advantech |
| Product | EKI-1221-CE serial device server (EKI-1200 Modbus gateway generation) |
| Version analyzed | firmware D1.06 r5772 (v2.1.2) |
| Platform | AM335x Cortex-A8, hard-float ARM, UBIFS on mtd8 |
| Web plane | boa 0.93.15, CGI `/cgi-bin/index.cgi`, HTTP Basic over `/` |
| Configuration store | `/var/other1/edg.conf`, key `timesrv` |
| Vulnerable parameter | `ntp_name` in `func=setsys` |
| Writer path | `savesysinfo` at `0x21824`, `ngUrlGetVar` at `0x12070`, `DecodeUrlData` at `0x122d0` |
| Executing component | `edgserver`, root, started from rcS as `edgserver &` |
| Sink | `system(buf)` at `0x40e7c`, `buf` from `sprintf` at `0x40e74` |
| Command template | `"ntpdate -b %s"`, format string at `0x4f27c` |
| Read-path check | `strlen` at `0x40e50` - non-empty only |
| Breakout | `;` statement separator, then `#` to discard the remainder |
| Authentication | administrator session, HTTP Basic, fails closed |
| Published score | 7.2 High - `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` |
| Primary CWE | CWE-78 |
| Identifier | none assigned |

The control flow recovered from the two binaries reads as follows. The writer is deliberately plain:
the CGI parses a form, decodes each value and assigns it into the configuration tree, and the
persistence call is the framework's ordinary file writer.

```c
/* index.cgi, savesysinfo @0x21824 */
char *raw   = ngUrlGetVar("ntp_name");          /* 0x12070: raw request value    */
char *value = DecodeUrlData(raw);               /* 0x122d0: percent-decode only  */
SetKeyValue(config, "timesrv", value);          /* in-memory configuration       */
IniParserSaveFile("/var/other1/edg.conf");      /* persist to UBIFS, mtd8        */
```

The reader is equally plain, and that is the defect: it treats a value it reloaded from disk as if it
were a constant.

```c
/* edgserver, NTP thread @0x40e48 */
ntpserver = *(char **)(r7 + 0x4c);              /* field at 0x4b4b8              */
if (strlen(ntpserver) == 0) { ... }             /* 0x40e50: non-empty only       */
sprintf(buf, "ntpdate -b %s", ntpserver);       /* 0x40e74, format @0x4f27c      */
system(buf);                                    /* 0x40e7c: /bin/sh -c           */
```

Three of those decisions carry the whole finding:

1. The persistence of the raw value. The CGI decodes and stores; it does not check shape, range or
   character class, and the record finds no address-parsing call anywhere between the request and the
   file write.
2. The re-use of the stored value as a command fragment. The daemon's `sprintf` places the value
   inside a command template rather than beside it, and does so without quoting, so the value is
   subject to the same grammar as the template.
3. The choice of execution interface. `system()` is defined to invoke the shell, so the second parse
   is not an accident of a particular libc; it is the documented behaviour of the function the code
   calls. A shell treats `;` as a command separator and `#` as the start of a comment, which is exactly
   the pair the payload needs.

### Vulnerability Summary preconditions

1. The attacker holds the device administrator's credential. This is the whole privilege story: the
   chain consumes a legitimate session, and it neither bypasses nor forges one.
2. The attacker can reach the device's web plane over the network, because the entire interaction is
   one HTTP POST.
3. Nothing else. No default credential is required - a changed administrator password does not narrow
   this finding by one character - and there is no memory groom, no reboot window, no race and no
   specific client software. The injected statement executes at the daemon's next NTP update.

## 3. Authentication Boundary

The record classifies this chain as Authenticated (Target B): an administrator session (HTTP Basic
admin) on the device web UI. The gate itself is a single boa directive, `Auth / /var/other1/passwd`,
applied to the whole tree, which means the CGI endpoint and the static content share one credential
check. The password file is not shipped as a static account database: the boot sequence attaches the
UBIFS volume with `ubiattach -m 8` and mounts it at `/var/other1`, and the file is regenerated there
from the device configuration on each boot. The credential that reaches `func=setsys` is therefore the
device administrator, and the record states the default as `admin`/`admin`.

Two properties of that gate matter to the severity reading. First, it fails closed: the boa binary's
own strings carry "Authentication password file %s for %s not found!" and "Can only handle Basic
auth", so a missing or unreadable credential file produces a rejection rather than an open door.
Second, no authentication-bypass record for boa 0.93.15 exists in the record available to this
research, and no non-HTTP unauthenticated inbound path into `edgserver` is documented. The
unauthenticated direction is therefore architecturally closed on the evidence, and an administrator
session is the highest reachable position - which is what fixes the privilege metric at High in
section 2 of the summary.

What the chain does not do is as important as what it does:

- It does not bypass authentication. The session is consumed, not defeated.
- It does not depend on default credentials. The POST succeeds whatever the administrator password
  is; the `admin`/`admin` default is a separate defect in the same image (CWE-798) and it is not this
  finding, nor is this finding a variant of it.
- It does not require a lower-privileged principal, because none is described. Every account the
  record evidences on this device is the administrator entry in `/var/other1/passwd`.
- It does not attack the HTTP parser, the session handling or any transport property. The request is a
  well-formed, correctly authenticated form submission of the kind the CGI was written to accept.

That last point is why the boundary does not soften the impact. The vulnerability is not that the
wrong party can reach the form; it is that the form's own documented field, handled by the code that
was written for it, becomes operating-system command text. Restricting the web plane to a management
network reduces who can pull the trigger, and it does not change what the trigger does - which is the
distinction the CVSS privilege metric records and the reason it is `PR:H` and not `PR:N`.

## 4. Attack Surface

The surface in play is one form post to one CGI endpoint. The device's system-settings page submits
`func=setsys` with a set of key/value pairs, of which `ntp_name` is the time-server address; the CGI
dispatches on `func`, and `savesysinfo` handles the system-settings branch. Four components sit in
series behind that endpoint: the boa authenticator, the CGI writer, the configuration file, and the
root daemon that reloads the file. Only the middle two are in the request path; the fourth is the
component that turns stored text into executed text.

The surface audit narrowed to this endpoint for three reasons, each of which removed a candidate that
a coarser reading would have kept:

1. A shell script in the image expands an address variable without quoting it (`$IP` in `ping.sh`).
   That is a quoting defect, and the record refutes it as an injection: the value reaches a shell
   variable expansion but never passes through `system()` or `popen()`, so no second parse occurs and
   `;` is not an operator in that context. The refutation matters because it is the negative control
   for the class - unquoted expansion is not the same thing as shell re-parsing, and only the latter
   is exploitable.
2. `index.cgi` itself contains an NTP update thread, `NtpUpdateThread` at `0x343ac`, and an `NtpInit`
   routine. A first-pass reading placed the sink there. The record's cross-reference pass found no
   caller for `NtpInit` anywhere in `index.cgi`, which makes the thread dead code, and the live sink
   is in `edgserver` at `0x40e7c` instead. The correction is part of the record and is reproduced here
   rather than smoothed over, because an advisory that names a dead function as the sink would send a
   patch to the wrong binary.
3. The syslog path, which shares the same store-and-execute shape, is a separate defect with a
   separate write function, parameter, store, sink, format string and trigger, as enumerated in
   section 1. It is out of scope here and is named only to keep the two from being merged.

What remains is a small, fully enumerated surface: one parameter, one configuration key, one daemon
thread, one command template. That is also why the fix is tractable - the same enumeration that found
the sink bounds the patch.

## 5. Sink Identification

The sink is `system(buf)` at `0x40e7c` inside the `edgserver` NTP thread, which begins at `0x40e48`.
The record's disassembly of that thread is short enough to quote in full, and every address in it is
load-bearing for a patch review:

```
0x00040e48  ldr r4, [r7, #0x4c]        ; r7=0x4b46c, ntpserver=[0x4b4b8]
0x00040e50  blx 0x11658                ; imp.strlen (non-empty check only)
0x00040e74  bl  0x1176c                ; imp.sprintf(buf, "ntpdate -b %s", ntpserver)
                                       ;   format string @0x4f27c = "ntpdate -b %s"
0x00040e7c  bl  0x115d4                ; imp.system(buf) -> /bin/sh -c
```

Read in order, the instructions say: load the stored time-server pointer from the thread's own state,
ask `strlen` whether it is empty, hand it to `sprintf` with a fixed template, hand the result to
`system`. There is no branch between the length check and the formatting that could reject a value on
content, no quoting step, no escaping helper and no shell-metacharacter test. The format string itself
was confirmed by reading it at `0x4f27c`, so the command shape is not inferred from the register
traffic: it is the literal string the binary will build.

The dead-code finding is the other half of the sink identification. `index.cgi` contains
`NtpUpdateThread` at `0x343ac` and `NtpInit`, and a reading that stopped at the symbol table would
report the CGI as the sink. The record's cross-reference pass over `index.cgi` found no caller for
`NtpInit`, so that thread never runs; the correction moved the sink to `edgserver` at `0x40e7c`, which
is reachable from the daemon's main loop. The record keeps both attributions - the CGI thread at
`0x343ac` and the daemon sink at `0x40e7c` - so the correction stays auditable.

Execution identity is the last property of the sink. `edgserver` is started by the boot script with
`edgserver &`, and the record describes it as a root-started daemon; nothing in the image drops
privileges before the NTP thread executes its command. The identity of the injected statement is
therefore the daemon's, which is root. The record's impact statement - authenticated root command
execution - follows from that boot line, not from the marker created during replication, and section 9
keeps the two apart.

## 6. Source Identification

The source is the `ntp_name` parameter of the `func=setsys` form post, and its path into the daemon runs
through the device's own configuration file. The record's writer-side chain is:

```
index.cgi, savesysinfo @0x21824
  ngUrlGetVar("ntp_name") @0x12070    -> raw request value
  DecodeUrlData @0x122d0              -> percent-decode only (no inet_aton / no isdigit)
  SetKeyValue(config, "timesrv", value)
  IniParserSaveFile("/var/other1/edg.conf")
```

`DecodeUrlData` deserves its own paragraph, because the name invites the assumption that it validates.
It does not. Its entire effect on `1.1.1.1%3Bid%3E%2Ftmp%2Fmarker%3B%23` is to produce
`1.1.1.1;id>/tmp/marker;#`; the percent-encoding is a transport detail of the form post, and undoing it
restores exactly the bytes the attacker chose. The record checked for the three calls that would have
constituted an address check - `inet_aton`, `inet_pton`, `isdigit` - and found none of them on this
path. So the write side performs a decode and a store, and nothing else.

The value's next stop is the file, and the file is the boundary between two processes. That is what
makes the source interesting from a taint perspective: the CGI never builds a command, so no
CGI-local defence would ever have been written; and the daemon never sees a request, so it has no
notion of untrusted input. The taint crosses the process boundary inside a configuration key that the
daemon treats as operator-supplied truth - the `timesrv` key of `edg.conf`, persisted on the UBIFS
volume attached as mtd8.

There is no length gate, no character class and no escaping step anywhere on the path; the record
documents the two checks that exist and both are described above. Nor is the sibling syslog path
evidence about this one: `SaveSyslogdInfo` at `0x2291c` writes a different parameter into a different
store, and the syslog format string at `0x4b3d4` is a different construction. The two share a design
habit, not code, which is why the fixes are separate.

## 7. Data Flow

End to end, the flow has four stages and one indirection:

```
HTTP POST /cgi-bin/index.cgi                            HTTP Basic, administrator
  func=setsys&ntp_name=1.1.1.1%3Bid%3E%2Ftmp%2Fmarker%3B%23
        |
        v  index.cgi: savesysinfo @0x21824
  ngUrlGetVar("ntp_name") @0x12070                      raw value
  DecodeUrlData @0x122d0                                percent-decode only
  SetKeyValue(config, "timesrv", value)                 in-memory configuration
  IniParserSaveFile("/var/other1/edg.conf")             persisted on UBIFS, mtd8
        |
        v  edgserver (root, started from rcS): NTP thread @0x40e48
  ldr  r4, [r7, #0x4c]                                  ntpserver = [0x4b4b8]
  blx  0x11658                                          imp.strlen - non-empty only
  bl   0x1176c                                          imp.sprintf(buf, "ntpdate -b %s", ...)
  bl   0x115d4                                          imp.system(buf) -> /bin/sh -c
        |
        v
  /bin/sh -c "ntpdate -b 1.1.1.1;id>/tmp/marker;#"
```

Four properties of that flow are worth naming, because each one is a place a reader might assume a
control exists:

- The flow is store-and-forward, not pass-through. The value is written, then read later by another
  process, at a time the attacker does not control. Nothing re-validates it on the way back in; the
  only reader-side check is the non-empty `strlen`.
- The encoding is undone before the store, so the stored bytes are the intended shell text. A reader
  who assumes the file contains percent-escapes would conclude the semicolon is inert; it is not,
  because `DecodeUrlData` already converted it.
- The command is assembled at the sink, not at the source. The template lives at `0x4f27c` in
  `edgserver`, so the shell grammar that matters is the one belonging to the daemon's `system()` call,
  and the CGI has no way to know it.
- The trigger is the daemon's own schedule. The record names it as the periodic NTP synchronization,
  so the injected statement runs at the next update rather than requiring a reboot or a second
  request, and the delay is a property of the daemon's timer, not of anything the attacker can shorten.

## 8. Exploit Construction

The PoC shipped with this advisory is `exploit/advantech_eki1221_ntp_poc.py`. It is a single-request
client built on the Python standard library, with `argparse` arguments for the target and port, an
optional dry run that prints the exact request without sending it, and a fixed marker payload. It
sends one authenticated form post and reports the HTTP status and the first bytes of the response; it
does not interpret device state, install anything, open a channel or attempt a second stage.

The request shape follows the writer path recovered from the CGI:

```http
POST /cgi-bin/index.cgi HTTP/1.1
Host: 192.0.2.10
Authorization: Basic YWRtaW46YWRtaW4=
Content-Type: application/x-www-form-urlencoded

func=setsys&ntp_name=1.1.1.1%3Bid%3E%2Ftmp%2Fmarker%3B%23
```

The payload is built to be boring in the first word and decisive in the rest. The leading `1.1.1.1`
keeps the intended `ntpdate -b` invocation syntactically ordinary, so the stored value looks like a
time-server address followed by punctuation rather than like a command; the semicolon ends that
invocation and starts the next; the trailing `#` comments out whatever the template appends, so the
command line does not depend on the rest of the construction being well formed. Because the value
travels as a form-encoded field, the metacharacters are percent-escaped on the wire and reconstructed
by `DecodeUrlData` on the device - the same decoder that makes the injection possible is what makes
the request well formed.

```
payload stored in edg.conf:  1.1.1.1;id>/tmp/marker;#
command built by sprintf:    ntpdate -b 1.1.1.1;id>/tmp/marker;#
what /bin/sh -c sees:
  statement 1: ntpdate -b 1.1.1.1      (fails if ntpdate is absent; harmless)
  statement 2: id>/tmp/marker          (executes with the daemon's identity)
  statement 3: (nothing - the trailing # starts a comment)
```

The PoC's usage is deliberately narrow:

```
python3 exploit/advantech_eki1221_ntp_poc.py --target 192.0.2.10 --port 80
python3 exploit/advantech_eki1221_ntp_poc.py --target 192.0.2.10 --dry-run
python3 exploit/advantech_eki1221_ntp_poc.py --self-test
```

What the PoC deliberately does not do:

- It does not guess, brute-force or collect credentials. The administrator password is an argument,
  and the default in the script is the device default because that is the documented factory state.
- It does not send a destructive command. The marker payload is `id>` into a file under `/tmp`; the
  default command text is fixed and there is no free-form command argument.
- It does not chain anything. One request, one report, no session reuse, no persistence, no lateral
  action, no reverse channel.
- It does not claim success from the HTTP response alone. The response tells the operator that the
  CGI accepted the form; whether the injected statement ran is established on the device side by the
  marker file, which the operator must read out of band. The advisory does not treat a 200 as proof
  of execution.

The `--self-test` mode is the reproduction of the recorded verification, and it is the only mode that
executes anything locally: it builds the exact sink string and runs it through `/bin/sh -c`, then
reports whether the marker appeared and whether the benign control stayed clean. Section 9 states what
that does and does not prove.

## 9. Dynamic Verification

Verification has two halves, and they were performed on two different hosts. The device half is
disassembly; the execution half is a sink-level replication. The table states the method and its
limits in the record's own terms:

| Element | Value |
|---|---|
| Binary evidence | radare2 6.2.1 (radare2 plus r2ghidra) on a separate analysis host |
| Target binary | `edgserver` from the extracted root filesystem, 32-bit ARM EABI5 hard-float, stripped, 272 KB |
| Replication host | local macOS Darwin 25.2.0, x86-64, `/bin/sh` (POSIX sh) |
| Replicated element | the exact `system()` string the NTP thread builds, executed through `/bin/sh -c` |
| Observation channel | the marker file written by the injected statement |
| Control | the same string with a plain address and no separator |
| Not performed | full-device HTTP emulation, and any HTTP request against device hardware |

The recorded run is reproduced below. The local account name carried by the marker and the record's
internal banner label are withheld; the uid, the gid, the exit codes, the marker path and the message
text are as recorded.

```
============================================================
NTP injection self-test (sink-level replication)
============================================================
[*] Sink string (passed to system()): ntpdate -b 1.1.1.1;id>/tmp/claude-501/m_ntp_selftest;#
[*] /bin/sh -c re-parses ; as command separator.
[*] sh exit code: 0 (ntpdate failure is expected/harmless)
[+] MARKER CREATED: uid=501 gid=20(staff) groups=...
[+] INJECTION CONFIRMED: command after ; executed.
------------------------------------------------------------
[*] Benign control: ntpserver = 1.1.1.1 (no ;)
[*] sh exit code: 127
[+] Benign control clean: no marker. No false positive.
============================================================
[+] SELF-TEST PASSED: injection works, benign control clean.
```

Two things in that transcript need to be read correctly. The injected run's `sh` exit status is 0 even
though the `ntpdate` statement failed, because the shell's status is the status of the last command it
ran - the injected `id` - and on this host `ntpdate` does not exist at all, so the first statement's
"command not found" is expected and harmless. The benign control returns 127 for the same reason and
creates nothing, which is the load-bearing negative: an ordinary address traversing the same
construction produced no marker, so the marker in the injected run is attributable to the injected
statement and not to the surrounding command.

The equivalence argument that connects the replication to the device is about the shell, not about the
hardware: the daemon's `system("ntpdate -b %s")` is, by the definition of `system()`, a `/bin/sh -c`
invocation of that string, and the replication performs exactly that invocation with the same string.
`;` as a command separator and `#` as a comment introducer are POSIX shell semantics, and the device's
shell - busybox sh on ARM - implements the same ones. That is why the record treats the local marker as
proof of the sink's execution semantics across platforms. It is not proof of the device's identity:
the marker carries `uid=501`, the local analysis account, which demonstrates that the *second
statement executed*, not that the device would run it as root. The root attribution comes from
`edgserver` being started as root from the boot script, which is read out of the image.

The negatives are as much a part of the boundary as the positives:

- No HTTP round trip against device hardware was performed for any build. The dispatch path, the
  session gate, the parameter extraction and the writer chain are disassembly-level.
- Full-device HTTP emulation was attempted and not achieved, and the record says why: AM335x Cortex-A8
  hard-float, UBIFS and private MTD drivers, with no ARM user-mode emulation available on the analysis
  host. The sink-level replication is the substitute and it is labelled as one.
- No persistence, no boot-loop behaviour, no factory-reset survival and no device-side timing of the
  NTP trigger were tested or claimed.
- Firmware builds other than D1.06 r5772 (v2.1.2) were not analyzed.

Two independent adversarial reviews of the chain were performed as part of the record, one tasked with
refuting it and one with re-deriving it from the firmware archive without seeing the first pass. The
refutation review returned not-refuted at confidence 0.88 and found no angle that overturned the
chain; it did correct the sink attribution from `index.cgi` to `edgserver` at `0x40e7c`, which is the
correction carried in section 5. The independent re-derivation returned confirmed root command
execution behind the administrator session at confidence 0.90, with the addresses re-extracted from
the archive. The two reviews agree, and the one substantive disagreement in the record - which binary
holds the live sink - was resolved against the symbol-table reading by the absence of a caller for
`NtpInit`.

## 10. Reachability and Security Impact

Reachability follows the interface, and the interface is HTTP on the device's management plane. The
vector is therefore `AV:N`: the attacker's position is a network position, not a physical one, and the
record documents no constraint that would make the request path adjacent-only. What the record does
not measure is the deployment exposure of that plane - whether a given gateway's web UI is confined to
an engineering VLAN, reachable from the plant network, or relayed to a wider network. This advisory
does not assert a default exposure beyond the fact that the plane is an HTTP service, and deployments
that publish it are strictly worse off, not differently affected.

The credential requirement defines the affected population precisely rather than shrinking it to
nothing. It includes every legitimate holder of the administrator credential - the commissioning
engineer, the integrator, the plant operator, the managed-service provider - on any station admitted
to the management plane, and every party who has already obtained that credential by other means, for
whom this finding converts web-console access into a root shell with no further step. The second group
is why an authenticated finding on an industrial gateway is not a minor one: web credentials for such
devices are commonly shared across a site, stored in integration documentation and reused between
units.

On the device, root command execution means the whole system. The configuration store on
`/var/other1` - including the credential file generated from it - is readable; startup scripts,
accounts and scheduled tasks within the writable UBIFS volume can be altered; the web plane and the
serial bridging service can be stopped, reconfigured or made to misbehave at will. The industrial
consequence is the one that matters for this product class: the EKI-1221-CE exists to carry Modbus/TCP
traffic between Ethernet and attached serial equipment, so root on the gateway is a position from which
the Modbus streams it brokers can be observed, tampered with or redirected - and from which the
attacker can move laterally into the OT network the gateway was installed to serve. A gateway that
silently rewrites a register write is a physical-process attack delivered through a device the plant
trusts.

Two properties make the finding hard to see in operations. The malicious value is stored as
configuration before it executes, so the only artifact of the attack on the device is an odd
`timesrv` entry in `edg.conf`; and the execution happens inside the daemon's own NTP cycle, so
process-level monitoring shows the daemon running `ntpdate`, which is what it always runs. The request
itself is one authenticated form post indistinguishable in shape from ordinary commissioning work.

## 11. Fix Recommendations

1. Validate at the sink. In `edgserver`, parse the stored time-server string with `inet_aton` or
   `inet_pton` and refuse to build the command line unless it is a well-formed address. This is the
   load-bearing fix, because the daemon is where a stored value becomes shell text.
2. Validate on the write path too. After `DecodeUrlData` in `index.cgi`, restrict `ntp_name` to the
   character set and length of a literal IPv4 address and reject anything else before it is stored.
   A reader-only fix leaves every other consumer of the same key unprotected.
3. Remove the shell from the sink. Replace `system("ntpdate -b %s")` with an `execve`-family or
   `posix_spawn` call that passes the validated address as an argument word, so no shell parses the
   value at all. This closes the class instead of the one metacharacter.
4. Drop the daemon's privilege. Run `edgserver` under a dedicated unprivileged identity, or drop
   privileges in the NTP thread before executing, so that a future injection in the same daemon cannot
   reach the whole device. This does not fix the injection and it does cap the blast radius.
5. Sweep the whole configuration surface. Every key a root daemon reloads and interpolates into a
   command is a candidate, including the sibling syslog construction, and the sweep should convert
   them in one release rather than one advisory at a time.
6. Add a regression test at the CGI boundary: submit `ntp_name` values containing `;`, `#`, a backtick
   and a `$(...)` substitution, assert that each is rejected or stored but never executed, and run the
   suite against every build of the EKI-1200 line. Test the daemon's command construction separately,
   because a CGI-side test cannot see it.
7. For operators until a patch ships: change the factory `admin` credential (a separate defect, fixed
   separately), confine the web plane to a management VLAN no untrusted station can reach, limit who
   may submit the system-settings form, and treat an unexpected `timesrv` value in
   `/var/other1/edg.conf` as an indicator of compromise that warrants reflashing rather than editing.

## 12. CWE

- CWE-78, Improper Neutralization of Special Elements used in an OS Command, is the published
  classification and it is exact. The attacker-controlled value reaches a command line that the
  program itself constructs by string interpolation, and shell parsing turns part of that value into
  executed command text. Every element of the chain belongs to this class: the unquoted `%s` inside
  `"ntpdate -b %s"`, the `system()` interface that invokes `/bin/sh -c`, and the `;` breakout that
  needs nothing the write path removes.
- CWE-20, Improper Input Validation, describes the same code from the other end and was considered as
  a co-classification. It is not published as a second class here: the value is not merely
  under-validated, it is interpolated into a shell command, and naming the validation gap as a peer
  would blur the fact that validation alone - a better character filter - is not the durable fix.
  Section 11 keeps validation as one layer and argument-array execution as the layer that closes the
  class.
- CWE-88, Argument Injection, was considered and rejected: the value is not appended as an argument
  word to a fixed command, it is spliced into the command string, which is what makes `;` a separator
  rather than data. CWE-77, Command Injection (generic), was also considered and rejected in favour of
  the specific OS-command class, since the executing interface is `system()` and the semantics at
  issue are the shell's.
- CWE-798, Use of Hard-coded Credentials, appears in the same image as the default `admin`/`admin`
  entry and is a separate finding with its own disclosure path. It is named here only to keep the two
  apart: this chain requires the administrator credential, does not need it to be the default, and is
  unaffected by rotating it. Merging the two would misstate both.

---

Written by the 0day Rubbish Research Team.
