# Advantech EKI-1221-CE D1.06 r5772 (v2.1.2) - Syslog Remote Server IP Command Injection Executing as Root

Advisory: https://0day-rubbish.com/blog/syslog-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## 1. Overview

### Overview of the finding

The EKI-1221-CE is a serial device server of Advantech's EKI-1200 Modbus-gateway line, and like most
devices in that class it is configured through a small embedded web plane: a boa/0.93.15 server whose
`Auth` directive is bound to `/var/other1/passwd` and applied across the document tree, with the
conventional `admin`/`admin` pair shipped as the initial credential. One of the settings that plane
exposes is the syslog remote destination - the address to which the unit forwards its log stream. In the
analyzed firmware, D1.06 r5772 (v2.1.2), that setting is handled by two different programs that never
validate it against each other.

The first program is the web plane's CGI, `/cgi-bin/index.cgi` (202 KB, unstripped). Its `SaveSyslogdInfo`
routine, recorded at 0x2291c, takes the `syslogremoteip` field from a `func=setsyslogd` form post, copies
it with `strncpy` bounded at 0x80 bytes into an in-memory configuration structure at
`mAdvJITMonitor+0x10`, and then calls `system("killall syslogd")` to bring the logging daemon down. The
second program is `edgserver` - the device's root boot daemon (`/bin/edgserver`, ELF 32-bit ARM EABI5,
hard-float, stripped, about 272 KB) - whose `InitSyslog` routine reads that same value back, formats a
command line with the format string recorded at 0x4b3d4, `"syslogd -n %s %s"`, and executes the result
with `system()`. The value therefore travels from an HTTP form field, through a fixed-size `strncpy` that
performs no address validation, into a root process that interpolates it unquoted into a shell command.

The breakout needs nothing exotic: `system()` runs its argument through `/bin/sh -c`, so a semicolon in the
field closes the vendor's `syslogd` invocation and starts a new command, and a trailing `#` comments out
the rest of the vendor's own command line. A field value of `1.1.1.1;id>/tmp/marker;#` yields
`syslogd -n  -R 1.1.1.1;id>/tmp/marker;#  -O /tmp/logmsg -s 32 -b 2 &` at the shell, in which the `syslogd`
word may fail harmlessly and `id>/tmp/marker` executes. Because `edgserver` is the boot daemon that starts
the device's services, that command runs as root.

Three properties of this chain are worth naming at the outset, because each one shapes the sections that
follow. First, the defect is split across a trust boundary that the codebase treats as a trust boundary in
name only: the CGI writes a configuration value, the daemon later treats it as an address, and neither end
applies a check. Second, there is no memory-safety component at all - no overflow, no format-string
corruption, no use-after-free - so the entire finding is input validation and command construction. Third,
the execution interface is the shell the product itself chose; nothing in the attacker's request needs to
reach a shell the product did not already invoke.

### Overview of the product and its two-plane design

The analyzed image runs on an AM335x Cortex-A8 application processor with a UBIFS root filesystem and a
private MTD layout with vendor-supplied drivers. Its web plane is a boa 0.93.15 server; the configuration
logic behind its forms is the CGI binary at `/www/cgi-bin/index.cgi`; and the supervision logic is
`edgserver`, which comes up early in boot and starts the services the unit provides. The split is the
ordinary embedded arrangement: the CGI can write configuration, but it does not own the long-running
services, so the daemon is the process that turns configuration into process invocations.

That arrangement is exactly what makes this finding reachable across a process boundary. The value the CGI
stores is not consumed by the CGI; it is consumed later, by a root process, in a different address space
and at a different time, when the logging service is restarted. The record treats `mAdvJITMonitor+0x10` as
the shared configuration structure that both programs address - the CGI as writer, `edgserver` as reader.
The trigger is likewise a process-level action: `system("killall syslogd")` at 0x22bf8 ends the running
daemon, and the supervisor's re-execution of the logging service is what builds the command line from the
stored value.

### Overview of the public-record position

The research record's independence check is narrow and worth reproducing as it stands. The only
identifiers it associates with this product family are CVE-2023-2573 and CVE-2023-2574, from a third-party
advisory that covers the EKI-1521, EKI-1522 and EKI-1524 models and addresses NTP handling and password
handling. That advisory does not mention syslog at all - not for the EKI-1500 serial-server models it does
cover, and not for the EKI-1221-CE, which is not on its list. The record's conclusion is that the syslog
path is undisclosed for both the covered models and this one. This advisory neither confirms nor extends
that claim about other models; it claims the EKI-1221-CE at D1.06 r5772 (v2.1.2) only, and states that no
identifier has been assigned to this finding.

### Overview of the verification boundary

Verification is two-part and the split is load-bearing. Full-device HTTP emulation was attempted and
blocked: the target is AM335x Cortex-A8 with a hard-float ABI, a UBIFS root filesystem and a private MTD
layout with vendor drivers, the environment had no `qemu-arm-static`, and the public mirror that would
have supplied one was unreachable from it. What was done instead was binary-level disassembly of both ends
of the chain with radare2 6.2.1 (radare2 with r2ghidra) and a sink-level replication of the daemon's exact
command line through `/bin/sh -c` on an x86-64 macOS 25.2.0 host. The replication created the marker in
the injected run and created nothing in a benign control run. Section 9 states precisely what that does
and does not establish.

## 2. Vulnerability Summary

### Vulnerability Summary table

| Item | Value established by this research |
|---|---|
| Vendor | Advantech |
| Product | EKI-1221-CE serial device server, EKI-1200 Modbus-gateway line |
| Version analyzed | firmware D1.06 r5772 (v2.1.2) |
| Platform | AM335x Cortex-A8, hard-float ABI, UBIFS root filesystem, private MTD layout |
| Web plane | boa/0.93.15, `Auth` bound to `/var/other1/passwd` |
| Writer binary | `/www/cgi-bin/index.cgi`, 202 KB, unstripped ELF |
| Writer function | `SaveSyslogdInfo` at 0x2291c |
| Reader binary | `/bin/edgserver`, ELF 32-bit ARM EABI5, hard-float, stripped, about 272 KB |
| Reader function | `InitSyslog` |
| Parameter | `syslogremoteip` of `func=setsyslogd`, getter at 0x39894 |
| Storage | in-memory configuration structure at `mAdvJITMonitor+0x10`, `strncpy` bound 0x80 |
| Trigger | `system("killall syslogd")` at 0x22bf8, restarting the logging service |
| Sink | `system()` on `sprintf(buf, "syslogd -n %s %s &", " -R <value>", " -O /tmp/logmsg -s 32 -b 2")` |
| Format string | `"syslogd -n %s %s"` at 0x4b3d4 |
| Shell | `/bin/sh -c` on the daemon side; the record describes the device shell as an ARM busybox sh |
| Breakout | `;` as a statement separator, `#` as a trailing comment |
| Execution identity | root, the authority of the boot daemon `edgserver` |
| Authentication class | authenticated: administrator session, HTTP Basic, device web UI |
| Published score | 7.2 High - `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` |
| Primary CWE | CWE-78 |
| Identifier | none assigned |

### Vulnerability Summary mechanics

Reconstructed from the two disassemblies, the chain reads as follows:

```c
/* writer: index.cgi, SaveSyslogdInfo @0x2291c */
value = getcgiparam("syslogremoteip");                  /* @0x39894, raw request value  */
strncpy(mAdvJITMonitor + 0x10, value, 0x80);            /* @0x22b08, no inet_pton       */
system("killall syslogd");                              /* @0x22bf8, restart trigger    */

/* reader: edgserver, InitSyslog */
ip = (char *)(mAdvJITMonitor + 0x10);                   /* stored value, never rechecked */
sprintf(buf, "syslogd -n %s %s &",
        " -R <ip>",                                     /* first  %s: the injected value */
        " -O /tmp/logmsg -s 32 -b 2");                  /* second %s: fixed option tail  */
system(buf);                                            /* fmt @0x4b3d4, via /bin/sh -c  */
```

Three decisions in that listing carry the whole finding.

1. The writer copies the request value verbatim. There is no `inet_pton`, no `inet_aton`, no
   character-class screen and no length check beyond the 0x80-byte destination bound - a bound that stops
   an overflow but says nothing about content.
2. The reader does not revalidate. It loads the stored value, treats it as the remote-host argument, and
   embeds it in a fixed template whose two `%s` conversions are the remote host and a constant tail. The
   value crosses a process boundary as trusted data without ever having been made trustworthy.
3. The execution interface is `system()`, which runs `/bin/sh -c` on its argument. The shell therefore
   re-parses the assembled command line, and the metacharacters the template never accounted for - `;`,
   `#`, and the rest - become syntax.

### Vulnerability Summary preconditions

1. The attacker holds the device administrator credential - the legitimate session the syslog form was
   designed for. There is no bypass in this chain: the credential is consumed, not defeated.
2. The attacker's HTTP client can reach the device's web plane over IP, and the request is an ordinary
   form post with a Basic Authorization header.
3. The value must fit within the `strncpy` bound of 0x80 bytes, which is 127 bytes of payload plus the
   terminator. The marker payload used throughout this research is 24 bytes, so the bound is not a
   practical constraint for a first-stage command.
4. Nothing else. No memory groom, no reboot window, no specific client software, no interaction with any
   other device setting.

## 3. Authentication Boundary

### Authentication Boundary - what the gate is

The syslog form is served by the device's web plane, and that web plane is gated: the record describes
boa/0.93.15 with an `Auth` directive bound to `/var/other1/passwd`, applied across the whole document
tree and failing closed, with `admin`/`admin` as the shipped credential. Two consequences follow directly.
First, the finding is post-authentication by construction - the request reaches `SaveSyslogdInfo` only
behind a valid administrator session. Second, on this firmware the administrator is the only principal the
web plane names: the record documents no guest, operator or viewer account class with web access, and no
artifact it examined offers a lower tier that could reach the same form.

The record also states that it found no public authentication bypass for the boa/0.93.15 build shipped
here. That is not a claim of absolute security; it is the statement that this chain has no credential-free
variant, and that the honest classification is authenticated. The advisory's CVSS privilege metric
follows from exactly that: High, because the only principal that reaches the form is the administrator.

### Authentication Boundary - what the chain does not do

- It does not bypass authentication. The session is the precondition, not the target.
- It does not depend on the default credential. `admin`/`admin` raises the probability that an unhardened
  unit is reachable by someone who never had the password legitimately, but the same request succeeds
  against a rotated credential. Changing the password does not narrow this finding by one character.
- It does not attack the session mechanism, the transport or the Basic authentication handling. The
  request is a well-formed form post with a valid header.
- It does not require any other setting to be changed first, and it does not depend on the syslog feature
  being actively used - the configuration write and the daemon restart are the whole detonation.

### Authentication Boundary - why that boundary does not soften the impact

An administrator of a device server can already change its settings, so it is fair to ask what the
injection adds. The answer is the difference between the product's intended administrative surface and the
operating system underneath it. The web plane exposes a finite set of operations - configure a port,
configure a protocol, configure a log destination - none of which is "run an arbitrary command". The chain
crosses that line and returns with the authority of a root boot daemon: filesystem access, process control,
credential-bearing configuration, and the ability to alter the serial-to-Modbus data path in flight. A
device operator's threat model assumes that whoever holds the web password can change settings and that
whoever holds root on the box can do anything; this finding collapses the first into the second. That is
also why default credentials matter here without being the vulnerability: on an unhardened unit the two
steps - guess the password, get root - become one afternoon's work.

## 4. Attack Surface

### Attack Surface - the configuration plane and its two consumers

The surface this finding lives on is the device's configuration plane: an HTTP form handler that writes a
value into a shared configuration structure, plus a supervisor process that reads that structure and turns
it into process invocations. Both halves are ordinary embedded engineering, and both are reachable in the
record's evidence. The form handler is in the CGI binary and its parameter extraction, copy and restart
trigger are all recorded at identifiable offsets. The supervisor's consumer is `InitSyslog`, and its format
string is recorded at 0x4b3d4.

What makes this surface interesting as an audit target is that the CGI is not the process that executes
anything here. A reviewer who audits only the CGI sees a copy into a configuration structure and a
`killall` - untidy, but not yet a shell. A reviewer who audits only the daemon sees a format string that
looks like a template with a host argument, which is exactly what it is supposed to be. The injection
exists in the composition, and it is only visible when both ends are read together.

### Attack Surface - why the surface audit converged here

The record's convergence path is worth stating because it explains why this chain is claimed and other
plausible ones are not: the sink is a `system()` call whose argument is built by `sprintf` from a value
that came out of an HTTP request, and the producer of that value is a CGI whose copy is unvalidated. The
two properties that make a shell-mediated sink worth pursuing - attacker influence over the argument, and
a shell in the path - are both established from the binaries rather than assumed. The format string's
literal text, `"syslogd -n %s %s"`, is quoted from the image; the fact that the first conversion receives
the stored value and the second receives a fixed option tail is established by the call's argument
structure, not by inference from the interface.

### Attack Surface - components that narrowed out

- The full-device emulation route narrowed out for environmental reasons rather than technical ones: an
  AM335x Cortex-A8 hard-float userland on UBIFS with a private MTD layout needs an emulator and vendor
  driver assumptions that were not available, and the mirror that would have supplied a static ARM
  emulator was unreachable from the working environment. The record therefore states its dynamic evidence
  at the sink, not at the HTTP boundary.
- The non-HTTP direction narrowed out: the record's authentication analysis covers the HTTP plane, and no
  unauthenticated non-HTTP inbound path to this configuration structure was established. This advisory
  claims no such path.
- Other form handlers of the same CGI, and other command constructions of the same daemon, are outside
  what this record establishes. They are not claimed here as vulnerable, and they are not claimed here as
  safe. The single construction documented in this advisory is the syslog destination.

## 5. Sink Identification

### Sink Identification - the construction

The sink is a single `system()` call in `edgserver`'s `InitSyslog`. Its argument is built with the format
string recorded at 0x4b3d4, `"syslogd -n %s %s"`, and the record's reconstruction shows the two
substitutions as the remote-host argument and a fixed option tail:

```c
ip = (char *)(mAdvJITMonitor + 0x10);
sprintf(buf, "syslogd -n %s %s &",
        " -R <ip>",
        " -O /tmp/logmsg -s 32 -b 2");
system(buf);
```

The `%s` conversions are the whole story. The first one embeds a string that the device accepted from an
HTTP form field and never validated; the second is a constant. The template contributes the words
`syslogd`, `-n`, the `-R` flag, the `-O` flag with `/tmp/logmsg`, and the `-s 32 -b 2` retention options.
The `&` puts the daemon in the background, which is the supervisor's intent: start the logger and move on.

### Sink Identification - the command line the shell receives

Composing the template with a benign value and with an injected value shows the difference the shell sees:

```
benign    : syslogd -n  -R 1.1.1.1  -O /tmp/logmsg -s 32 -b 2 &
injected  : syslogd -n  -R 1.1.1.1;id>/tmp/marker;#  -O /tmp/logmsg -s 32 -b 2 &
```

In the benign line the shell sees one command with a remote-host argument. In the injected line it sees
three syntactic elements: the command `syslogd -n  -R 1.1.1.1`, which fails harmlessly if the daemon is
already down or the address is unroutable; the separator `;`, which ends that command and begins a new
one; and `id>/tmp/marker`, which redirects into a file. The `#` that follows turns the vendor's remaining
options - `-O /tmp/logmsg -s 32 -b 2 &` - into a comment, so the shell never sees them and the injected
command line stays syntactically clean. The trailing `&` the template appends is inside that comment for
the injected form, which matters for nothing except the shell's exit status, and the shell's exit status
matters for nothing here because the injected command has already run by then.

This is the property that makes the finding robust: the injected command executes during the shell's
normal left-to-right execution of the command list, before and independently of whether the `syslogd`
word succeeds. A device on which `syslogd` is absent, already running, or rejecting its arguments still
executes the injected command.

### Sink Identification - execution identity

The identity of the process that calls `system()` is the identity the injected command inherits. The
record identifies `edgserver` as the device's root boot daemon, the process that starts the unit's
services, and therefore the daemon runs with root authority. The injected command is a child of that
process, spawned by `/bin/sh` from a command line the daemon built, so it inherits the same authority. The
replication described in section 9 measured the injection semantics under the harness's own account, not
root; the root claim rests on the daemon's role in the record, which is a statement about the product
rather than a measurement on hardware. That distinction is kept visible on purpose.

## 6. Source Identification

### Source Identification - the field and its handler

The source is the `syslogremoteip` form field of a `func=setsyslogd` post to `/cgi-bin/index.cgi`. The
handler is `SaveSyslogdInfo`, recorded at 0x2291c, and the field is extracted by the CGI parameter getter
recorded at 0x39894 - the record names the getter pair `ngUrlGetVar`/`getcgiparam` and places the string
reference at that offset. Nothing between the request bytes and the copy transforms the value: there is no
decoding step that would strip a semicolon, no length normalization and no character-class test.

### Source Identification - the copy that is not a validation

The write itself is a `strncpy` at 0x22b08:

```c
strncpy(mAdvJITMonitor + 0x10, value, 0x80);
```

Read carefully, this line specifies two things and omits one. It specifies a destination - a field at
`mAdvJITMonitor+0x10` inside the process's configuration structure - and a maximum of 0x80 bytes, which is
the size discipline that keeps a long form field from overrunning the structure. It does not specify any
content constraint. `strncpy` does not know what an IP address is; it copies bytes until the source ends
or the bound is reached. The absence of an `inet_pton` or `inet_aton` call at this site, and the absence of
any equivalent character screen, is the defect on the writer side, and it is a defect of omission that a
reviewer reading for buffer safety would not notice, because the bounded copy looks careful.

The same routine then calls `system("killall syslogd")` at 0x22bf8. That call is not a sink for
attacker-controlled data - its argument is a constant - but it is the trigger that makes the chain
deterministic: it forces the logging service to be re-created, and re-creation is what makes the
supervisor build a fresh command line from the newly stored value. Without that trigger the finding would
be a stored injection with an unbounded and deployment-dependent detonation time; with it, one request is
enough.

### Source Identification - what the payload must respect

The only structural constraint the payload must respect is the 0x80-byte `strncpy` bound: the value,
including its terminator, must fit in 128 bytes, so the usable payload is 127 bytes. It must also keep the
first word looking like an address for the injected line to be interesting, although the shell does not
require that - `syslogd -n -R` with nothing after it simply fails and the next command still runs. The
marker payload used throughout this research is:

```
1.1.1.1;id>/tmp/marker;#
```

Twenty-four bytes: a plausible leading address, the separator, the command, the separator and the comment
introducer. No encoding, no quoting, no length games.

## 7. Data Flow

### Data Flow - end to end

```
HTTP POST /cgi-bin/index.cgi          Authorization: Basic <administrator credential>
  func=setsyslogd&syslogremoteip=1.1.1.1;id>/tmp/marker;#
        |
        v  index.cgi, SaveSyslogdInfo @0x2291c
  getcgiparam("syslogremoteip") @0x39894        -> raw value, no decoding changes
  strncpy(mAdvJITMonitor+0x10, value, 0x80) @0x22b08
                                                -> no inet_pton, no character screen
  system("killall syslogd") @0x22bf8            -> logging service torn down
        |
        v  edgserver (root boot daemon), InitSyslog
  read mAdvJITMonitor+0x10                      -> stored value, treated as an address
  sprintf(buf, "syslogd -n %s %s &", " -R <value>", " -O /tmp/logmsg -s 32 -b 2")
                                                -> format string @0x4b3d4
  system(buf)                                   -> /bin/sh -c "<buf>"
        |
        v  /bin/sh -c
  syslogd -n  -R 1.1.1.1                        -> first command, may fail harmlessly
  id>/tmp/marker                                -> runs with the daemon's root authority
  # -O /tmp/logmsg -s 32 -b 2 &                 -> comment, never parsed
```

### Data Flow - properties worth naming

- The taint crosses a process boundary. The writer and the reader are different binaries and different
  processes; the value is carried in the configuration structure the record names `mAdvJITMonitor`, with
  the field at offset 0x10. That is why validation at only one end is insufficient - the store is the
  contract between two programs that each assume the other enforced it.
- Nothing in the path is memory-unsafe. The `strncpy` bound, the fixed-size `sprintf` destination and the
  string-only handling mean there is no overflow, no corruption and no need for one. The exploit is a
  syntax-level escape, not a memory-level one.
- The decisive re-parse is performed by the product's own execution interface. `system()` is the daemon's
  choice; the attacker never needs to smuggle a shell in, because the daemon already invokes one.
- The value persists in the configuration structure until it is overwritten or the unit restarts. The
  record characterizes this store as in-memory rather than file-backed, which bounds the persistence of
  the injected string but not the impact of the command it already ran.
- The trigger is not timing-dependent. `killall syslogd` is issued synchronously by the CGI, and the
  supervisor re-creates the service; the record does not document a race in this sequence, and none is
  needed for the exploit.

## 8. Exploit Construction

The PoC shipped with this advisory is `exploit/advantech_eki1221_syslog_poc.py`. It is a single-request
client: standard library only, argparse for the target address and port (plus the administrator credential
and the marker path), and two modes - a remote mode that posts the form to a live unit, and a
`--self-test` mode that reproduces the daemon's command line locally through `/bin/sh -c`, which is the
same replication used for verification. Its default target is `192.0.2.10`, the TEST-NET-1 documentation
address, so that a bare invocation cannot accidentally hit a real device; the injected command is a marker
write under `/tmp` and nothing else.

### Exploit Construction - request shape

```http
POST /cgi-bin/index.cgi HTTP/1.1
Host: 192.0.2.10
Authorization: Basic YWRtaW46YWRtaW4=
Content-Type: application/x-www-form-urlencoded
Content-Length: 62

func=setsyslogd&syslogremoteip=1.1.1.1%3Bid%3E%2Ftmp%2Fmarker%3B%23
```

The body is the ordinary form encoding of `func=setsyslogd` plus a `syslogremoteip` value; the semicolon
is percent-encoded as `%3B`, the greater-than sign as `%3E`, the slashes as `%2F` and the hash as `%23`,
because a browser would encode them that way and the CGI decodes the field back to the literal payload
before the copy. The request is indistinguishable from a legitimate syslog configuration post on any
device that does not log request bodies.

### Exploit Construction - payload engineering

The payload has three parts:

```
1.1.1.1 ; id>/tmp/marker ; #
```

The leading `1.1.1.1` keeps the first command well-formed and plausible: `syslogd -n  -R 1.1.1.1` is a
legal invocation that may simply fail. The `;` is the separator the shell honours and the CGI never
screens. The `id>/tmp/marker` writes the daemon's identity into a file, which is the non-destructive proof
of execution used throughout this research. The trailing `;` before the `#` is defensive - it guarantees
the comment introducer follows a separator even if the daemon's template ever gained a token - and the `#`
comments out the vendor's option tail. Because the template appends the value followed by a fixed tail,
the comment terminator is what keeps the injected line syntactically valid; without it the vendor's
options would be parsed as arguments to `id`.

The 127-byte usable field means the first-stage command must be short. That is not a real constraint for
this finding: the injected command runs with full authority already, so a one-line command that writes a
file, starts a service or opens a channel is sufficient, and the operator who needs more can chain within
the byte budget.

### Exploit Construction - what the PoC deliberately does not do

- It does not guess, brute-force or harvest credentials; the administrator credential is a supplied
  argument, and the default value in the script is the shipped `admin`/`admin` pair only because the
  affected firmware ships it.
- It performs one request and reports the status line and the first bytes of the response. It does not
  interpret device state, does not install persistence, does not open an interactive channel, and does not
  retry.
- Its injected command is a marker write under `/tmp`. There is no `--cmd` option and no destructive
  default: the script cannot be pointed at arbitrary command text, which keeps it a proof rather than a
  weapon.
- Its `--self-test` mode refuses to run if the marker path already exists, so it cannot clobber a file the
  operator cares about, and it removes only the marker it created.

## 9. Dynamic Verification

### Dynamic Verification - environment and method, stated exactly

| Element | Value |
|---|---|
| Verification method | sink-level replication of the daemon's exact command line through `/bin/sh -c` |
| Static evidence | disassembly of `/www/cgi-bin/index.cgi` and `/bin/edgserver` with radare2 6.2.1 plus r2ghidra |
| Replication host | x86-64 macOS 25.2.0, POSIX `/bin/sh` |
| Replicated element | the string `system()` receives: `syslogd -n  -R <value>  -O /tmp/logmsg -s 32 -b 2 &` |
| Not performed | any live HTTP request against device hardware; full-device emulation was attempted and blocked |
| Observation channel | a marker file created by the injected command, read from the replication filesystem |
| Control | the same command line carrying a valid address and no separator |

### Dynamic Verification - vectors and results

The recorded run built the sink string exactly as the daemon does and executed it the way `system()` does.
The lines below are the recorded output, with the run's own finding label omitted and the local account
name withheld:

```
[*] Sink string (passed to system()): syslogd -n  -R 1.1.1.1;id>/tmp/m_syslog_selftest;#  -O /tmp/logmsg -s 32 -b 2 &
[*] /bin/sh -c re-parses ; as command separator.
[*] sh exit code: 0 (syslogd failure is expected/harmless)
[+] MARKER CREATED: uid=501, gid=20 (the harness account; the recorded marker also names it)
[+] INJECTION CONFIRMED: command after ; executed.
------------------------------------------------------------
[*] Benign control: syslogremoteip = 1.1.1.1 (no ;)
[*] sh exit code: 0
[+] Benign control clean: no marker. No false positive.
[+] SELF-TEST PASSED: injection works, benign control clean.
```

The injected run created the marker, and the shell's zero exit status confirms the command list ran to
completion even though the `syslogd` word is not a program the replication host has. The benign control -
the identical construction with `1.1.1.1` and no separator - created no marker, which is the load-bearing
negative: the marker's creation is attributable to the injected content and not to the surrounding
construction, the `-R` argument handling or any incidental side effect of running the template.

### Dynamic Verification - negatives, stated

- No request was ever sent to device hardware for this finding. The HTTP path, the authentication gate,
  the parameter extraction and the `strncpy` are established at disassembly level; the shell behaviour of
  the daemon's command line is established by the replication.
- The replication ran as an unprivileged local account, and its marker names that account (uid 501, gid
  20) rather than root. The identity claim for the device - root - rests on the record's characterization
  of `edgserver` as the root boot daemon that starts the unit's services, read as a property of the
  product, not on a measured root marker.
- The record does not state how the configuration structure is shared between the CGI process and the
  daemon process; it treats `mAdvJITMonitor+0x10` as the structure both address. The sharing mechanism is
  therefore not claimed here, and the cross-process visibility of the written value is taken from the
  record rather than independently re-derived.
- No persistence, no lateral movement and no effect on the Modbus data path were tested. They are argued
  from the authority a root command inherits, and are labelled as argument rather than measurement.
- No other firmware build of this model was analyzed, and no other model of the line was audited.

## 10. Reachability and Security Impact

### Reachability - network position

The vulnerable interface is the device's HTTP management service, bound to its Ethernet-side IP stack and
answering the unit's configuration forms. The recorded request is an ordinary HTTP POST from a network
client; nothing in the record requires link-local adjacency, restricts the source to a broadcast domain,
or shows a non-network transport for this form. The published vector therefore takes Attack Vector:
Network. That is a statement about how the attack is delivered, not about how a given unit is deployed:
this research did not map any unit's exposure, and the advisory makes no claim that a default
configuration answers on the public Internet. What it does claim is that any party who can reach the web
plane over IP and who holds the administrator credential can detonate this chain in a single request.

The credential requirement exists, and it defines the affected population precisely: every legitimate
holder of the administrator credential on any reachable management path, plus any party who obtained that
credential by other means - for whom this finding converts web-console access into root on the device
without a further step. On units still carrying the shipped `admin`/`admin` pair, the second population is
large, which is the practical reason the record treats default credentials as a reachability factor.

### Reachability - impact in concrete terms

Root on an EKI-1200 Modbus gateway is not an IT-side inconvenience. The device's entire purpose is to
carry serial device traffic onto a Modbus/TCP network, so an attacker with root can read, alter or replay
the process data crossing that bridge - a direct integrity attack on whatever the attached serial devices
control. The same authority yields the configuration store, including whatever credentials the firmware
retains for its own operation; the ability to create or modify accounts, startup scripts and scheduled
tasks within the writable filesystem; control of the network interfaces the unit presents; and the ability
to stop services or corrupt filesystem state at will. It also makes the device an interior position:
a compromised gateway is a foothold on the OT side of a network boundary that was assumed to be one-way.

The trust meaning of the administrator credential changes accordingly. Before this finding it purchased
control of a settings interface; after it, it purchases de facto operating-system administration on a
network chokepoint, which is a material escalation of what a leaked device password is worth.

## 11. Fix Recommendations

1. Validate at the consumer. In `edgserver`'s `InitSyslog`, parse the value at `mAdvJITMonitor+0x10` with
   `inet_aton` or `inet_pton` and abort the command construction unless the value is a well-formed
   address. The consumer is the right enforcement point because it is the code that decides to build a
   shell command from the value.
2. Validate at the producer. In `SaveSyslogdInfo`, reject any `syslogremoteip` value containing characters
   outside `0-9.` before the `strncpy` at 0x22b08 stores it. This keeps hostile bytes out of the
   configuration structure for every consumer, present and future.
3. Remove the shell. Replace `system("syslogd -n %s %s &", ...)` with an `execve`-family call that passes
   `syslogd`, `-n`, `-R`, the validated address, `-O`, `/tmp/logmsg`, `-s`, `32`, `-b`, `2` and the
   background handling as separate argv entries. With no shell in the path there is no second parse,
   which closes the class rather than filtering today's metacharacters.
4. Fix both ends in one change. A daemon-side-only patch leaves the stored value hostile to every other
   reader of the structure; a CGI-side-only patch leaves the daemon trusting whatever a future writer
   stores. The pair is one control.
5. Reduce the daemon's authority where the platform allows it. `edgserver` runs as root because it starts
   the unit's services; the logging re-exec path does not need that authority, and dropping it caps the
   blast radius of this and every other defect in the same process.
6. Remove the default credential or force its replacement at first boot. Not a fix for the injection, but
   it eliminates the population that reaches this form without knowing anything about the deployment.
7. For operators, until a patched build exists: keep the management plane off untrusted segments, rotate
   the administrator credential, disable the syslog feature where it is not used, and treat an unexpected
   change to a unit's syslog destination as a possible arbitrary-code-execution indicator rather than a
   logging misconfiguration.

## 12. CWE

### CWE - classification rationale

- CWE-78, Improper Neutralization of Special Elements used in an OS Command (OS command injection), is the
  classification: an externally supplied value reaches a command line produced by string interpolation,
  the command line is executed through a shell, and shell parsing turns part of the value into executed
  command text. Every element of the definition is present and recorded - source, interpolation, shell,
  and the observed execution in the replication.
- CWE-20, Improper Input Validation, describes the writer-side omission: the field is documented as an
  address, consumed as an address, and never validated as one. It is the precondition that makes CWE-78
  reachable, not a separate finding; the advisory classifies the vulnerability as CWE-78 and treats the
  missing validation as its mechanism.
- The record separately observes that the unit ships with the default `admin`/`admin` credential, which is
  CWE-798 territory. It is a contributing condition to real-world reachability, not the class of this
  finding, and it is not what a patch to `InitSyslog` or `SaveSyslogdInfo` addresses.
- CWE-78 is the right primary because the harm is command execution, not the missing check: a build that
  validated the address but still interpolated it into a shell command through a different field would
  carry the same defect, while a build that kept the missing check but executed `syslogd` through an
  argument vector would not.

---
Written by the 0day Rubbish Research Team.
