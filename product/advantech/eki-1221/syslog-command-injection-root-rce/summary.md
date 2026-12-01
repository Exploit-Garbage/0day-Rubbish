# Advantech EKI-1221-CE D1.06 r5772 (v2.1.2) - Syslog Remote Server IP Command Injection Executing as Root

Advisory: https://0day-rubbish.com/blog/syslog-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

The Advantech EKI-1221-CE is a serial device server of the vendor's EKI-1200 Modbus-gateway line, and its
administrative plane is a boa/0.93.15 web server whose `Auth` directive points at `/var/other1/passwd` and
covers the whole document tree. Two programs share the syslog destination stored from that plane.
`/cgi-bin/index.cgi` - a 202 KB unstripped ELF CGI binary in the web root - serves the device's
configuration forms, and its `SaveSyslogdInfo` routine (recorded at 0x2291c) handles the `func=setsyslogd`
form post: it takes the `syslogremoteip` field out of the request (the getter is recorded at 0x39894) and
copies it with `strncpy`, bounded at 0x80 bytes, into an in-memory configuration structure at
`mAdvJITMonitor+0x10` (the copy is recorded at 0x22b08). Nothing on that path validates the value as an
address - no `inet_pton`, no `inet_aton`, no character-class screen - so the field is whatever the request
said it was. The same routine then calls `system("killall syslogd")` (recorded at 0x22bf8), tearing down
the running syslog daemon so that it comes back up with the freshly stored value.

The restart is performed by `edgserver`, the device's root boot daemon (ELF 32-bit ARM EABI5, hard-float,
stripped, about 272 KB, installed as `/bin/edgserver` in the extracted root filesystem). Its `InitSyslog`
routine reads the syslog remote-server value back out of `mAdvJITMonitor+0x10`, formats a daemon command
line with the format string recorded at 0x4b3d4, `"syslogd -n %s %s"`, and hands the result to `system()`.
The two substitutions are the remote-host argument (`" -R <value>"`) and a fixed option tail
(`" -O /tmp/logmsg -s 32 -b 2"`). `system()` executes through `/bin/sh -c`, so the value is parsed a second
time by a shell, at root authority, in a context the CGI never modeled. A value shaped
`1.1.1.1;id>/tmp/marker;#` closes the `syslogd` invocation at the `;`, runs `id>/tmp/marker` as a fresh
command, and comments the remainder of the vendor's own command line out of the way with `#`.

What makes the defect survive review is that its two halves are in different binaries, written by
different code paths, and connected only through a value that is never treated as untrusted at either end.
The writer validates nothing; the reader assumes the value it loads is an address and interpolates it,
unquoted, into a command template; and the execution interface the reader chose is the shell, which
re-parses everything it is given. There is no memory corruption anywhere in this chain, no race, no state
machine and no transport-layer defect. The entire finding is a missing validation on a configuration field
plus a `system()` call whose argument is built by string formatting.

The authentication picture is stated plainly because it defines the finding: this is an authenticated
vulnerability. The request needs an administrator session on the device web UI, carried as HTTP Basic over
the boa server, and the device ships with the conventional `admin`/`admin` pair, which the same stack
accepts until an operator changes it. The research record finds no public authentication bypass for the
boa/0.93.15 build shipped here and describes the `Auth` directive as covering every path and failing
closed, so the credential is a hard gate rather than a speed bump. Changing the administrator password does
not narrow this finding by one character: it is the credential holder's own legitimate configuration form
that is being abused. Default credentials do, however, define the realistic population of attackers on an
unhardened unit, which is why the impact section treats them as a reachability factor rather than as the
vulnerability.

The verification boundary is stated with the same care. Full-device HTTP emulation was attempted and
blocked: the firmware targets an AM335x Cortex-A8 with hard-float ABI, a UBIFS root filesystem and a
private MTD layout with vendor drivers, the working environment had no `qemu-arm-static`, and the network
path to the public mirror that would have supplied one was unreachable. Verification therefore combined
two halves. The static half recovered both ends of the chain from the shipped binaries with radare2 6.2.1
plus r2ghidra - the CGI's parameter extraction and `strncpy`, and the daemon's format string and `system()`
call. The dynamic half was a sink-level replication: the exact command line the daemon builds was executed
through `/bin/sh -c` on an x86-64 macOS 25.2.0 host, which created the marker in the injected run and
created nothing in a benign control run that carried a valid address and no separator. The device-side
privilege is root because the record identifies `edgserver` as the root boot daemon that starts the
device's services, not because a root marker was measured on hardware. No live request was ever fired at a
physical EKI-1221-CE.

No identifier has been assigned to this finding. The research record notes that the only identifiers tied
to this product family - CVE-2023-2573 and CVE-2023-2574, from a third-party advisory - cover the
EKI-1521, EKI-1522 and EKI-1524 models and the NTP and password-handling issues only; that advisory does
not mention a syslog injection for any model, and it does not cover the EKI-1221-CE at all.

- Component: the syslog-configuration form handler `SaveSyslogdInfo` of `/cgi-bin/index.cgi` (202 KB,
  unstripped), reached by an authenticated HTTP POST to the device web UI of firmware D1.06 r5772 (v2.1.2);
  the value is stored into the in-memory configuration structure at `mAdvJITMonitor+0x10` and consumed by
  the root boot daemon `edgserver` (`/bin/edgserver`, ELF 32-bit ARM EABI5, hard-float, stripped, about
  272 KB)
- Sink: `system()` in `edgserver`'s `InitSyslog`, whose argument is
  `sprintf(buf, "syslogd -n %s %s &", " -R <value>", " -O /tmp/logmsg -s 32 -b 2")` - format string
  `"syslogd -n %s %s"` recorded at 0x4b3d4 - executed through `/bin/sh -c`
- Source: the `syslogremoteip` form field of `func=setsyslogd`, extracted by the CGI getter at 0x39894 and
  copied by `strncpy(mAdvJITMonitor+0x10, value, 0x80)` at 0x22b08
- Sanitization: none that touches the shell - the CGI performs no address validation on the field, the
  daemon performs none on the value it loads, and the only bound applied is the 0x80-byte `strncpy` limit,
  which a payload of a few dozen bytes never approaches

## CVSS Score

- Score: 7.2 High (`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`) - a holder of the device administrator
  credential turns a legitimate syslog-configuration form into arbitrary command execution as the root
  boot daemon
- Attack Vector: Network - the vulnerable interface is the device's HTTP management service on its
  Ethernet-side IP stack; the recorded request is an ordinary HTTP POST from a network client, and no
  artifact in the research record restricts the source to an adjacent broadcast domain or requires
  link-local access. The metric asks whether the attack is network-reachable, and it is; this advisory
  maps no deployment exposure and makes no claim that a given unit answers on the public Internet
- Attack Complexity: Low - one well-formed authenticated form post is the whole detonation; there is no
  race, no timing window, no memory groom and no multi-step state machine, and the payload needs no
  knowledge of the device beyond the field name
- Privileges Required: High - the operation is gated behind the administrator session of the device web
  UI; the research record describes the boa `Auth` directive as covering every path against
  `/var/other1/passwd` and failing closed, and identifies no lower-privilege account tier on this web
  plane, so the only principal that reaches the form is the administrator
- User Interaction: None - no victim action is involved; the credential holder drives the single request
- Scope: Unchanged - the injected command runs inside the device, within the authority of the component
  whose configuration interface was abused; no crossing into a beyond-device security authority is claimed
- Impact C/I/A: all High - root command execution on a network appliance yields its configuration and
  credential store, control of the serial-to-Modbus data path, and total control of availability
- CWE: CWE-78 primary (OS command injection through a shell-interpreted argument)
- Identifier: no identifier assigned to this finding
- Published arithmetic (headline): ISS = 1 - (1-0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; sum 7.107826, rounded up to 7.2

- Rejected reading - the low-privilege arithmetic of the same impact profile:
  `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 High. Its arithmetic is ISS 0.914816; Impact
  6.42 x 0.914816 = 5.873119; Exploitability 8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255; sum 8.708374,
  rounded up to 8.8. It is rejected because this firmware's web plane admits exactly one principal - the
  administrator - and no artifact examined in this research documents a second account class with access
  to the syslog form, so there is no Low-privilege reading to attach to the chain. The research record's
  own header carries 8.8, and the arithmetic above is the only vector that reproduces it; the chain
  documented here requires the administrator, so the recorded figure cannot be produced from any vector
  with the authentication boundary this evidence supports

## Affected Products

- Advantech EKI-1221-CE serial device server (EKI-1200 Modbus-gateway line), firmware D1.06 r5772
  (v2.1.2): affected components are the syslog-configuration handler of `/www/cgi-bin/index.cgi` (202 KB,
  unstripped) and the `InitSyslog` routine of `/bin/edgserver` (ELF 32-bit ARM EABI5, hard-float, stripped,
  about 272 KB); the platform is an AM335x Cortex-A8 with a UBIFS root filesystem and a private MTD layout
- Web plane of the analyzed image: boa/0.93.15, with its `Auth` directive bound to `/var/other1/passwd` and
  applied across the document tree; the syslog form is reached by HTTP POST to `/cgi-bin/index.cgi` with
  `func=setsyslogd`
- Affected operation: writing the syslog remote-server destination, which the device exposes as an ordinary
  administrator setting and consumes as the `-R` argument of the `syslogd` command line
- Not claimed: models other than the EKI-1221-CE were not analyzed here, and no other firmware build of
  this model was audited. The vendor's EKI-1500 serial-server models appear in the public record only for
  NTP and password handling, with no syslog finding recorded for them either, and they are not claimed as
  affected by this advisory
- Verification method and its boundary: binary-level disassembly of both ends of the chain (radare2 6.2.1
  with r2ghidra) plus a sink-level replication of the daemon's exact command line through `/bin/sh -c` on
  an x86-64 macOS 25.2.0 host, where the injected run created a marker and a benign control run created
  none. No physical device was driven, no live HTTP request was issued against hardware, and full-device
  emulation was attempted and blocked (AM335x Cortex-A8 hard-float, UBIFS, private MTD layout and drivers,
  no `qemu-arm-static` available)
- Privilege ceiling: arbitrary command execution with the authority of the root boot daemon `edgserver`,
  which the research record identifies as the process that starts the device's services; not reached and
  not claimed: escape from the device to attached hosts, persistence across a firmware reflash, or any
  memory-corruption primitive

## Impact

- Complete compromise of the device operating system by a credential holder who was never meant to hold a
  shell: the syslog form becomes an arbitrary-command channel running as the root boot daemon, giving
  everything the device itself can do - interface and service reconfiguration, the complete configuration
  store, and process control
- Exposure of the secrets the device holds for its own operation, within the readable filesystem scope of
  root authority, including the file-backed configuration that feeds the web plane and the daemon
- Control of the data path the product exists to provide: with root on an EKI-1200 Modbus gateway, the
  serial-to-Modbus/TCP stream can be tampered with in flight, which is a direct integrity attack on the
  industrial process behind the gateway rather than an IT-side inconvenience
- An interior position for lateral movement from the IT network into the OT network the gateway fronts; the
  device's own role as a protocol bridge is what makes this pivot consequential
- Persistence consistent with root command execution on an embedded Linux system (startup script edits,
  account changes, scheduled tasks) up to the limits of the writable root filesystem; what survives a
  reflash was not tested and is not claimed
- Availability impact at will, from killing services to corrupting the writable filesystem
- The chain is silent in product terms: one authenticated form post inside a legitimate management action,
  with no malformed request, no crash and no log-visible error path of its own

## Mitigation / Fix Recommendations

1. Validate the syslog destination where it is consumed: in `edgserver`'s `InitSyslog`, parse
   `mAdvJITMonitor+0x10` with `inet_aton`/`inet_pton` and refuse to build the command line unless the value
   is a well-formed address. The consumer is the correct enforcement point because it is the code that
   decides to hand the value to a shell
2. Validate it where it is written as well: after the `strncpy` in `SaveSyslogdInfo`, reject any value
   containing characters outside `0-9.` before it is stored, so the bad value never enters the
   configuration structure that other consumers may read
3. Remove the shell from the path: replace `system("syslogd -n %s %s &", ...)` with an `execve`-family call
   that passes `syslogd`, `-n`, `-R`, the validated address, `-O`, `/tmp/logmsg`, `-s`, `32`, `-b`, `2` as
   separate arguments. With no shell in the path there is no second parse and the injection class
   disappears on this surface rather than being filtered
4. Treat the two ends as one control: a patch that only validates at the CGI leaves the daemon trusting
   whatever is in the structure (and any future writer), and a patch that only validates at the daemon
   leaves the stored value hostile for every other consumer. Both ends need the check
5. Drop daemon privilege where the platform allows it: `edgserver` currently runs as root because it starts
   the device's services; a syslog re-exec path does not need the full boot authority, and capping it
   reduces the blast radius of this and every other defect in the same process
6. Replace the default `admin`/`admin` credential with a per-unit value or a forced first-boot change; this
   does not fix the injection, but it removes the population of unauthenticated-then-authenticated
   attackers who currently reach this form with no knowledge of the deployment
7. Until a patched build exists, operators should keep the management plane off any untrusted segment,
   change the administrator password, and treat unexpected changes to a unit's syslog destination as a
   possible arbitrary-code-execution indicator rather than a logging misconfiguration

## References

- https://0day-rubbish.com/blog/syslog-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com
- https://cwe.mitre.org/data/definitions/78.html

---
Written by the 0day Rubbish Research Team.
