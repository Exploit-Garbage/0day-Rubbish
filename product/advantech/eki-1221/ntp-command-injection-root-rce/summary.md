# Advantech EKI-1221-CE D1.06 r5772 (v2.1.2) - NTP Server Parameter Command Injection

Advisory: https://0day-rubbish.com/blog/ntp-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

Advantech builds the EKI family of industrial serial device servers and Modbus gateways, and the
EKI-1221-CE is a serial device server of the EKI-1200 Modbus gateway generation: a device whose entire
purpose is to place serial Modbus equipment on an Ethernet network. Firmware D1.06 r5772 (v2.1.2) runs
a boa 0.93.15 web server that serves the configuration CGI `/cgi-bin/index.cgi` over HTTP Basic
authentication, keeps its settings in `/var/other1/edg.conf` on the UBIFS volume backed by mtd8, and
starts from the boot script a stripped root daemon named `edgserver` (32-bit ARM EABI5 hard-float,
272 KB) whose NTP thread keeps the device clock synchronized by shelling out to the platform's
`ntpdate` utility.

That thread is where the defect lives. The time-server address is an ordinary device setting, written
by the CGI when an administrator submits the system form with `func=setsys` and an `ntp_name` value.
The writer path in `index.cgi` is `savesysinfo` at `0x21824`: it pulls the raw parameter with
`ngUrlGetVar` at `0x12070`, passes it through `DecodeUrlData` at `0x122d0`, stores it in the in-memory
configuration under the key `timesrv` with `SetKeyValue`, and persists the configuration with
`IniParserSaveFile("/var/other1/edg.conf")`. `DecodeUrlData` is a decoder, not a validator - its whole
effect is to turn `%3B` into `;` and `%20` into a space - and the record finds no `inet_aton`,
`inet_pton` or `isdigit` call anywhere on that path, so the stored value is whatever byte string the
administrator submitted.

The daemon then trusts the store. In the NTP thread at `0x40e48`, `edgserver` loads the time-server
field (`ldr r4, [r7, #0x4c]`, with the field resolving to `0x4b4b8`), calls `strlen` at `0x40e50` to
establish only that the string is non-empty, formats it with `sprintf(buf, "ntpdate -b %s", ntpserver)`
at `0x40e74` against the format string at `0x4f27c`, and hands the result to `system()` at `0x40e7c`.
Because `system()` executes its argument through `/bin/sh -c`, the value is parsed a second time, by a
shell, in a context nothing on the write path modeled. A stored value of the shape
`1.1.1.1;id>/tmp/marker;#` is therefore three commands to that shell: the intended
`ntpdate -b 1.1.1.1`, then `id>/tmp/marker`, then a trailing comment that discards whatever the
formatting appended. The daemon runs as root from the boot script (`edgserver &` in rcS), so the second
command executes with root authority on the gateway.

The chain is authenticated, and only authenticated. The boa instance is configured with a single
`Auth` directive over `/` bound to `/var/other1/passwd`, which covers the CGI tree and the static
content alike, and the record describes it as failing closed: the binary's own strings carry
"Authentication password file %s for %s not found!" and "Can only handle Basic auth", and the only
documented way in is the password file that the boot sequence regenerates from the configuration. The
default credential is `admin`/`admin`, which the record files as a separate default-credential finding
(CWE-798) - it is not a bypass of this chain and it is not required by it. The record also finds no
authentication-bypass record for boa 0.93.15, so the unauthenticated direction is architecturally
closed and an administrator session is the highest reachable position. That is the authentication
class this advisory publishes: Authenticated, an administrator session on the device web UI, HTTP
Basic. Changing the administrator password does not narrow the finding by one character, and the
finding is not a credential-guessing issue.

The public record does not cover this device. The vendor's NTP command injection is publicly known for
the EKI-1500 serial device server series, where CVE-2023-2573 (NTP server command injection) and
CVE-2023-2574 (password handling) were assigned; the models named in that work are the EKI-1521-CE, the
EKI-1522-CE and the EKI-1524-CE. The EKI-1221-CE is not in that set, and the firmware analyzed here
predates the 2023 patch generation, so the sink described above is live on the analyzed image and the
finding carries no identifier assigned. Nor is it a duplicate of the sibling syslog sink in the same
firmware: that path uses a different write function (`SaveSyslogdInfo` at `0x2291c` against
`savesysinfo` at `0x21824`), a different HTTP parameter, a different configuration store, a different
sink routine and a different format string, so the two need independent fixes and this advisory covers
only the NTP one.

The verification boundary has to be read exactly as the record states it, because it is narrower than a
device detonation. The device side of this finding is disassembly: the writer path and the daemon sink
were recovered from the extracted firmware with radare2 6.2.1 on a separate analysis host, including
the addresses quoted above. The dynamic half is a sink-level replication, not a live device: the exact
string the daemon would pass to `system()` was executed through `/bin/sh -c` on a local macOS
Darwin 25.2.0 x86-64 host, where the injected command created its marker file (`uid=501`,
`gid=20(staff)` - the local analysis account, whose name is withheld here), and a benign control with
a plain address and no semicolon created no marker, so the result is not a false positive. Full-device
HTTP emulation was attempted and not achieved: the image is an AM335x Cortex-A8 hard-float target with
UBIFS and private MTD drivers, and no ARM user-mode emulation was available on the analysis host. No
HTTP request was ever sent to device hardware, the request path and the parameter extraction are
disassembly-level claims, and the root identity of the executing command is read from the boot script
that starts `edgserver` as root - not from the marker, which proves the shell re-parse and the second
command's execution and nothing about the device's own uid.

- Component: the `/cgi-bin/index.cgi` system-settings handler (`func=setsys`, parameter `ntp_name`) and
  the `edgserver` NTP synchronization thread of Advantech EKI-1221-CE firmware D1.06 r5772 (v2.1.2)
- Sink: `system(buf)` at `0x40e7c` in `edgserver`, where `buf` is built by
  `sprintf(buf, "ntpdate -b %s", ntpserver)` at `0x40e74` from the stored time-server string
- Source: the `ntp_name` HTTP POST parameter, persisted into `/var/other1/edg.conf` under the key
  `timesrv` and read back by the root daemon
- Sanitization: URL decoding only (`DecodeUrlData` at `0x122d0`) on the write path, and a non-empty
  `strlen` check at `0x40e50` on the read path; no address validation at either end

## CVSS Score

- Score: 7.2 High (`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`) - an administrator holding a
  legitimate web session on the gateway converts a documented device setting into arbitrary command
  execution as the root daemon that consumes it
- Attack Vector: Network - the whole chain is one HTTP POST to the device's management plane, and the
  record establishes no physical or adjacent-only constraint on it
- Attack Complexity: Low - a single well-formed authenticated request is the entire detonation; there
  is no race, no timing window, no memory groom and no multi-stage state machine, and the stored value
  is executed verbatim at the daemon's next NTP update
- Privileges Required: High - the `ntp_name` parameter is reachable only through the administrator
  session that boa enforces over `/`, and the record evidences exactly one credential class on this
  device, the administrator entry in `/var/other1/passwd`; no lower-privilege web account is described
  anywhere in it
- User Interaction: None - the credential holder drives the request; nothing is required of any other
  party on the device or the network
- Scope: Unchanged - the injected command runs inside the device, under the authority of the daemon
  whose configuration interface was abused; no crossing into a beyond-device security authority is
  claimed
- Impact C/I/A: all High - root command execution on a Modbus gateway yields the complete
  configuration store, the Modbus/TCP data path the device brokers, and full control of service
  availability
- Published arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; sum 7.107827, rounded up to 7.2
- Why Privileges Required is High rather than Low: the metric asks what the attacker must hold before
  the vulnerable interface will talk to them, and on this product that is the administrator password.
  The record's whole authentication section is a single `Auth /` directive against a single password
  file, generated at boot from the configuration, with the default `admin`/`admin` entry and no second
  account tier. There is no operator, viewer, guest or maintenance login in the record that reaches
  `/cgi-bin/index.cgi`; the CGI is administrator-only by the same directive that protects the static
  pages. Reading Low here would require a lower-privileged principal that the evidence does not
  contain, so the vector carries `PR:H` and the arithmetic lands on 7.2.

Rejected reading, stated with its own arithmetic: the research record for this chain stated 8.8. That
figure cannot be produced from the authentication boundary the evidence supports, because 8.8 is the
arithmetic of a Low-privilege reading of this exact impact profile. Its vector would be
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`: ISS 0.914816, Impact 5.873119, Exploitability
8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255, sum 8.708374, rounded up to 8.8. The vector is
reconstructed here from that arithmetic rather than quoted from the record, which states the score
without a vector. It is rejected because the chain requires the administrator credential: no
lower-privilege account class with web reach is documented in the artifacts, so `PR:L` has no
principal to describe, and publishing 8.8 would overstate the privilege position by one full metric
step. The recorded score is therefore superseded by 7.2 in this advisory, and 8.8 is not to be quoted
as the rating for this finding.

## Affected Products

- Advantech EKI-1221-CE serial device server (EKI-1200 Modbus gateway generation), firmware
  D1.06 r5772 (v2.1.2) - the version analyzed end to end at binary level here; platform AM335x
  Cortex-A8; affected components: the `/cgi-bin/index.cgi` system-settings writer and the `edgserver`
  NTP thread (`edgserver` is a 32-bit ARM EABI5 hard-float stripped ELF, 272 KB)
- Authentication class: Authenticated (Target B) - an administrator session (HTTP Basic admin) on the
  device web UI is required, and it is sufficient; no unauthenticated path to the sink is documented
- Privilege ceiling: root. The command is executed by `edgserver`, which the boot script starts as
  root; the injected statement inherits that identity
- Not claimed: the EKI-1521-CE, EKI-1522-CE and EKI-1524-CE, which are the models covered by
  CVE-2023-2573 and CVE-2023-2574, and every other EKI model, which was not audited. Firmware builds
  other than D1.06 r5772 (v2.1.2) were not analyzed, and no claim is made that a later or earlier
  build carries the same sink
- Verification method and its boundary: writer path and daemon sink established by disassembly of the
  extracted image (radare2 6.2.1); injection behavior established by a sink-level replication of the
  exact `system()` string through `/bin/sh -c` on a local macOS Darwin 25.2.0 x86-64 host, with a
  marker-creating injected run and a clean benign control. Full-device HTTP emulation was attempted
  and not achieved (AM335x Cortex-A8 hard-float, UBIFS, private MTD drivers, no ARM user-mode
  emulation available). No HTTP request was sent to device hardware, no live device was driven, and
  the root identity is read from the boot script rather than observed on a device

## Impact

- Complete compromise of the gateway's operating system by a credential holder who was meant to hold
  only a settings interface: the time-server field becomes an arbitrary-command channel running as
  root, which is everything the device itself can do
- Control of the industrial data path: the EKI-1221-CE exists to carry Modbus/TCP traffic between
  Ethernet and attached serial equipment, so root on the gateway allows an attacker to tamper with,
  redirect or observe the Modbus streams the device brokers, and from there to move laterally into the
  OT network the gateway was installed to serve
- Exposure of every secret the device holds for its own operation within root-readable scope,
  including the configuration store on `/var/other1` and the password file generated from it
- Persistence consistent with root command execution on an embedded Linux system (startup scripts,
  accounts, scheduled tasks) up to the limits of the writable UBIFS volume; what survives a factory
  reset or a reflash was not tested and is not claimed
- Availability impact at will: the daemon, the web plane and the serial bridging service can all be
  stopped or reconfigured from the shell, and the gateway can be made to fail in ways that look like
  field faults rather than attacks
- Low observability: one authenticated POST inside a legitimate settings submission, and the payload
  is stored as configuration before it is executed, so the request looks like ordinary device
  administration and the execution happens later, inside the daemon's own NTP cycle

## Mitigation / Fix Recommendations

1. Validate the time-server value in `edgserver` before it is used: parse it with `inet_aton` or
   `inet_pton` and refuse to build the command line unless the stored string is a well-formed address.
   This is the load-bearing fix, because the daemon is the component that composes a shell command
   from the stored value
2. Validate on the write path as well: after `DecodeUrlData` in `index.cgi`, restrict `ntp_name` to the
   address character set and length of a literal IPv4 address, and reject everything else before it is
   stored. Defence that exists only at the reader is one forgotten config key away from being bypassed
3. Remove the shell from the sink: replace `system("ntpdate -b %s")` with a direct `execve`-family or
   `posix_spawn` call that passes the validated address as an argument word, so no shell parser ever
   sees the value. This closes the class rather than the one metacharacter
4. Stop starting the network-facing daemon as root: run `edgserver` under a dedicated unprivileged
   identity, or drop privileges in the NTP thread before executing anything. That does not fix the
   injection, but it caps what any future injection in the same daemon can reach
5. Audit every other configuration key that a root daemon reads and interpolates into a command,
   including the sibling syslog path, and convert them in the same release. A single-key patch leaves
   the identical construction live one config section away
6. Add a regression test at the CGI boundary: submit `ntp_name` values containing `;`, `#`, a backtick
   and a `$(...)` substitution, assert that each is rejected or stored but never executed, and run the
   same suite against every firmware build of the EKI-1200 line
7. For operators until a patch ships: change the default `admin` credential (a separate finding in its
   own right), keep the web plane on a management VLAN that no untrusted station can reach, restrict
   who can submit the system-settings form, and treat an unexpected `timesrv` entry in
   `/var/other1/edg.conf` as an indicator of compromise that warrants reflashing rather than editing

## References

- https://0day-rubbish.com/blog/ntp-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com
- CVE-2023-2573 and CVE-2023-2574: prior public records for the vendor's EKI-1521-CE, EKI-1522-CE and
  EKI-1524-CE models. Neither covers the EKI-1221-CE analyzed here, and no identifier has been
  assigned to the finding described in this advisory.

---

Written by the 0day Rubbish Research Team.
