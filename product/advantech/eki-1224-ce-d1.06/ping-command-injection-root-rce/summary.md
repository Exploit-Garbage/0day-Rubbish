# Advantech EKI-1224-CE D1.06 - PPP Ping-Target Command Injection

Advisory: https://0day-rubbish.com/blog/ping-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

Advantech is a Taiwan-based industrial-automation vendor whose EKI-1200 family is the
serial-device-server and Modbus/TCP gateway line. The
EKI-1224-CE is one of those gateways: a serial device server and industrial Modbus/TCP gateway that
exposes an administrative web interface for its network and PPP settings. Firmware D1.06 of that
device serves the administration plane through
`boa/0.93.15` and a CGI binary at `/cgi-bin/index.cgi`, with long-running device services provided by
`edgserver`, a daemon that the research record describes as a root boot daemon. The attack surface
discussed here is the authenticated management interface on which the device's PPP settings are
configured.

The PPP configuration action of that interface is the entry point. An authenticated administrator
sends an HTTP POST to `/cgi-bin/index.cgi` with `func=setppp`, a `ping_target0` value and a
`ping_period0` value. The CGI handler `savepppinfo` at `0x18674` obtains `ping_target%d` through
`ngUrlGetVar` at `0x37fc4`; the value is URL-decoded and is not otherwise sanitised. This is not an
oversight that the vendor applied uniformly: the interface-configuration path calls `CheckIPValid`
at `0x36360` from `savenetinfo` (`0x19f6c` and `0x1a0a8`), while `savepppinfo` does not call that
validator at all. The raw string is written by `IniParserSetValue` at `0x25064` into the
`ppp%dpingtarget` key of `/var/other1/edg.conf`; the companion `ping_period%d` value, fetched at
`0x37fa4`, is stored as `ppp%dpingperiod`.

The write is only half of the chain. The `edgserver` configuration reader at `0x38b8c` loads
`ppp%dpingtarget` and copies it into `PPP_struct+0xd0`, the ping-target field, while
`ppp%dpingperiod` is placed at `PPP_struct+0xcc`. The PPP ping-watchdog routine `fcn.0001f0d8` is
live code: the record lists four direct callers (`0x1f6bc`, `0x1f7e4`, `0x1fa1c`, `0x20164`). The
watchdog copies the target and, only when the period is non-zero (gate at `0x1fd08`), calls the ping
routine at `0x32b10`. That routine builds `sprintf(buf, "ping %s", target)` using the format string at
`0x4ea8c` and `sprintf` at `0x11e88`, then calls `popen(buf, "r")` using the mode string at `0x4eed0`
and `popen` at `0x11e40`. `popen` executes its argument through `/bin/sh -c`, so the shell parses the
target a second time and interprets shell metacharacters that were never valid in an IP address.

Two payload shapes are demonstrated in the record. The first appends an explicit packet count so the
injected suffix runs after the ping exits:
`1.1.1.1 -c 1;id>/tmp/marker;#`. The second uses command substitution, which the shell evaluates
before `ping` starts: `$(id>/tmp/marker)`. The PoC shipped with this advisory uses the first shape and
sets `ping_period0=30` so the non-zero-period gate is satisfied. The injection is performed by the
shell that `popen` spawns inside `edgserver`; because the research record identifies that daemon as
the device's root boot daemon, the resulting command execution carries root authority on the device.

The chain is authenticated, and the advisory states that plainly. The record describes the boa
configuration as `Auth / /var/other1/passwd`, covering the whole web root unconditionally and failing
closed. The device ships with default `admin/admin` credentials, but that is a separate CWE-798
weakness and is not used here as a bypass; no authentication-bypass path for this boa version is
identified in the record. The research record treats the unauthenticated direction as architecturally
unreachable: the authentication rule is unconditional, the default credential is a separate finding,
and no non-HTTP unauthenticated inbound path is recorded. Accordingly this is an authenticated
finding whose privilege requirement is the administrator session, and the rating below carries
`PR:H` for that reason.

Verification was sink-level, not a live-device detonation. The record states that full-device HTTP
emulation was blocked: the target is an AM335x Cortex-A8 hard-float system with UBIFS and private
MTD/driver support, the cloud environment had no `qemu-arm-static`, and GitHub was blocked, so the
emulator could not be installed. The research therefore combined radare2 disassembly of `edgserver`
and `index.cgi` with a local replication of the exact sink string through `/bin/sh -c`, which is the
semantic equivalent of `popen`; both payload vectors created markers and a benign control created
none. An arping candidate sink at `0x2078c` was refuted during that work: it reads `PPP_struct+0x10`
(the gateway field, reached through the `CheckIPValid`-validated network settings), not the
unvalidated ping target at `+0xd0`. Two adversarial passes, a re-analysis and a falsification pass,
converged on the ping chain after that offset evidence was checked directly, with recorded confidence
0.82 and 0.78 respectively. No live EKI-1224-CE was driven during verification, so the request-side
claims are disassembly-level while the shell-reparse behaviour is established by the local
replication.

This finding is presented against the public record as an unpatched issue with no identifier
assigned. The record notes that CVE-2023-2573 and CVE-2023-2574 cover only the EKI-1521, EKI-1522 and
EKI-1524 models and only NTP and password handling, and that the EKI-1224 is not in that advisory's
affected list. The ping and PPP ping-watchdog path is not described there. No CVE identifier has been
assigned for the issue documented in this advisory.

- Component: the PPP settings action of `/cgi-bin/index.cgi` (`func=setppp`, parameters
  `ping_target0` and `ping_period0`) in Advantech EKI-1224-CE firmware D1.06, backed by `edgserver`;
  the CGI is a 202,164-byte ELF, not stripped, and `edgserver` is a 270,808-byte stripped ELF,
  32-bit ARM EABI5 hard-float
- Sink: `popen(sprintf("ping %s", target), "r")` in the `edgserver` ping routine at `0x32b10`, which
  runs the command through `/bin/sh -c` and re-parses the target
- Source: the `ping_target%d` HTTP parameter, read by `ngUrlGetVar` and written to
  `ppp%dpingtarget` in `/var/other1/edg.conf` without an IP-address validation call
- Sanitization: none on this path; `savepppinfo` does not call `CheckIPValid`, and the daemon copies
  the stored value into the ping target field without further validation
- Execution identity: the shell is spawned by `edgserver`, which the research record identifies as
  the device's root boot daemon; the local dynamic proof ran under a regular local account and
  establishes the shell-reparse behaviour, not a root marker from device hardware
- Verification method and its boundary: firmware disassembly plus a sink-level replication of the
  exact `popen` command string through `/bin/sh -c` on a local POSIX shell; no live device was driven,
  full-device emulation was blocked, and the benign control was clean

## CVSS Score

- Score: 7.2 High (`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`) - an authenticated administrator
  who can reach the device's web interface can turn the PPP ping setting into arbitrary command
  execution with the authority of the `edgserver` daemon
- Attack Vector: Network - the sink is reached through an HTTP POST to the management interface;
  the vector describes the network-reachable management plane and does not assert that an unmodified
  device is exposed to the internet
- Attack Complexity: Low - one well-formed authenticated POST is the entire detonation; there is no
  race, no memory-corruption groom and no multi-step state machine
- Privileges Required: High - the action is behind the device's administrator session, the boa
  authentication rule covers the whole web root and fails closed, and the record documents no
  lower-privileged account class for this interface. This is why the privilege metric is `PR:H`
- User Interaction: None - the credential holder drives the request directly; no victim action is
  needed
- Scope: Unchanged - the command runs inside the device under the authority of the component whose
  interface was abused; no beyond-device security authority is claimed
- Impact C/I/A: all High - the device's configuration store and its stored credentials become
  readable and writable, the control and data plane can be reconfigured, and service availability is
  under the attacker's control
- Arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119; Exploitability
  = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; sum = 7.107827, rounded up to 7.2
- CWE: CWE-78 (Improper Neutralization of Special Elements used in an OS Command)

Rejected reading - Score: 8.8 High (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`). This is the
figure the research ledger recorded for this chain. It is the arithmetic of a Low-privilege reading:
ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119; Exploitability = 8.22 x 0.85
x 0.77 x 0.62 x 0.85 = 2.835255; sum = 8.708373, rounded up to 8.8. The reading is rejected because
the documented access path requires an administrator session on the device web interface; no
lower-privileged authenticated role reaching this action is documented, so `PR:L` is not supported by
the evidence. It is reported here only so that 8.8 is not quoted as the published rating.

## Affected Products

- Advantech EKI-1224-CE serial device server and industrial Modbus/TCP gateway, firmware D1.06:
  affected components are the `/cgi-bin/index.cgi` PPP settings handler and the `edgserver` daemon's
  PPP ping-watchdog and ping routine. The web server is `boa/0.93.15`; the analyzed `edgserver` is a
  270,808-byte stripped ELF and the analyzed `index.cgi` is a 202,164-byte ELF
- Verification boundary: firmware-level disassembly established the handler, the parameter read, the
  configuration write, the config-to-structure copy, the watchdog gate and the sink. Dynamic evidence
  comes from a sink-level replication on a local POSIX `/bin/sh`, not from device hardware. Full-device
  HTTP emulation was blocked by the AM335x hard-float/UBIFS/private-driver combination and by the
  absence of `qemu-arm-static` in the available cloud environment. The root execution identity is
  attributed from the record's characterization of `edgserver` as the root boot daemon
- Not claimed: other EKI-1224-CE firmware versions, other EKI-1200 models or any additional product
  were not analyzed for this path; hardware versions other than the analyzed D1.06 image are not
  claimed by inference; no persistence across factory reset or reflash is claimed
- Public-record position: no CVE identifier has been assigned for this finding. The record notes that
  CVE-2023-2573 and CVE-2023-2574 cover only EKI-1521, EKI-1522 and EKI-1524 and only NTP and password
  handling, and that the EKI-1224 is not in that advisory's affected list

## Impact

- Authenticated root command execution on an industrial network gateway: an administrator session,
  which is already a high-value credential, is converted into a device shell with the authority of the
  `edgserver` daemon. On this product class that is not a minor escalation; it is the difference
  between operating a settings page and controlling the appliance
- Full control of the gateway. The EKI-1224-CE is a Modbus/TCP gateway; the record states that root
  on this device permits tampering with the Modbus/TCP serial stream and lateral movement into the
  connected OT network, and root command execution also puts the device's configuration within the
  attacker's authority
- Exposure of device-held secrets within the readable filesystem, including the administrative
  credential store used by the web interface
- Availability impact at will: services, configuration and filesystem state are all within the
  attacker's authority once the shell is available
- Reachability population: anyone holding the administrator credential on any network position that
  can reach the web interface, plus any party who has obtained that credential by another route. The
  chain does not create a default-credential bypass; it converts an existing administrator session
  into a shell, and the record separately notes the default `admin/admin` weakness as its own finding
- The attack is a normal-looking PPP settings request. Nothing in the request shape requires exotic
  syntax beyond a shell metacharacter inside a field the administrator is already entitled to edit,
  which makes the activity compatible with ordinary management traffic

## Mitigation / Fix Recommendations

1. Validate the ping target as an IP address before it is stored. The record's recommended form is
   `inet_aton`/`inet_pton` at the sink, and the CGI should additionally apply an allowlist of address
   characters before `IniParserSetValue`; the existing `CheckIPValid` routine at `0x36360` is the
   obvious candidate to reuse from `savepppinfo`
2. Remove the shell from the ping path: replace `popen` at `0x32b10` with an `execve`-family call and
   an explicit argument array, so the target is passed as an argv element and never re-parsed by a
   shell. The format-string construction with `sprintf("ping %s", target)` should disappear with it
3. Bound the ping invocation. The record notes that the sink has no packet count, so a bare `ping`
   runs indefinitely and an injected `;` command waits for ping to exit. The record also recommends
   a fixed `-c` count in the daemon to avoid a permanently blocking ping. That is a robustness
   measure; it is not a substitute for validation or for removing the shell
4. Apply the same validation to the daemon's config reader: rejecting malformed `ppp%dpingtarget`
   values at `0x38b8c` would protect against already-written or otherwise modified configuration
   files, not only against the HTTP path that writes them
5. Account for the dead sink in the CGI. The record identifies `CheckAliveWithPing` at `0x364a8`
   (with its own `popen("ping %s")` at `0x3ab2c`) as dead code with no callers; it should be removed
   rather than revived in a future build, because it would carry the same class of defect
6. Operationally, treat the administrator credential as the boundary it is: change the shipped
   default credential (a separate CWE-798 finding), keep the management interface on a restricted
   network, and do not expose it to untrusted segments. These measures limit who can reach the
   authenticated chain; they do not fix the injection and must not be described as a patch

## References

- https://0day-rubbish.com/blog/ping-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---

Written by the 0day Rubbish Research Team.
