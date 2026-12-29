# BEWARD B102S IP camera FW v3.1.0.0.3.18 - Unauthenticated DDNS dnsdomain Command Injection to Root

Advisory: https://0day-rubbish.com/blog/unauth-dnsdomain-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

BEWARD's B102S is a compact network camera of the type described by its own web banner and
firmware as the "B series H.264 IP Server", built on the Hi3518 system-on-chip and running
firmware FW v3.1.0.0.3.18. Its administrative web plane is a GoAhead-based server, which the
device identifies as `IPCamera-Webs/2.5.0 PeerSec-OpenSSL/3.1.3-OPEN`, listening on TCP port
80. The web application registers a set of vendor-specific configuration actions under the
`/webs/` prefix, and the DDNS configuration action `POST /webs/netDDNSCfgEx` is one of them.
That action reads the HTTP form field `dnsdomain` and passes it, with no sanitisation, into a
shell command that the firmware constructs with `sprintf()` and executes with `system()`.

The construction is the firmware's own, reproduced from the shipped binary `ix3000` (the
on-device name `/usr/run`, 3,544,148 bytes, ARM `Version5 EABI`, `Tag_CPU_arch v5TE`, linked
against `/lib/ld-uClibc.so.0`): the format string is

```
ez-ipupdate -a 0.0.0.0 -h %s -S qdns -u %s:%s &
```

The `-h %s` slot receives `dnsdomain` without quotation. Because the surrounding command is
handed to `system()`, the shell parses the assembled string a second time; a value beginning
with a separator or a command-substitution form therefore ends the intended argument and runs
attacker-chosen text. The research record demonstrated three vector classes on the same
endpoint - semicolon, backtick and `$( )` - each of which produced a marker containing
`uid=0(admin) gid=0(admin) groups=0(admin)`. There is no shell, credential or session between
the HTTP request and that execution.

The authentication boundary is the central fact of this finding. The device's security handler
is demonstrably active: the record shows `GET /log0.asp` returning `401`, `GET /` redirecting to
`/login.asp`, and the sibling actions `netRTSPCfgEx` and `netWIFICfgEx` redirecting to
`/relogin.asp` when called without credentials. The DDNS action, however, answers an
unauthenticated `POST` with a redirect to `/netddns.asp`, the product's success redirect, and
the marker appears after that request. The research record's authentication class is therefore:
Unauthenticated: the `/webs/netDDNSCfgEx` handler processes the `dnsdomain` value without a
session. The default administrator login that the record also documents is not required and was
not used.

The privileged landing identity is also established by the record rather than assumed. The
firmware's `etc/init.d/rcS` starts `/usr/run` as root without a privilege drop, and the
`ix3000` binary itself is mode `4755` (setuid-root). During the recorded execution the
`ix3000` process reported `Uid: 0 0 0 0` in `/proc/<pid>/status`, and every marker carried
`uid=0`. The finding is thus root command execution, not merely execution with the marker's
file-system visibility.

- Component: the GoAhead action `netDDNSCfgEx`, reached by `POST /webs/netDDNSCfgEx` in the
  B102S web plane, with the `dnsdomain` form field taken from the device's
  `web/en/netddns.asp` form; the endpoint is not covered by the device's security handler
- Sink: `system("ez-ipupdate -a 0.0.0.0 -h %s -S qdns -u %s:%s &")`; the format string is
  present in `ix3000` at offset `0x27c147`, and the `-h` argument is unquoted
- Source: `dnsdomain` for the `-h` slot; the same format string also consumes `dnsregname` and
  `dnspassword` in its `-u %s:%s` slots, and the record treats those as the same root cause
  rather than as separate findings
- Sanitisation: none on the server side. The record's 15-class character survey found `;`,
  `|`, `&`, the backtick, `$( )`, `>`, space and `"` stored and reaching the command verbatim;
  a single quote truncated the value and a newline caused the whole field to be rejected by the
  form parser, neither of which is a designed defence
- Observed execution: `uid=0(admin) gid=0(admin) groups=0(admin)`, written into the persistent
  web root and retrievable over HTTP
- CWE: CWE-78; no CVE identifier is named by the source record: no identifier assigned
- Verification boundary: the target was the extracted firmware running under `qemu-arm-static`
  in a `chroot`, inside a private user, mount, network, IPC and PID namespace (`unshare -mnuip
  --fork --map-root-user`), not physical camera hardware. The product binary's md5
  `78a0e1cf87ea77b319dd0860033829f8` and mode `4755` were unchanged; no hex patch, routing
  change, authentication change or sink change was made, and the gate controls were re-run

The record's verification is explicit about its environment: the camera image was not driven on
a physical device. The `qemu` instance was supplied with the device nodes, a libc-free shim for
the absent `libcrypto.so.1.0.0`, a soft-float ARM `libgcc_s.so.1`, the vendor's own busybox
`v1.23.1` as `/bin/sh`, and an inert `reboot`; those were environment supplies, not product
modifications. The same record notes a failed path that was deliberately not counted: an
unauthenticated write of `ntpHost` through `sysTimeCfgEx` was consumed by an internal SNTP
client, produced no marker, and remained without any `system()` trace even after an empty
`/config/smallapp/ntp` helper was supplied. That negative is preserved here so the successful
DDNS path is not overstated into a claim that the NTP path was hardened.

## CVSS Score

`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8 (Critical)

- Attack Vector: Network. The only precondition the record establishes is that the device's
  TCP port 80 is reachable from the attacker; the trigger is an HTTP POST to the web plane.
- Attack Complexity: Low. A single form POST sets `provider=1` and `ckddns=1` and carries the
  payload in the same request; no race is required to trigger the sink, no credential must be
  obtained, and no multi-step state is needed.
- Privileges Required: None. The recorded requests carried no `Cookie` header, no
  `Authorization` header and no username/password; the unauthenticated POST returned the
  product redirect to `/netddns.asp`, and the injected marker was retrieved over HTTP.
  The default administrator login documented by the record is irrelevant to the path and was
  not used.
- User Interaction: None. The attacker drives the request directly.
- Scope: Unchanged. The command runs inside the camera, in the authority of the web process
  whose interface was abused.
- Confidentiality, Integrity, Availability: all High. The demonstrated capability is arbitrary
  command execution as `uid=0`, which covers the device's configuration material, its web root
  (confirmed by HTTP readback), its service state and its availability.
- Arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.87311872;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.887042775; base = Impact +
  Exploitability = 9.760161495, rounded up to 9.8. The vector's `S:U` branch is used because
  the command executes within the same device's security authority.
- A session-gated reading is not present in the source record. For completeness it is rejected
  here: a reading that required a low-privileged authenticated web account,
  `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 (High), has Exploitability
  8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.83525473, ISC 0.914816, Impact 5.87311872, base
  8.70837345, rounded up to 8.8. It is rejected because the recorded POST carried no credential
  and still produced the root marker, and because the record documents no non-administrator
  account tier on this interface.
- A second session-gated reading is likewise rejected: an administrator-only reading,
  `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2 (High), has Exploitability
  8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234707705, ISC 0.914816, Impact 5.87311872, base
  7.107826425, rounded up to 7.2. The default administrator credential is documented but
  unnecessary; the exploit record contains the unauthenticated evidence that rejects this
  reading.

## Affected Products

- BEWARD B102S IP Camera, firmware FW v3.1.0.0.3.18. The analyzed image is the full firmware
  whose archive md5 is `a0762b5678dfe07e9270a3aa697c4672`; its web banner identifies the device
  as `IPCamera-Webs/2.5.0 PeerSec-OpenSSL/3.1.3-OPEN`. The affected component is the DDNS action
  in `ix3000` (on-device `/usr/run`), md5 `78a0e1cf87ea77b319dd0860033829f8`, mode `4755`.
- The source record does not merge any other model or build into this finding. Only the
  B102S image named above is claimed; other BEWARD models and other firmware revisions were not
  analyzed in the record.
- The `dnsregname` and `dnspassword` fields share the same `sprintf()` format string with
  `dnsdomain` and are merged into the same root cause; the record does not count them as
  additional findings.
- Verification method and its boundary: the evidence is dynamic execution inside the
  qemu-user/chroot emulated instance described above. The record demonstrates the injection
  with a marker file written into the web root, retrieved over HTTP, and corroborated by
  `qemu` `-strace` showing the payload inside `/bin/sh -c` argv. It does not report a test
  against a physical camera, and it explicitly records the emulation environment and the
  untouched binary digest.
- Privilege ceiling: `uid=0` command execution. The record does not test persistence across a
  firmware reflash or factory reset, and no such persistence is claimed here.

## Impact

- Complete control of the camera at root authority: an unauthenticated network attacker who can
  reach TCP port 80 can execute arbitrary commands as `uid=0`, and can read the command output
  back over HTTP because the payload writes its output into the persistent web root (the record
  retrieved `uid=0(admin) gid=0(admin) groups=0(admin)` from `GET /<marker>.htm`).
- Exposure of the camera's configuration and credentials: a root command channel reaches the
  same files and configuration state the web process can read, including the configuration
  store under `/config/param/myparams` that the DDNS action writes.
- Integrity and availability control: a root attacker can alter device settings, replace web
  content, stop or restart services, and otherwise act with the full authority of the device.
  The record's own PoC writes only a marker, but the demonstrated primitive is arbitrary
  command execution as root.
- Repeated exploitation: the record notes that saving DDNS causes the product to run
  `sync && reboot`, so a single successful injection is followed by a device reboot; the
  record describes the device as repeatably exploitable, and the marker was written to a
  persistent location so it survives the reboot.
- The chain is remote and unauthenticated: no default password, no social engineering, no
  victim interaction and no man-in-the-middle position are required. The recorded request set
  `provider=1` and `ckddns=1` itself, so the DDNS feature does not have to be enabled in
  advance.
- Boundary of the impact claim: the record demonstrates root command execution, HTTP output
  retrieval and a reboot side effect. It does not claim code execution on a host attached to
  the camera, persistence after firmware reinstallation, or any memory-corruption primitive.

## Mitigation / Fix Recommendations

1. Replace the shell construction at the DDNS sink with an argument array and an `execv()`-family
   call. The current `system()` plus trailing `&` is the root cause; a process launch that never
   invokes `/bin/sh -c` removes the second parser entirely.
2. If the shell must remain short-term, validate `dnsdomain`, `dnsregname` and `dnspassword`
   against the hostname syntax they are meant to carry - for a domain name, `[A-Za-z0-9.-]`
   only, length at most 253, no consecutive dots - and quote the value with single quotes while
   escaping any literal single quote. The record's character survey shows the current path has
   no filter at all.
3. Bring every `/webs/*CfgEx` action under `websSecurityHandler`. The record shows that
   `netRTSPCfgEx` and `netWIFICfgEx` are protected while `netDDNSCfgEx`, `umanageCfgEx`,
   `sysTimeCfgEx`, `netLANCfgEx` and `netNASCfgEx` are not; the DDNS action is only one of
   several configuration actions that currently reach their handler without a session.
4. Remove the default-credential exposure and the unauthenticated administrative password
   change path (`POST /webs/umanageCfgEx` redirects to `/umanage.asp` in the record). Changing
   the administrator password does not mitigate this finding while the configuration actions
   remain reachable without a session.
5. Drop the web process's privilege: run the web server as a non-root user with only the
   capabilities it needs, and remove the setuid bit from `/usr/run`. The record shows the
   process is currently started as root by `etc/init.d/rcS` and that the binary is mode `4755`.
6. Retire or replace the external `ez-ipupdate` command with an in-process DDNS client. The
   command-string assembly is the injection surface; the missing-client error observed in the
   record (`/bin/sh: ez-ipupdate: not found`) does not stop the injected segment from running.
7. Until a fixed firmware is available, operators should not expose the camera's web
   administration port to untrusted networks, and should restrict TCP port 80 to trusted
   management hosts. The record's exploit requires only network reachability to that port and
   does not depend on any credential.
8. Add a regression test at the action level that submits payloads containing `;`, backtick and
   `$( )` in `dnsdomain` and asserts that the value is rejected before any command construction;
   the record's three successful marker runs provide the negative control shape to test against.

## References

- https://0day-rubbish.com/blog/unauth-dnsdomain-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---
Written by the 0day Rubbish Research Team.
