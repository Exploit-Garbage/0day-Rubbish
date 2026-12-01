# NETGEAR RAX50 (Nighthawk AX6) V1.0.18.146 - ReadyShare passwd-line injection to OpenVPN configuration hijack and root command execution

Advisory: https://0day-rubbish.com/blog/bftpd-passwd-line-injection-openvpn-conf-hijack-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

NETGEAR is a United States networking vendor whose Nighthawk line is among the most widely deployed consumer
router families. The RAX50 (Nighthawk AX6) is a WiFi 6 router built on a Broadcom BCM963178 platform with an
ARM Cortex-A9 and a Buildroot 2017.11-generation userland; firmware V1.0.18.146 is the build analyzed end to
end here, shipped as `RAX50-V1.0.18.146_2.0.102.chk`. The device exposes three surfaces that this finding
brings together: a management web plane whose ReadyShare account form writes the share password into NVRAM,
a ReadyShare file-sharing FTP service on port 21 whose daemon is the device's own unstripped bftpd, and an
OpenVPN supervision path inside the same web plane that starts `/bin/openvpn` as root against a configuration
file stored under `/tmp`.

Three independent defects sit in those three components. First, the account form's password field is stored
with no filtering at all: the username beside it is routed through the vendor's input validation helper
with a 31-character limit, the password passes nothing, and a reconstruction routine later formats the raw
value into an account line with
`snprintf(buf, 0x200, "%s:%s:0:0:%s:/:/bin/sh\n", user, RAW_PW, user)`. A password containing a colon and a
newline therefore injects a complete seven-field entry into `/etc/passwd` - which on this image is a symbolic
link into the ReadyShare private directory - and that entry is written with uid and gid `0`. Second, the FTP
daemon confines uploads to the `/shares/` subtree with a correct prefix check in `do_stor`, but its rename
handler applies the same prefix check to the *source* path only; the destination is passed to `rename()`
unchecked. A file uploaded into `/shares` can therefore be moved to any absolute path inside the FTP root,
which is `/tmp`. Third, the supervisor that starts OpenVPN does not regenerate the configuration it
executes: it checks for certificate material, creates the tunnel device, and then runs
`system("/bin/openvpn /tmp/server_tap.conf &")` at `0x17412a`. That file is inside the FTP root, so the
rename reaches it, and OpenVPN 2.4.6 honours `script-security 3` plus an `up` directive by running an
attacker-named script when the tunnel comes up.

The composite is device-root code execution. An administrator seeds a password value, logs into the FTP
service as the forged uid 0 account, uploads an up-hook script and an OpenVPN configuration, renames the
configuration over `/tmp/server_tap.conf`, and then performs the ordinary management action that starts the
VPN service. The product's own root-privileged supervisor executes the attacker's configuration, and the
configuration runs the attacker's script as root. Verification reproduced every step on a firmware-root
mirror of the analyzed image: the real bftpd accepted the forged account with `230 User logged in.`, the
upload prefix control rejected a write outside `/shares` with `550 Error: Access Denied.`, the rename
succeeded with `250 OK`, and the real ARM OpenVPN binary started by the recorded root command reached
`TUN/TAP device tun0 opened` and executed the uploaded hook, which recorded
`uid=0(RAX50C13) gid=0 groups=0` in a marker file. The control run - the same configuration with the `up`
directive removed - produced no marker.

- Component: the ReadyShare account setter (`user_setup_tmp_pwd`, httpd fcn `0x110188` into fcn `0xfdd90`,
  storing the raw value under the NVRAM key `user_setup_pwd%d`), the account rebuilder in the ReadyShare
  apply chain (httpd fcn `0x102e20`, format string at `0x1817a7`), the device's bftpd
  (`/usr/sbin/bftpd`, unstripped, with DWARF), and the OpenVPN supervisor inside the same httpd
  (launch block `0x976xx`-`0x9788x`)
- Sink: `system("/bin/openvpn /tmp/server_tap.conf &")` executed by httpd with root authority, whose child
  OpenVPN process reads the attacker-controlled configuration and runs the `up` command line as root
- Source: the `user_setup_tmp_pwd` form value, on a request that requires an administrator session
- Sanitization: none on the password field - neither at NVRAM insertion nor at account reconstruction; the
  FTP upload prefix check is real but is applied to the wrong side of the rename; the supervisor performs no
  provenance check on the configuration it executes
- The escape primitive: `command_rnto` at `0x16018` (recorded as `commands.c:1863`) validates the old path
  against `/shares/` and passes the new path to `rename()` unchecked, while `do_stor` at `0x15438`
  (recorded as `commands.c:721`) validates the path it writes
- Verification boundary: static analysis on the real firmware image plus dynamic reproduction on a
  firmware-root mirror running the device's own binaries under user-mode ARM emulation. No physical router
  was driven, no management request was sent to device hardware, and root was observed inside the mirror
  only. The exact request URI for the account form is build-dependent and is stated as such

## CVSS Score

- Score: 7.2 High (`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`)
- Attack Vector: Network - every step is a network protocol exchange against a listening service: the
  management-plane HTTP POST, the FTP session on port 21, and the management action that starts the VPN.
  No console access, physical proximity or local account is required. Which interfaces reach those services
  is a deployment decision this research did not measure, and the qualification is stated as a deployment
  fact rather than folded into the vector
- Attack Complexity: Low - the chain is a fixed sequence of documented FTP commands plus one account value
  and one administrative action. There is no race, no timing window, no memory-corruption groom, no
  brute force and no probabilistic element
- Privileges Required: High - the chain begins with an administrator session on the management plane, which
  the research record classes as Authenticated (Target B). The forged FTP account is not a lower tier that
  the attacker obtains: it is an entry in the account database the administrator maintains, and the rebuild
  routine writes every entry as `0:0`, so the accounts it mints are root-equivalent by construction. No
  secondary account class with reach to either surface is documented in the artifacts examined
- User Interaction: None - the credential holder drives every request directly, including the final
  administrative action; no victim has to click, open or approve anything
- Scope: Unchanged - the hook runs on the router itself, inside the authority of the component whose
  configuration was hijacked. No crossing into a beyond-device security authority is claimed
- Impact C/I/A: all High - root on the device yields the complete configuration store (including the VPN key
  material the supervisor itself checks), control of accounts, services and routing semantics, and
  availability impact at will
- Why Privileges Required is High: under CVSS 3.1 the metric describes the privileges held *before* the
  attack. Here that is the device administrator, the highest tier the product offers, and the surfaces the
  chain uses - the ReadyShare account form, the share apply path, the VPN service controls - are all
  administrator surfaces. The one credential the chain consumes besides the administrator's own is the FTP
  account it creates, and that account is created *by* the attack, so it cannot be counted as a
  precondition
- Published arithmetic: ISS = 1 - (1-0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; sum 7.107827, rounded up to 7.2

A rejected reading must be printed alongside the published one. The tempting overclaim is a
pre-authentication reading, which treats the FTP login as if it required no credential from the attacker:
`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8 Critical, with arithmetic ISS 0.914816, Impact
5.873119, Exploitability 8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.887043 and sum 9.760161 rounded up to 9.8.
That reading is rejected because it deletes the step that the record is most explicit about: the chain starts
from an administrator session, and the forged account exists only after the administrator's own form has
created it. Nothing in the record supports a principal without administrative authority reaching any of the
four surfaces.

A second rejected reading lowers the privilege tier instead of removing it:
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 High, whose arithmetic is ISS 0.914816, Impact
5.873119, Exploitability 8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255, sum 8.708374 rounded up to 8.8. It is
rejected for the same reason in a different form: a Low reading requires a web or FTP principal that exists
independently of the administrator and reaches these surfaces with less authority, and this product
documents no such principal. The FTP account is root-equivalent inside the chroot, so calling it Low would
misdescribe the identity as well as the precondition.

## Affected Products

- NETGEAR RAX50 (Nighthawk AX6) WiFi 6 router, firmware V1.0.18.146, Broadcom BCM963178 / ARM Cortex-A9,
  Buildroot 2017.11-generation userland, update container `RAX50-V1.0.18.146_2.0.102.chk`. Affected
  components: the ReadyShare account setter and account rebuilder in the management httpd, the device's
  bftpd as configured by the httpd template (root `ROOTDIR` of `/tmp`, upload prefix `/shares/`), and the
  OpenVPN supervisor in the same httpd. The analyzed bftpd build is recorded with digest
  `cb3ff53ef3dc05827e61a0a00572a478`
- Component-family context, not claimed by this advisory: NETGEAR RAX200 V1.0.11.148 and RAX75
  V1.0.11.148_1.0.82 carry bftpd builds whose rename handler is instruction-level comparable to the one
  described here (recorded digests `03b8a49698dfe167c3f8c68999e06d38` and
  `d06d18ccec9569c3c721ca838f5b2d39`), while their account-writer and OpenVPN-trigger halves come from
  independent code generations with their own OpenVPN builds. Those products are documented separately and
  are not asserted here to be vulnerable to the same chain; a reader should not treat this entry as covering
  them
- Not claimed: other NETGEAR models were not audited, hardware revisions of the RAX50 other than the analyzed
  image are not claimed by inference, and no statement is made about firmware versions other than
  V1.0.18.146
- Verification method and its boundary: firmware-level disassembly established the account writer, the
  rebuild template, the upload prefix check, the rename asymmetry and the OpenVPN launch sequence. Dynamic
  evidence comes from a firmware-root mirror - the analyzed rootfs with its own bftpd, OpenVPN 2.4.6 and
  busybox, executed under user-mode ARM emulation on an isolated cloud-hosted sandbox - in which the real
  daemon accepted the forged account, the real rename produced the hijacked configuration, and the real ARM
  OpenVPN binary started by the recorded root command executed the uploaded hook. No physical RAX50 was
  driven and no management request was fired at device hardware
- Privilege ceiling: root on the device, proven in the mirror by a marker whose identity line is
  `uid=0(RAX50C13) gid=0 groups=0`. Not reached and not claimed: escape from the router to attached hosts,
  persistence across a factory reset or reflash, and any memory-corruption primitive

## Impact

- Complete compromise of the router's operating system by an administrator who was never meant to obtain a
  shell: the device's own services become the delivery path, and the resulting identity is root
- Exposure of every secret the device holds for its own operation - the configuration store, the account
  database the rebuild routine writes, the VPN key material the supervisor itself checks for, and whatever
  wireless or provider credentials the firmware retains
- Full control of the data plane at the router's discretion: an attacker with root on a router occupies an
  interior network position and can redirect or observe the traffic of everything behind the device
  according to the platform's own capabilities
- Persistence consistent with root on an embedded Linux system, and specifically a configuration
  replacement that survives a service restart because the supervisor does not regenerate the file it
  executes; what survives a factory reset or reflash was not tested and is not claimed
- Availability impact at will, including stopping services, rewriting configuration, or installing a
  startup hook
- Silent in product terms: one ordinary account form submission, one ordinary FTP session and one ordinary
  management action, with no crash, no malformed request and no distinctive payload in the management plane
- Not mitigated by credential rotation: the defect is in the shape of the value the form accepts, so changing
  the administrator password does not close the path

## Mitigation / Fix Recommendations

1. Filter the password field with an allowlist at the point of entry, rejecting `:`, newline, carriage
   return and NUL explicitly, and apply the same policy to every field of the account form - including the
   username field that already passes a length check
2. Stop building account records by string concatenation: emit each field with `putpwent()` or a
   structure-aware field-by-field writer instead of formatting a raw stored value into the template at
   `0x1817a7`
3. Make the FTP rename honour the same `/shares/` confinement as the upload, checking the destination as well
   as the source in `command_rnto`; until a patch exists, disable the file-sharing service where it is not
   needed and keep port 21 off any untrusted interface
4. Stop minting root accounts for file sharing: use a dedicated unprivileged identifier instead of the
   hard-coded `0:0`, and keep configuration files consumed by root processes out of the chroot the FTP
   service uses
5. Move the OpenVPN configuration out of the writable FTP namespace, create it root-owned with restrictive
   permissions, and validate its provenance (owner, mode, and ideally a signature or generation counter)
   before the supervisor executes it; regenerate it from the configuration store on every start so a
   replaced file cannot survive a restart
6. Constrain the hook itself: pin it to a fixed root-owned path, or reduce `script-security` so that
   external programs cannot be named from the configuration, which removes the code-execution consequence
   even when the file is replaced
7. Treat the management plane and the file-sharing service as one security domain: they share `/tmp` on this
   firmware, and that sharing is what composes three medium defects into root
8. Until a patch exists, treat the router's administrator credential as the boundary it is, keep the
   management plane and the file-sharing service off wide-area interfaces, and monitor for account records
   and OpenVPN configurations that the management UI did not create

## References

- https://0day-rubbish.com/blog/bftpd-passwd-line-injection-openvpn-conf-hijack-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---
Written by the 0day Rubbish Research Team.
