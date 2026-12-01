# NETGEAR R7000 (Nighthawk AC1900) V1.0.12.216_10.2.122 - ReadyShare SMB User Setup Username Single-Quote Breakout Command Injection

Advisory: https://0day-rubbish.com/blog/readyshare-smbpass-user-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

The NETGEAR R7000 (Nighthawk AC1900) is a consumer router built on the Broadcom BCM4709 platform. Its
whole administrative web plane is one self-built server: `/usr/sbin/httpd`, a 1.83 MB stripped ARM EABI5
binary linked against uClibc, recorded by this research with a digest beginning 8a4de27f. The firmware
analyzed here is V1.0.12.216_10.2.122, distributed as a NETGEAR CHK container; extraction yields a single
SquashFS v4.0 xz image at offset 0x21E5E6 and a root filesystem of 1868 inodes, which is small enough that
the entire web plane could be classified rather than sampled. Among the pages that binary serves is the
ReadyShare USB account form at `/User_setup.htm`. It is not a CGI script in the firmware's CGI directory;
it is a form handler owned by the httpd process itself, and that placement is what makes the finding what
it is, because the firmware's CGI metacharacter filter never sees this request.

The form accepts the usual field set for adding a share account (`username`, `passwd`, `repasswd`, `mail`,
plus a `type` and a `mode`). The handler writes the requested account name into non-volatile configuration
under the indexed key `user_setup_user0` with no sanitization step of any kind. Nothing in the write path
inspects the value. Much later, when the ReadyShare feature synchronizes its account database, a helper
function - recovered in this research at fcn.000993fc - reads that key back with
`acosNvramConfig_get("user_setup_user%d")` and formats it into an 0x200-byte stack buffer with the template
`/usr/local/samba/smb_pass '%s' %s`, where the first substitution is the account name and the second is a
password digest. The completed string is passed to `system()`, so it is executed by `/bin/sh -c`; the
service binary the template names, `/usr/local/samba/smb_pass`, is not even present in the extracted root
filesystem, which turns out not to matter at all.

The single quotes in that template are the defense that fails. They neutralize the obvious characters: a
semicolon inside them is a literal byte, not a statement separator, and the same is true of the backtick,
the pipe and the ampersand. But a single quote is not a security boundary when the attacker's value is the
thing being quoted. A name of the shape `x';CMD;'` closes the quote after `x`, places `CMD` in the unquoted
middle of the command line, and reopens a quote at the end. The shell's parse of the resulting line is
`smb_pass 'x'` as the first statement, `CMD` as the second, and `'' HASH` as the third, and the middle one
runs. The command body needs no quoting tricks, no encoding and no second stage: it only needs to avoid the
single quote, which the `;` delimiters on either side already make comfortable.

The landing identity is device root. The image's `boa.conf` records `User root`, so the httpd process and
every `system()` child it creates run with full device-root authority, and the injected command inherits
that authority without any privilege escalation step. The function does contain a metacharacter escape loop
of its own, and it would in fact have neutralized this breakout, because 0x27 is one of the twenty bytes it
escapes. It does not protect this path: the loop runs at the top of the function over `http_passwd` only,
and its escaped result is written into a different buffer that is used solely for the `/etc/passwd` line the
function emits. The `user_setup_user%d` value is read after the loop and reaches the format string raw.

- Component: `/usr/sbin/httpd` on firmware V1.0.12.216_10.2.122 for the NETGEAR R7000 (Nighthawk AC1900),
  Broadcom BCM4709, 32-bit ARM EABI5, uClibc, stripped, 1.83 MB, recorded digest beginning 8a4de27f; the
  vulnerable path is the ReadyShare SMB account synchronization function fcn.000993fc
- Sink: `system()` on the command line built by `snprintf(buf, 0x200, "/usr/local/samba/smb_pass '%s' %s", username, pwdhash)`,
  with the format string in the image at file offset 0x10a600 / virtual address 0x112600, the load site at
  0x99674 and the `system()` call at 0x996f4 (the research record's own affected-product table labels the
  formatting call site 0x996ec)
- Source: the `username` field of an HTTP POST to `/User_setup.htm`, stored raw into the nvram key
  `user_setup_user0` and read back on the ReadyShare path
- Sanitization: none on the account name. The CGI filter at fcn.00041a24 rejects `;`, the backtick, `$` and
  `..` but applies only to scripts dispatched from `/www/cgi-bin/`, not to the in-process `User_setup.htm`
  form handler; the function-local escape loop covers `http_passwd` only
- Authentication class: Authenticated (Target B) - an administrator session on the router's ReadyShare
  configuration page, presented as HTTP Basic Auth
- Recorded evidence: sink-level replication of the exact format string, which produced a marker containing
  `uid=0(root) gid=0(root) groups=0(root)` from the payload `x';id>/tmp/r7000_vuln_marker;'` and produced
  no marker from the benign account name `normaluser`
- Identity: CWE-78; the research record names no CVE identifier, and no identifier has been assigned

## CVSS Score

- Score: 7.2 High (`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`)
- Attack Vector: Network - the vulnerable component is the router's HTTP management service, and the whole
  attack is one well-formed POST to `/User_setup.htm` over that service. The record contains no measurement
  of wide-area exposure of this plane and none is claimed here; the vector records that the component is
  reached over a network stack, not that the device's management page is reachable from the internet
- Attack Complexity: Low - the request is ordinary, the payload is a single short string, and the recorded
  replication shows the injection resolving on the shell's first parse with no race, no timing window, no
  memory groom and no second request
- Privileges Required: High - the ReadyShare account form sits behind the router's administrator
  authentication, presented as HTTP Basic Auth with the administrator credential; the record names no
  lower-privileged web account tier that reaches this page, and the exploit client in the record
  authenticates as `admin` with the administrator password. The privilege is also not transferable
  downwards: an unauthenticated request to the form is not part of any recorded vector
- User Interaction: None - the credential holder drives the request directly and no second party is involved
- Scope: Unchanged - the injected command runs on the router, inside the authority of the component whose
  interface was abused; no crossing into another security authority is claimed
- Confidentiality, Integrity, Availability: all High - command execution as the root-configured httpd
  yields the device's configuration store (including the credentials the firmware keeps for its own use),
  arbitrary modification of that state, and complete control of service availability
- Published arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; sum 7.107827, rounded up to 7.2
- CWE: CWE-78

A rejected reading puts the same impact profile behind Low privileges:
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 High, computed as ISS 0.914816, Impact
6.42 x 0.914816 = 5.873119, Exploitability 8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255, sum 8.708374,
rounded up to 8.8. It is rejected because the only principal the evidence supports for this page is the
device administrator: the account form is reached through the administrator's HTTP authentication, and no
secondary account class with access to it appears anywhere in the research record. Reaching for
Low privileges would require inventing a principal that the firmware has not been shown to have.

## Affected Products

- NETGEAR R7000 (Nighthawk AC1900) router, firmware V1.0.12.216_10.2.122, Broadcom BCM4709, 32-bit ARM
  EABI5, uClibc, stripped image: the version analyzed end to end at binary level in this research. Affected
  component: `/usr/sbin/httpd` (1.83 MB, recorded digest beginning 8a4de27f), ReadyShare SMB account
  synchronization function fcn.000993fc, format string at virtual address 0x112600
- NETGEAR R8000, firmware V1.0.5.88, same BCM4709 ARM platform, recorded handler digest beginning
  dadda6df: a same-root-cause merge, not a build identity. Its handler function is a different function in
  a different binary at a different address (the recorded sink is `system()` at 0xa7e6c, with the
  formatting call site at 0xa7e64), but all five elements that constitute this vulnerability are identical:
  the same `sprintf`-then-`system` pattern, the same POST-to-`user_setup_user%d` source, the byte-identical
  format string `/usr/local/samba/smb_pass '%s' %s`, the same absence of sanitization on the account name,
  and the same administrator-authenticated httpd model. The record's R8000 replication produced a marker
  containing `uid=0(root) gid=0(root) groups=0(root)` from the payload `x';id>/tmp/r8000_vuln_marker;'`
  with a clean control
- Deliberately not merged: the NETGEAR R6700. Its ReadyShare format string is `smb_pass %s %s`, without the
  quoting, which is a different breakout technique entirely - a bare `;` inside an unquoted argument rather
  than a single-quote escape - and its httpd is a different binary (recorded digest beginning 2284ada0,
  1.84 MB versus 1.83 MB here). That is a separate finding, not a variant of this one
- Not claimed: other NETGEAR models were not audited for this format string, other hardware revisions of
  the R7000 were not analyzed, and no inference is drawn from the R7000 to any model not listed above
- Verification method and its boundary: firmware-level analysis established the string, its cross-reference,
  the function, the format call, the `system()` call, the escape loop and the form handler; the dynamic
  evidence is a sink-level replication - a native-compiled C program on an isolated cloud-hosted server
  reproducing the exact format string and the exact payload - in which the injected vector created a marker
  containing `uid=0(root) gid=0(root) groups=0(root)` and the benign control created none. No physical
  router was driven: no live HTTP request was fired at device hardware during verification, so the request
  path, the form handler, the nvram storage step and the ReadyShare read are established at binary level
  while the injection behaviour at the sink is established by the replication. The device-side landing
  identity is read from the firmware image's `boa.conf` (`User root`), which the replication harness
  mirrored by design
- Privilege ceiling: arbitrary command execution as the httpd identity, which the firmware image's
  `boa.conf` sets to root; the marker above is the measured proof of that identity inside the replication.
  Not reached and not claimed: escape from the router to attached hosts, persistence across factory reset
  or reflash, and any memory-corruption primitive

## Impact

- Conversion of a settings page into an operating-system shell: the ReadyShare account form is meant to
  create a share account, and instead it becomes an arbitrary-command channel running as the root-configured
  httpd. The attacker obtains everything the device itself can do, which is a materially larger authority
  than the administrator's legitimate management surface
- Disclosure of every secret the device holds within its readable filesystem scope at root authority: the
  configuration store, the administrator credential material the firmware keeps for its own use, and any
  account data staged by the ReadyShare subsystem
- Integrity control over the device's state: accounts, startup behaviour within the writable filesystem,
  service configuration, and the routing and naming semantics the LAN depends on
- Availability control at will, from coarse (process and service control from the shell) to surgical
  (removal or corruption of files the share subsystem depends on)
- A network-position consequence: root on the router places the attacker at the chokepoint of every client
  the device serves, which is a change in kind from "administrator of a web page"
- Latent detonation: the injection is stored in nvram at the moment of the POST and fires later, when the
  ReadyShare path reads the key back. The write and the execution are separated in time, so inspecting the
  request that carried the payload does not by itself show that a command ran
- Sibling exposure: the identical format string and the identical parameter flow exist on the R8000 build,
  so a fix scoped to the R7000 alone leaves a directly equivalent target in the same product family

## Mitigation / Fix Recommendations

1. Remove the shell from this path entirely. The ReadyShare synchronization step needs to invoke the
   samba account helper with a controlled argument vector - `execve()`-family calls with an array, or the
   platform's own exec helper - so that no shell parser ever sees the account name. This closes the class
   on this surface instead of enumerating metacharacters
2. Validate the account name by allowlist, not by blocklist: accept `[A-Za-z0-9][A-Za-z0-9._-]*` under a
   fixed length cap and reject everything else at the form handler, before the value is stored in nvram.
   Validation at the storage step matters here because the sink is reached long after the request
3. Stop treating single quotes as quoting. If a shell must stay in the path for one release cycle, pass the
   account name as a positional argument to the helper (`sh -c 'helper "$1" "$2"' - "$user" "$hash"`)
   rather than interpolating it into the command text, and add a handler-level assertion that the compiled
   command string contains no single quote, semicolon, backtick or dollar sign
4. Apply the existing escape loop to the right variable. The function already escapes twenty metacharacters,
   including 0x27 and 0x3b, but only for `http_passwd`; extending that treatment (or, better, the
   allowlist above) to `user_setup_user%d` would have blocked this specific breakout
5. Drop the web stack's privilege. `boa.conf` currently runs the httpd as root. A dedicated unprivileged
   identity for the web plane and for the samba helper would not fix the injection, but it caps what any
   web-plane defect of this class can reach
6. Audit the sibling build with the same patch set, and add a regression test at the handler level: submit
   an account name of the form `x';id;'` and assert that the request is rejected or that no synthetic
   shell-out occurs, then run the same test against the R8000 build and against the R6700's unquoted
   format string, which needs its own breakout test
7. Until a patched firmware exists: keep the management plane off any wide-area interface, restrict which
   stations may reach it, disable the ReadyShare USB account feature where it is not in use, and treat an
   unexpected `user_setup_user` value in the device configuration as a compromise indicator rather than as
   a malformed entry

## References

- https://0day-rubbish.com/blog/readyshare-smbpass-user-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---
Written by the 0day Rubbish Research Team.
