# Lantronix SLB branch office manager image.bin-5.5e - CIFS/NFS passwd1 Command Injection into smbpasswd Executed as Root by xwsd

Advisory: https://0day-rubbish.com/blog/smbpasswd-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

Lantronix is a United States vendor of out-of-band management equipment, and the SLB branch office
manager is a serial console server: an appliance whose job is to put the console ports of servers,
switches and routers on the network so that an operator can reach them when their normal management
paths are down. Its firmware image `image.bin-5.5e` is a 128 MB DOS/MBR disk image carrying three ext2
partitions; the root filesystem in partition 1 (mounted from offset 0x4000) holds a Linux 2.4.3 MIPS
userland, and the administrative web plane is `/bin/xwsd` - the vendor's own "x15" web server daemon, a
916 KB stripped MIPS32 little-endian ELF that terminates HTTPS and dispatches every page through the
x15 framework. The pages a logged-in operator sees include the CIFS/NFS file-sharing settings page,
whose form post is handled by `xwsNFSCIFSSubmit` at 0x4701bc.

That handler reads the `passwd1` form field out of the POST body, checks only that the value is not
empty, and formats a command line with the string constant recorded at 0x4c3390 - `%s/smbpasswd %s %s
> /dev/null 2>&1` - substituting `/bin`, the fixed share account name `cifsuser`, and the operator's
`passwd1` value unmodified. The finished line is handed to `system()`, which is `/bin/sh -c`. A
`passwd1` value of `foo;id>/tmp/marker;#` therefore produces
`/bin/smbpasswd cifsuser foo;id>/tmp/marker;# > /dev/null 2>&1`: the semicolon ends the `smbpasswd`
word, `id` runs, and the trailing `#` comments out the redirection the firmware appended. There is no
character filter anywhere between the form parser and the shell, so the classic breakouts all work -
semicolon, pipe, backtick, and the `$(` form - with no encoding tricks required.

The handler sits behind the console server's session gate. The request dispatcher (`fcn.00415ce8`)
serves exactly four pages without authentication - `index.htm`, `Default.htm`, `auth.htm` and
`login.htm` - and routes every other page through `webAuthUser()` at 0x4a8334, which forks
`/bin/auth_user` and authenticates through PAM; a failed check redirects to the login page. None of the
four public pages contains a submit handler, and every `*Submit` handler in the image requires a
session. The finding is therefore authenticated: an administrator session is the price of admission,
which is what the CVSS privilege metric records as High. It is not a default-credential finding, it is
not narrowed by changing the administrator password, and it contains no authentication bypass, no
session forgery and no transport-layer defect.

What the injection purchases is command execution as the identity the web daemon runs under, and the
research record states that `xwsd` runs as root on the device. That is the difference between the
product's intended administrative surface - a finite set of settings pages - and the operating system
underneath it. On a console server that difference is unusually large: root on the appliance reaches
its configuration store and account database, and it places the attacker on the management path of
every device whose console the appliance fronts.

Verification is split in two halves and this advisory keeps them apart. The static half is firmware
disassembly: the sink function, the format string and its three substitution arguments, the GOT entry
used for `system()`, and the authentication dispatch were all recovered from the extracted
`/bin/xwsd`. An adversarial pass along eight angles - whether `passwd1` is genuinely request-controlled,
whether any sanitization exists, whether the callee is really `system()`, whether an unauthenticated
route exists, whether truncation defeats the payload, whether the absence of `smbpasswd` on the host
neutralizes it, whether the value is hashed, and whether a debug flag gates execution - failed to refute
the chain on any of the eight, and an independent re-analysis of the same function reached the same
conclusion. The dynamic half is a local faithful replication of the sink semantics under a native
`/bin/sh -c` on the analysis machine: the injecting value created its marker file, and two benign
control values created none. No physical SLB was driven, and the emulated-rootfs layer that was planned
to demonstrate a root-context marker did not run, so the root identity rests on the record's
product-level statement about `xwsd` rather than on an observed `uid=0` marker.

- Component: the CIFS/NFS settings post handler `xwsNFSCIFSSubmit` at 0x4701bc in `/bin/xwsd`
  (916,588-byte stripped MIPS32 MIPS-I little-endian ELF, dynamically linked), reached at `/nfs.htm`
  in firmware `image.bin-5.5e` on the Lantronix SLB branch office manager
- Sink: one `system()` call constructed as `snprintf(buf, 200, "%s/smbpasswd %s %s > /dev/null 2>&1",
  "/bin", "cifsuser", passwd1)` and executed through `/bin/sh -c`, so the value is parsed a second time
  by a shell
- Source: the `passwd1` POST form field, read with the framework accessor at 0x1000d7c8 (the same
  accessor the image uses for every form variable), not from flash, configuration or any server-side
  store
- Sanitization: none. The only test between the parser and the shell is a non-empty check; the syslog
  calls in between are logging gated on a verbosity flag, not validation. The buffer is 200 bytes and
  the value is copied in verbatim
- Authentication class: Authenticated - an administrator session on the console server's
  web interface. The finding consumes that session rather than defeating it
- Identifier: no identifier assigned - the research record names no CVE for this chain and none is
  claimed here

## CVSS Score

`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H = 7.2 (High)`

- Attack Vector: Network - the console server's administrative plane is a network service that
  terminates HTTPS on the appliance itself; the attacker reaches it over the network rather than by
  local access to the hardware
- Attack Complexity: Low - one authenticated form post is the entire detonation. There is no race, no
  heap groom, no multi-stage state machine and no per-target guesswork; the injected text is a literal
  substring of a field the interface invites the operator to fill in
- Privileges Required: High - the handler is behind `webAuthUser()` and its PAM check, and the image
  contains no lower-privilege web account class that reaches a `*Submit` handler. The attacker must
  already hold the administrator session the page was built for
- User Interaction: None - the credential holder drives the request directly; no victim has to click,
  open, or visit anything
- Scope: Unchanged - the command runs inside the appliance, within the authority of the component whose
  interface was abused; no crossing into another security authority is claimed
- Confidentiality, Integrity, Availability: all High - command execution as the root-run web daemon
  yields the full configuration and account material on the device, arbitrary modification of it, and
  total control of service availability
- CWE: CWE-78, improper neutralization of special elements used in an OS command
- Published arithmetic: ISS = 1 - (1-0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; sum 7.107827, rounded up to 7.2

A separate paragraph is owed to the score the research record carries. That record states 8.8 for this
chain beside the vector `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`, and 8.8 is not what that vector
computes: with Scope Unchanged and Privileges Required High, the base score is 7.2, as the arithmetic
above shows. The figure 8.8 belongs to the Low-privilege reading of the identical impact profile,
`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 (Impact 5.873119; Exploitability 8.22 x 0.85 x
0.77 x 0.62 x 0.85 = 2.835255; sum 8.708374, rounded up). That reading is rejected here: the record
establishes no web account below administrator that can reach a submit handler, and the entire
authentication analysis behind this advisory says the opposite - the administrator session is the only
key that opens the page. 8.8 is therefore reported as a rejected reading, never as the headline, and
the published score is 7.2.

## Affected Products

- Lantronix SLB branch office manager, firmware `image.bin-5.5e` - the image analyzed end to end at
  binary level in this research, and the only version claimed. Affected component: `/bin/xwsd`, the
  x15 web server daemon (916,588 bytes, stripped, MIPS32 MIPS-I little-endian), handler
  `xwsNFSCIFSSubmit` at 0x4701bc, reached through the CIFS/NFS settings page
- The exposure requires an administrator session on the web interface plus network reachability of the
  HTTPS listener. Where those two conditions hold, every described behaviour follows from the
  disassembly and the sink replication
- Not claimed: other SLB firmware revisions, other Lantronix console-server model lines, and other
  Lantronix products whose vulnerable handlers live in a different binary on a different framework
  (`ltrx_evo` / `ltrx_as`) and inject into different commands. Those were examined as siblings for
  independence, not merged into this finding, because the binary, the framework, the sink function and
  the sink command all differ
- Verification method and its boundary: firmware-level disassembly established the handler, the format
  string, the `system()` call and the authentication dispatch; dynamic evidence comes from a local
  faithful replication of the sink semantics - the exact `system()` command string executed under a
  native `/bin/sh -c` - in which the injecting value created a marker and two benign controls created
  none. No physical appliance was driven during verification and no HTTP request was fired at device
  hardware, so the request path, the session gate and the parameter extraction are disassembly-level
  claims while the injection behaviour is a replication result. The root identity of the executing
  daemon is the research record's statement about the firmware, not a marker observed as root
- Privilege ceiling: command execution as the identity `xwsd` runs under, which the record states is
  root on the device. Not reached and not claimed: escape from the appliance into the serial-attached
  devices it manages, persistence across a firmware reflash, and any memory-corruption primitive

## Impact

- Full operating-system compromise of an out-of-band management appliance by a user who was entitled
  to change file-sharing settings and nothing more: the settings form becomes an arbitrary command
  channel as the root-run web daemon
- Exposure of the credentials the appliance holds to do its job - local accounts, the configuration
  store, and whatever secrets the firmware keeps for reaching the equipment it manages - which turns an
  administrator-level web credential into device root and then into material for lateral movement
- Because the SLB is a console server, root on it places the attacker on the management path of every
  device whose serial console it fronts: the appliance is the fallback access route for equipment whose
  primary management plane is down, and that fallback becomes attacker-controlled
- Persistence consistent with root command execution on an embedded Linux system - accounts, startup
  scripts, scheduled jobs - within the limits of the writable filesystem. What survives a firmware
  reflash or a factory reset was not tested and is not claimed
- Availability impact at will: service control from the shell, reconfiguration of the network
  interfaces the appliance serves, or removal of the console access an operator depends on precisely
  when everything else has failed
- Silent in product terms: one authenticated form post inside a legitimate settings action, with the
  command output discarded by the firmware's own redirection, so the only device-side trace is whatever
  the injected command itself leaves behind
- The defect requires no unusual deployment: any SLB whose web interface is reachable by an
  administrator is a candidate, regardless of password strength or password rotation policy

## Mitigation / Fix Recommendations

1. Stop building shell command lines from the form value. `smbpasswd` should be invoked through an
   argument-array `execve()`-family call with `passwd1` as a single element of the argument vector, so
   no shell parser ever sees the string. This removes the class rather than filtering its symptoms
2. If a shell must stay in the path for one release cycle, single-quote the value and escape embedded
   single quotes, and assert after construction that the compiled command contains no unquoted
   metacharacter; fail the request on assertion rather than logging it
3. Validate `passwd1` by allowlist, not by blocklist: an SMB share password has no legitimate need for
   `;`, `|`, `&`, `$`, backtick, quote characters, newline or whitespace, so a conservative character
   set plus a length cap costs the product nothing and closes the whole family of breakouts
4. Run the web daemon unprivileged. `xwsd` currently runs as root per the research record; a dedicated
   service identity with access only to the paths the CIFS/NFS feature needs would not fix the
   injection, but it would cap the blast radius of this and any future defect in the same daemon
5. Audit the rest of the enumerated shell surface in the same binary with the same question. The sweep
   behind this finding enumerated 24 functions and more than fifty `system()` call sites, and several
   of them interpolate request parameters into commands as well; an argument-array migration applied
   only to `smbpasswd` leaves the sibling constructions in place
6. Add a regression test at the handler level: submit `passwd1` values containing `;`, `|`, `$(`, a
   backtick and a newline, and assert that the handler either rejects them or invokes `smbpasswd`
   without a shell. Run it on every console-server model that shares the settings page, not only on the
   SLB
7. Until a patch ships, operators should treat the appliance's web administrator credential as the
   boundary it is, keep the management interface off untrusted networks, and prefer disabling the
   CIFS/NFS feature where it is not in use. Rotating the administrator password does not narrow this
   finding, so rotation is not a mitigation for it

## References

- https://0day-rubbish.com/blog/smbpasswd-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com
- https://cwe.mitre.org/data/definitions/78.html

---
Written by the 0day Rubbish Research Team.
