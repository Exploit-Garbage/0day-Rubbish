# D-Link DAP-1350 A1 FW 1.14WWB01 - SQL Injection Login Bypass Chained to ping_test Command Injection Executing as Root

Advisory: https://0day-rubbish.com/blog/sqli-login-bypass-ping-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

The D-Link DAP-1350 is a 3G/WiFi pocket router that also operates as a range extender. Because the same
firmware serves as a router, as an access point and as an AP client, the image carries three UI shapes
(router, access point, AP-client) and three matching configuration databases. The build analyzed here is
hardware revision A1 running firmware 1.14WWB01: a Ralink RT3052 MIPS little-endian build on uClibc. Its
management plane is a lighttpd server with no privilege drop in front of a single CGI binary,
`/usr/bin/my_cgi.cgi` - a 157KB ELF that ships fully symbolized. That last property shaped the whole audit:
because the symbol table survived, the request parser, the session check, the login handler and every
command construction in this advisory were read from named functions rather than inferred from stripped
code.

The chain is two HTTP POSTs, and the first one is the authentication boundary itself. `do_login()` at
0x40d5f8 base64-decodes the `user_name` and `user_pwd` fields into 30-byte stack buffers and then
`sprintf()`s both of them, unescaped, into one `select ... from user where user_name='%s' and
user_pwd='%s'` statement executed through `exec_sql()`. A user name of `admin'-- ` - nine characters
including the trailing space, comfortably inside the 30-byte budget - closes the quote and comments out the
remainder of the statement, so the comparison the device intended to perform never happens. On "success"
the handler calls `add_login_user()`, which INSERTs a row into the `login_info` session table keyed to the
requesting address: the attacker now holds a session that was never authenticated. The CAPTCHA that might
have interrupted the login is gated on a `graph_auth` row that the factory database sets to '0', meaning
disabled.

The second POST is `request=ping_test` with an `ip_addr` field. With a session row present for the
attacker's address, the session gate passes, `main()`'s strcmp dispatch chain selects `ping_test_ap()` at
0x41ab24 when the device reports access-point mode and `ping_test()` at 0x41a810 otherwise, and both
handlers commit the same defect: a `sprintf()` of `ping -c 1 %s > /tmp/ping_result.log` with the raw
`ip_addr` value into an 80-byte stack buffer, followed by `system()`. The value slot it reads is 601 bytes
wide. `system()` executes through `/bin/sh -c`, so a semicolon, a backtick pair or a `$( )` container ends
the ping argument list and starts a second command inside the CGI process. The only processing the field
receives is `replace_special_char()` at 0x404d58, a pure URL decoder whose `%XX` table happens to cover
every shell metacharacter, so both raw and percent-encoded payloads reach the shell. The injected output is
not even blind: `system()` inherits the CGI's stdout, so the command's output arrives in the HTTP response
body next to the real ping statistics.

Two properties make this one unauthenticated chain rather than two unrelated issues. The login bypass is
pre-authentication by definition, because it is the login, and the ping handler's session gate is satisfied
by exactly the row the bypass creates. The record's dynamic run starts from an emptied `login_info` table -
the factory-untouched state - and ends with that table holding one row for the attacker's address together
with a root-context marker file created by the injected command on the target.

- Component: the management CGI `/usr/bin/my_cgi.cgi` of DAP-1350 firmware 1.14WWB01 on Ralink RT3052
  (MIPS little-endian, uClibc), reached through lighttpd's `cgi.assign ".cgi"` rule and its alias entries
  for `/HNAP1/`, `/router_info.xml`, `/post_login.xml` and `/version.txt`; login handler `do_login()` at
  0x40d5f8, ping handlers `ping_test_ap()` at 0x41ab24 and `ping_test()` at 0x41a810
- Sink: `sprintf()` into an 80-byte stack buffer followed by `system()` - `ping -c 1 <ip_addr> >
  /tmp/ping_result.log` - with `<ip_addr>` interpolated raw and unquoted; the router-mode sibling adds a
  second execution through `popen("ping -c 1 %s |grep ttl")`, so the same value is executed twice
- Source: the second form field of the POST body (`entries[1].value`, field name arbitrary), copied by
  `get_input_entries()` at 0x404f28 into a 601-byte value slot with no length or content validation
- Sanitization: none on the server side. `replace_special_char()` is a `%XX` URL decoder, and the only
  character filter anywhere in the product is a client-side JavaScript check that blocks `#`, `(` and `)`
  in the browser before the form is submitted
- Entry step: the login SQL injection belongs to an already-public class (CVE-2014-3872, DAP-1350 RevA
  login-page SQL injection for firmware up to 1.14, a range this build falls inside). The ping
  command-injection sink and the pre-authentication parser overflow recorded alongside it are the new
  material. No identifier has been assigned to either
- Verification boundary: the device's own binaries running as a full stack under qemu-mipsel 10.0.13
  user-mode inside `unshare -n` plus chroot - lighttpd with mod_alias and mod_cgi, the firmware's
  `/usr/bin/my_cgi.cgi`, the sqlite session and configuration tables, and busybox `sh` and `ping`. No
  physical DAP-1350 was driven during verification; the request path, the parser and the handler logic are
  established from the symbolized firmware binary, and execution is demonstrated in that emulated stack

## CVSS Score

Score: 9.8 Critical - `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

- Attack Vector: Network - the entry point is an HTTP POST to the management CGI, an IP-addressed service;
  nothing in the chain needs physical access, and no step depends on being on a particular link
- Attack Complexity: Low - two ordinary form posts with fixed payloads; there is no race, no heap groom,
  no memory-corruption primitive and no multi-step state machine in the chain. The record's dynamic run
  went from an empty session table to a root-context marker in one pass
- Privileges Required: None - see the dedicated paragraph below; this is the metric the chain is built
  around, not an optimistic reading of it
- User Interaction: None - the attacker sends both requests; no victim action is involved at any point
- Scope: Unchanged - the injected command runs inside the device, within the authority of the component
  whose interface was abused; no crossing into another security authority is claimed
- Impact C/I/A: all High - root command execution on the device that sits on the network's chokepoint: full
  configuration store including credentials the firmware retains, control of routing and DNS semantics,
  persistence within the writable filesystem, and availability at will
- CWE: CWE-78 primary (OS command injection), reached from CWE-89 (SQL injection) at the chain head;
  CWE-306 is recorded for the missing-authentication aspect of the same chain

Why Privileges Required is None, stated explicitly: the chain starts at the login form, and the SQL
injection makes the credential comparison vacuous, so the attacker supplies no account and no secret that
the device can validate. A PR:L or PR:H reading would describe a different finding - the ping handler's
command injection on its own, reached by someone who already holds a session. The record contains the
counter-test for that reading: with no session row present, `request=ping_test` returns `redirect_page
login`, so the handler is genuinely gated. The advisory scores the chain, and the credential requirement
the vector must express is the one the chain removes.

Published arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
Exploitability = 8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.887043; sum 5.873119 + 3.887043 = 9.760162, rounded
up to 9.8.

Rejected reading - adjacent network: `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 8.8 High, whose
Exploitability term is 8.22 x 0.62 x 0.77 x 0.85 x 0.85 = 2.835255 and whose Impact plus Exploitability
sum of 5.873119 + 2.835255 = 8.708374 rounds up to 8.8. This is the reading a careful reader will reach for
after the record's note that remote management is disabled by default, and it is rejected on a specific
ground: that note describes the default exposure of the management service, not the class of the vector.
The service is an IP-reachable HTTP plane, the device's own status output reports its remote management
port as 8080 for deployments where an operator enables it, and the impact on a wide-area attacker is not
reduced once the plane is exposed. The adjacent-network figure is a deployment-conditional variant, never
the headline.

## Affected Products

- D-Link DAP-1350 3G/WiFi pocket router and range extender, hardware revision A1, firmware 1.14WWB01 - the
  build analyzed end to end at binary level in this research: Ralink RT3052, MIPS little-endian, uClibc,
  lighttpd plus `/usr/bin/my_cgi.cgi` (157KB, fully symbolized), sqlite configuration databases (`rt.db`,
  `ap.db`, `apc.db` selected by `get_packet_mode()`) and the `login_info` session table in `user.db`
- Affected component: the management CGI's login handler and both ping handlers - the SQL statement built
  in `do_login()`, the 80-byte command buffer in `ping_test_ap()` and `ping_test()`, and the unbounded form
  parser `get_input_entries()` that runs before the session gate
- Scope inherited from the public record: CVE-2014-3872 documents login-page SQL injection on DAP-1350
  RevA firmware up to 1.14, and this build sits inside that range, so the first step of this chain is
  stated as an n-day class rather than as new discovery. The new material is the ping command-injection
  sink and the pre-authentication parser overflow
- Not claimed: hardware revisions other than A1, firmware builds other than 1.14WWB01, and other D-Link
  models. The neighbouring public records name different products with different handler stacks - the
  DIR-655/DIR-866L `apply_sec.cgi` ping injection tracked as CVE-2019-16920 and the DAP-1360 `index.cgi`
  JSON ping injection tracked as CVE-2020-26582 - and neither shares this CGI code base, so neither is
  merged into this advisory
- Verification method and its boundary: the firmware image was extracted from the vendor package (IMG
  header tagged `RT3052-AP-DAP1350WW-3`, LZMA kernel, squashfs 3.0 with the swapped `shsq` signature at
  0x110040) and the resulting rootfs was executed as a complete stack under qemu-mipsel 10.0.13 user-mode,
  isolated by `unshare -n` and chroot, with the session table emptied before each run to reproduce the
  factory-untouched state. No physical DAP-1350 was driven: the evidence is a live HTTP round trip against
  the device's own lighttpd, its own CGI binary, its own sqlite tables and its own busybox shell and ping,
  not against re-implemented stand-ins
- Privilege ceiling: arbitrary command execution with the identity the image's lighttpd configuration
  grants, which is root, because that configuration performs no privilege drop before exec'ing the CGI. The
  marker file observed on the target proves the command ran inside the CGI process; the root attribution
  rests on that configuration artifact and on the firmware's own file layout, not on a uid read back from a
  physical unit

## Impact

- Complete operating-system control of the device from an unauthenticated network position: the two
  requests above are the whole exploit, and nothing about them is unusual enough to stand out in ordinary
  management traffic
- Exposure of everything the device holds: the sqlite configuration databases carry the wireless
  credentials, the administrative credential and the WAN settings, and root authority reaches every other
  readable file in the firmware
- Control of the network position the device occupies: interface and route reconfiguration, DNS resolver
  substitution, and - for a device deployed as a router or range extender - the ability to observe or
  redirect the traffic that passes through it
- Persistence consistent with root on an embedded Linux system: startup hooks, added accounts, scheduled
  tasks, within the limits of the writable filesystem. Survival of a factory reset or a reflash was not
  tested and is not claimed
- Availability at will, through several distinct paths recorded here: `request=reboot` is on the
  pre-authentication action whitelist and reaches `reboot_system()`; a single POST of roughly 285KB of form
  entries crashes the CGI by overflowing the parser's entry array; and the ping handler's own 80-byte
  command buffer is overrun by any value past about 346 bytes
- Collateral unauthenticated exposures in the same binary, recorded in the same research entry and fixed by
  the same hardening: `request=show_message` returns a full network-status XML document without a session,
  including LAN address, WAN address and the remote management port, and it echoes a hardcoded backdoor
  token in its `<return_page>` field
- Two further same-root-cause defects recorded alongside the ping sink and worth naming because a patch
  scoped to `ping_test` alone would leave them live: `send_telnet_cmd()` behind `action=admin_webtelnet`
  executes an arbitrary posted value through `system()` with the output read back line by line, and
  `admin_login()` compares two posted field names against the literal strings `cameo_sw5` and `superman`,
  which unlocks the administrative page and then `admin_telnet_setting()` starts a root shell on port 23
- Blast radius beyond the device: a compromised router or range extender is an interior position on the
  network it serves, so the finding is not confined to the appliance's own data

## Mitigation / Fix Recommendations

1. Parameterize the login query. Bind `user_name` and `user_pwd` as statement parameters instead of
   `sprintf()`ing them into SQL, and treat the 30-byte decode cap as a length limit only, never as a
   security control. The chain's first step disappears the moment the comparison is a real comparison
2. Remove the shell from the ping path. Execute `ping` with an argument vector (`execv`-family, or the
   equivalent call the firmware already uses elsewhere) so the host value can never be parsed as shell
   syntax, and validate it as an address with `inet_aton()` or an equivalent strict parse. Do the same for
   the `popen()` variant in `ping_test()` and for the DDNS ping constructions that share the pattern
3. Bound the form parser. `get_input_entries()` needs a name length limit, a value length limit and an
   entry-count limit enforced against the destination array, all applied before any copy, because this
   function runs ahead of the session gate and is therefore unauthenticated attack surface on every
   request
4. Make the login defensible by default: enable the `graph_auth` CAPTCHA in the factory configuration
   rather than shipping it disabled, and force a credential change on first access instead of shipping
   `admin` with an empty password
5. Drop web privileges. The image's lighttpd performs no privilege drop, so every defect in the CGI lands
   as root. Running the web stack as a dedicated unprivileged identity caps the blast radius of this and
   every future web-plane bug, even though it does not fix the injection itself
6. Close the same-root-cause family in the same release: replace `send_telnet_cmd()`'s arbitrary-value
   `system()` with a fixed command set, remove the `cameo_sw5`/`superman` field-name comparison and the
   `/var/check` unlock entirely, and move the firmware-upgrade handlers behind the session gate with a
   cryptographic signature check rather than a `strcmp` on a header string plus a checksum
7. For operators until a patch exists: keep the management interface off any wide-area-facing interface,
   leave remote management disabled, change the administrative password from its factory value, and treat
   an unexpected `ping_test`, `show_message` or `admin_webtelnet` request in device logs as a
   code-execution indicator rather than a management anomaly

## References

- https://0day-rubbish.com/blog/sqli-login-bypass-ping-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com
- CVE-2014-3872 - the publicly recorded DAP-1350 RevA login-page SQL injection class that the first step of
  this chain belongs to; the ping command-injection sink documented here is not covered by it
- Identifier status for the sink: no identifier assigned. The research record names no CVE for the ping
  command injection or for the pre-authentication parser overflow, and none is claimed here

---

Written by the 0day Rubbish Research Team.
