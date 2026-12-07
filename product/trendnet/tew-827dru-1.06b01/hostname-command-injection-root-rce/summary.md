# TRENDnet TEW-827DRU v1.06b01 - tools_admin Hostname Command Injection to Root RCE

Advisory: https://0day-rubbish.com/blog/hostname-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

TRENDnet is a networking vendor, and the TEW-827DRU is its AC2400 dual-band wireless router. The firmware
analyzed end to end here is `TEW827DRU_106B01.bin`, version v1.06b01: a 26 MB UBI image whose root filesystem
extracts to 3,215 files. The administrative plane is uhttpd on 80 and 443, configured with `home=/www`,
`cgi_prefix=/cgi-bin` and `index_page=login_pic.asp`, and every `.asp`, `.cgi`, `.js`, `.xml` and `.txt`
request is handed to a single CGI interpreter, `/www/cgi/ssi` - a 741,308-byte stripped ARM EABI5 ELF built
against uClibc. The web application is a Cameo Communications lineage stack, which is why its POST handling is
organised around a table of named actions rather than one handler per page. That interpreter contains two
dispatch tables: the authenticated one for `apply.cgi`, and the pre-authentication one for `apply_sec.cgi`
that carries login and wizard actions only.

Action number six of the authenticated table is `tools_admin`, dispatched to the handler at 0x15a38. The
handler is the firmware's management-side hostname setter: it takes the posted UCI option
`system.@system[0].hostname`, writes it through the UCI setter, commits the package, reads the value back,
copies it into a stack buffer with a 32-byte `strncpy`, and interpolates that buffer into the command
template `echo %s > /proc/sys/kernel/hostname`, whose format string sits at 0x78709 in the image. The call is
made through a local `_system` wrapper in `libsutil.so` at 0x1cd4, which is a `vsprintf()` plus `system()`
pair with no sanitization of any kind. Because `system()` executes its argument through `/bin/sh -c`, the
stored hostname is parsed a second time, by a shell, and a value such as `a;id>/tmp/marker;#` closes the
`echo`, runs `id` as a second statement and comments out the trailing hostname redirection. The identity that
inherits that shell is the CGI interpreter's, which uhttpd starts as root on this image, so the injected
command is a root command.

The defect is a single missing control, not a chain of them. There is no memory corruption, no parser
confusion, no transport-layer weakness and no authentication bypass. The handler's change-detection gates -
two `uci_match` calls that decide whether the submitted configuration differs from the running one - are
satisfied by the ordinary semantics of the feature, because setting a new hostname is exactly the change the
gates test for. The client-side restriction visible in the management page, a `/[^A-Za-z0-9_\-]/` regular
expression plus a 16-character input limit, is a browser control that a raw POST never touches. The only
remaining barrier is the administrator session in front of `apply.cgi`, and the finding consumes that session
rather than defeating it.

Scope, stated before the details: this is an authenticated finding. An attacker must already hold an
administrator session on the router's web interface, and the record supports no pre-authentication path to
this handler. Dynamic evidence is a sink-level replication rather than a live device run. That is a real
boundary and it is repeated in every section that relies on dynamic evidence.

- Component: the `tools_admin` action of `/www/cgi/ssi`, the single SSI CGI interpreter behind uhttpd on
  80/443 in firmware v1.06b01 (ARM EABI5, uClibc, stripped, 741,308 bytes; Qualcomm IPQ platform of the
  Cameo HNAP lineage), reached by a POST to `/apply.cgi` behind the administrator session
- Sink: `_system("echo %s > /proc/sys/kernel/hostname", hostname)` - the format string at 0x78709, the
  call site at 0x15c6c, and `_system` itself at 0x1cd4 in `libsutil.so` as a `vsprintf()` plus `system()`
  wrapper that executes through `/bin/sh -c`
- Source: the POST field `system.@system[0].hostname`, accepted from the `tools_admin` form, persisted
  through the UCI setter at 0x1390c, read back after commit and copied with a 32-byte `strncpy` at 0x15c5c
- Sanitization: none on the path. The value is truncated to 32 bytes and inserted unquoted into a shell
  command line; the double parse by `/bin/sh -c` makes `;`, `$()` and the backtick all effective, and the
  server-side change-detection gates pass on a legitimate hostname change
- Authentication class: Authenticated - an administrator session on the router's web interface, gated by
  uhttpd rather than by the CGI, and failing closed when the session record is absent

## CVSS Score

- Score: `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2 (High) - an administrator holding a valid
  session on the router's web interface converts the hostname field of an ordinary management form into
  arbitrary command execution as the root identity of the SSI CGI
- Attack Vector: Network - the vulnerable action is a POST to `/apply.cgi` on the uhttpd web plane, which
  the record describes as remotely reachable on ports 80 and 443; nothing in the chain requires physical
  proximity, a link-local position or a same-broadcast-domain station
- Attack Complexity: Low - one authenticated POST to a known endpoint with a form body is the whole
  detonation. There is no race, no heap groom, no brute force and no multi-stage state machine; the payload
  is eighteen bytes and needs no encoding beyond ordinary form URL-encoding
- Privileges Required: High - the handler sits behind a fail-closed uhttpd gate keyed on a client-IP session
  record, and the action is registered only in the authenticated `apply.cgi` dispatch table. The record
  documents no lower-privilege web account tier that reaches `/apply.cgi`, so the only principal that can
  submit this form is the device administrator
- User Interaction: None - the credential holder sends the request directly. The finding needs no victim
  to open a page, click a link or approve anything
- Scope: Unchanged - the injected command executes inside the router, under the authority of the same
  component whose interface was abused. No crossing into another security authority is claimed
- Impact C/I/A: all High - root command execution on the device yields the complete configuration store,
  full control of interface, routing and firewall semantics, and total control of availability
- CWE: CWE-78 primary (OS command injection through a shell-interpreted argument); CWE-20 contributing
  (missing input validation on a value destined for a shell context)
- Arithmetic, published reading: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; the sum is 5.873119 + 1.234708 = 7.107827,
  rounded up to the nearest tenth = 7.2. The 0.27 term is the PR:High weight for Scope:Unchanged and it is
  the whole difference between this reading and the critical reading below
- Why PR is High rather than Low: the research record establishes the gate as uhttpd's own session check,
  matching the requesting client address against a twenty-entry record in `/tmp/web_authorization_record`
  and comparing elapsed time with the configured session timeout. There is no second account class in the
  web application: the login form posts to `/apply_sec.cgi`, and the action table behind that endpoint
  contains login and wizard actions only. A principal that cannot pass the gate cannot reach the handler,
  so Low privileges would describe an account tier this firmware does not ship

Rejected reading, unauthenticated: an earlier classification of this finding treated the handler as
reachable without a session, which would be `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8 Critical.
Its arithmetic with the same impact terms is Exploitability = 8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.887043,
Impact = 5.873119, sum 9.760162, rounded up to 9.8. The reading is rejected by the evidence: the
authentication boundary section of the research record traces the uhttpd `mod_graph_auth` guard, shows that
`/apply.cgi` is not in the guard's exception list, shows that the CGI's internal authentication routines
have no caller on this POST path, and confirms that the session check denies when the record is missing or
empty. A pre-authentication score is therefore not available for this chain, and the earlier classification
was withdrawn rather than published.

Rejected reading, adjacent network: scoring the same authenticated chain as `CVSS:3.1/AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`
gives 6.8 High, with Exploitability = 8.22 x 0.62 x 0.77 x 0.27 x 0.85 = 0.900610, Impact = 5.873119, sum
6.773729, rounded up to 6.8. That reading is rejected because the management plane it abuses is a network
service answering on 80 and 443, which the record treats as remotely reachable; the adjacent-network value
would understate a service that is reachable across routed boundaries whenever the deployment exposes it,
and it is not the published score.

## Affected Products

- TRENDnet TEW-827DRU wireless router, firmware v1.06b01 (`TEW827DRU_106B01.bin`, a 26 MB UBI image), the
  version whose `/www/cgi/ssi` interpreter was analyzed at binary level for this advisory. Affected
  component: the `tools_admin` action handler at 0x15a38 and its hostname sink at 0x15c6c
- Platform and stack: Qualcomm IPQ series application processor, ARM EABI5, uClibc, stripped binaries; the
  web application is Cameo Communications lineage (the D-Link/Cameo HNAP generation), which is why the
  dispatch tables and the UCI-backed configuration model appear in this image
- Reached through: uhttpd on 80 and 443, `cgi_prefix=/cgi-bin`, with `/www/cgi/ssi` interpreting `.asp`,
  `.cgi`, `.js`, `.xml` and `.txt`; the vulnerable request is a POST to `/apply.cgi?csrf_token=<hash>` with
  `action=tools_admin` and the `system.@system[0].hostname` field
- Not claimed: no other TEW-827DRU firmware version was analyzed, no sibling model was analyzed for this
  sink, and no claim is made that every build of this product line carries the same handler at the same
  offset. The record's one related observation inside this same image is a second injection of the same root
  cause in the `samba36` handler at 0x14084 (`deluser %s` and `smbpasswd -x %s` fed from a UCI-stored
  username); it is recorded as an alternate sink of the same root cause, not as a separate finding here
- Verification method and its boundary: static analysis of the extracted image established the dispatch
  table, the handler, the UCI round trip, the format string, the `_system` wrapper and the root execution
  identity; dynamic evidence comes from a sink-level replication - a native-compiled C program on an
  isolated cloud server that reproduced the sink semantics (`strncpy` cap, command template, `system()`),
  run as root inside a UTS namespace, in which all three injection vectors created a marker containing
  `uid=0(root) gid=0(root) groups=0(root)` and a benign control value created none. No physical router was
  driven, no live HTTP request was fired at device hardware, and no full-device firmware emulation was
  performed; the record states that whole-device HTTP emulation was not attempted because of the image's
  NVRAM and `factory.xcr` private-driver dependencies
- Privilege ceiling: arbitrary command execution as the SSI CGI's identity, which the record identifies as
  root on this image. Not reached and not claimed: escape from the router to attached hosts, survival of a
  factory reset or reflash, and any memory-corruption primitive

## Impact

- The administrator credential stops being an operator of a settings interface and becomes de facto
  operating-system root on the network's chokepoint device. Everything the device can do, the attacker can
  now do: reconfigure interfaces, routes and the DNS resolver the LAN depends on, alter firewall state, and
  read the complete configuration store, including any credentials the firmware retains for its own use
- Persistence consistent with root on an embedded Linux system - accounts, startup scripts, scheduled tasks
  - up to the limits of the writable filesystem. What survives a factory reset or reflash was not tested
  and is not claimed
- Availability impact at will: services can be stopped, the device rebooted, or filesystem state destroyed
  from the shell. This chain is not a denial-of-service finding, but root access includes that capability
- The malicious request is one authenticated form POST inside a legitimate management page, with an
  eighteen-byte value in a hostname field, so product-side logging that records management actions rather
  than payload content will not obviously distinguish it from ordinary administration
- The same image carries a second sink of the same root cause in the `samba36` handler at 0x14084, so a
  patch applied only to the hostname handler would leave the underlying pattern intact elsewhere in the
  same binary

## Mitigation / Fix Recommendations

1. Validate the hostname against an allowlist before it is stored: restrict the field to
   `[A-Za-z0-9][A-Za-z0-9_-]*` with the documented length limit, and reject anything else at the handler
   rather than in the browser page. The current `/[^A-Za-z0-9_\-]/` expression and `maxlength=16` exist
   only in `adm_management.asp` and protect nothing against a raw POST
2. Remove the shell from the hostname path: the kernel hostname can be set with `sethostname(2)` directly,
   with no command string, no `vsprintf()` and no `/bin/sh` in the path. This eliminates the class at this
   sink instead of chasing metacharacter sets, and it is the only fix that survives future payload shapes
3. If a shell-based implementation must remain for one release cycle: pass the value as a single-quoted
   expansion with literal single-quote escaping, and add a post-construction assertion in the handler that
   the composed command contains no `;`, `$`, backtick, `(`, `)` or `#` byte, failing the request when the
   assertion trips
4. Replace or harden `_system` in `libsutil.so`: a wrapper that performs `vsprintf()` plus `system()` with no
   filtering turns every format string that reaches it into a potential injection. Callers that only need a
   fixed command should use the argument-array exec helper, and the wrapper itself should be deprecated on
   any path that receives stored configuration data
5. Run the SSI CGI as a dedicated unprivileged identity instead of root, and grant it only the paths it
   needs. This does not fix the injection, but it downgrades this finding and every future defect in the
   same interpreter from root command execution to a confined service compromise
6. Add a handler-level regression test: submit a hostname containing `;`, `$()` and a backtick, and assert
   that the action either rejects the value or produces no shell-out; run the same test against every
   `system()`/`popen()` site in `/www/cgi/ssi` that interpolates a UCI option, so the class is closed rather
   than the single case
7. Until a patch exists: keep the web management plane off any untrusted network, change the administrator
   password from any default, treat unexpected hostname values or unexpected files under `/tmp` as an
   arbitrary-command-execution indicator, and restrict management access to the interfaces that genuinely
   need it

## References

- https://0day-rubbish.com/blog/hostname-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---
Written by the 0day Rubbish Research Team.
