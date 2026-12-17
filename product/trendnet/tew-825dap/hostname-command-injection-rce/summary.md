# TRENDnet TEW-825DAP (firmware version not recorded) - ssi Hostname Command Injection

Advisory: https://0day-rubbish.com/blog/hostname-command-injection-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

TRENDnet TEW-825DAP is a wireless access point built on the Realtek "cameo" SDK. Its management web plane is served by the standard `uhttpd` listener, which dispatches `.cgi`, `.javascript` and `.txt` requests to the proprietary CGI interpreter `/www/cgi/ssi`. The analyzed interpreter is recorded as a 622,896-byte ELF 32-bit MSB MIPS32 rel2 binary with MD5 `2bc22176b86a6e9f26f2c67eb4409bfb`, dynamically linked against `libsutil.so`, `libproject.so`, `libipv6.so`, `libvct.so`, `libxmo.so`, `libuci.so` and `libjson-c.so.2`. It runs with root authority: the `uhttpd` interpreter mapping starts `/www/cgi/ssi` without a setuid downgrade. The finding sits on the `/apply.cgi` settings path, in the handler `sym.do_apply_cgi_now` at `0x4111dc` (2,988 bytes).

The user-controlled source is the POST field `system.@system[0].hostname`. The settings dispatcher `sym.do_apply_cgi` (`0x4104d0`) passes the form to `sym.__post2nvram` (`0x40d850`), the generic cameo POST-to-UCI writer that walks the submitted fields and dispatches them through `uci_set_option`, `uci_set_list` or `uci_add_list_value`; the key `system.@system[0].hostname` is recorded as a data word in the POST dispatch tables at `0x49a258`, `0x49b218` and `0x49f730`. The same key is read back inside the apply handler with `uci_safe_get("system.@system[0].hostname")` at `0x411cc0`, copied into a zeroed stack buffer at `sp+0x1c` with `strncpy(buf, value, 32)`, and passed to `_system` at `0x411cf0`. The format string at `0x46633c` is `echo %s > /proc/sys/kernel/hostname`. `_system` lives in `libsutil.so` at `0x18d0` and is implemented as `vsprintf(buf, fmt, ap)` followed by `system(buf)`, with no escaping. The value is therefore interpolated unquoted into a command line that the shell parses a second time.

Between the UCI read and the shell there is only the length-limited copy: `strncpy` does not filter shell metacharacters, and the `strtok` symbol load at `0x411cec` is a dead GOT-base read whose register is overwritten by the format-string load rather than used to sanitize the hostname. The 32-byte cap still leaves room for the recorded payload, `a;id>/tmp/tew825_marker;#` (25 bytes), which expands to `echo a;id>/tmp/tew825_marker;# > /proc/sys/kernel/hostname`. The trailing `#` comments out the hostname redirection, so the injected `id` executes and the device hostname is left untouched. The record also carries the sub-shell form `a$(id>/tmp/m)#`, which it treats as evidence of arbitrary command execution rather than of a single fixed command.

On the normal management listener, the injection is reachable only behind the administrator session. The `uhttpd` main listener on ports 80 and 443 exempts `/apply_sec.cgi`, `/log_clear_page.cgi`, `/chklst.txt`, `/tftpd_ready.txt`, `/secmark1524.cgi`, `/test_mode.cgi`, `/eap/*`, `/iss/specific/*`, `/static/*`, `/App.vue` and `/main.html`; `/apply.cgi` is not on that list. `sym.get_access` at `0x45e9ac` requires either the `REMOTE_USER` environment value or the `/tmp/web_authorization_record` file created at login and fails closed when both are absent. The default configuration keeps `graph_enable 'none'`, `session_timeout '180'` and `admin_password_changed '0'`, so the session gate is active and fail-closed. This is an authenticated finding: the chain consumes a legitimate administrator session rather than bypassing it.

The record also notes a non-default alternate door and then closes it as the headline: a separate captive-portal listener on port 12250 does exempt `/apply.cgi`, but the captive portal is disabled by default (`cameo.captive_portal.disabled=1`), starts only for a Wi-Fi interface with `portal_enable=1` and `up=1`, and wired LAN clients are ebtables-marked to bypass it. That is an administrator-enabled, non-default escalation, not the default path, and it does not change the published authentication class. The handler is a normal post-install path: its opening check compares `uci_safe_get("cameo.cameo.setup_wizard_rt")` with the empty string, and the default `/etc/config/cameo` sets `option setup_wizard_rt '1'`, so the check passes and execution reaches the sink. The gate is a read-only-user lockout, not an install-wizard condition.

Verification in the record has two levels, and both are reproduced here. The recorded end-to-end script was run on a cloud-hosted x86-64 Linux host and starts a localhost mock on `127.0.0.1:18089` that reproduces the POST, UCI, `uci_safe_get` and `_system` path; the recorded run returned HTTP 200 and produced a marker containing `uid=0(root) gid=0(root) groups=0(root)`. Independently, a sink-level C replica of `_system` was compiled natively on a cloud-hosted x86-64 Linux host and run as root under `unshare --uts` so that a hostname write could not affect the host; the three recorded vectors produced the same root markers and a `whoami` marker of `root`, while the benign control `normalhost` produced no marker. The record describes no live request against device hardware, no device-side capture and no firmware emulation: the request path, authentication gate, parameter extraction, string handling and sink location are established at disassembly level, and the injection behavior at the sink is established by these local replications.

- Component: `sym.do_apply_cgi_now` in `/www/cgi/ssi`, reached through `/apply.cgi` on the `uhttpd` management listener (ports 80 and 443), handling the POST field `system.@system[0].hostname`
- Sink: `_system("echo %s > /proc/sys/kernel/hostname", hostname)` at `0x411cf0`, format string `0x46633c`, helper `_system` in `libsutil.so` at `0x18d0` (`vsprintf` then `system`)
- Source: POST field and UCI key `system.@system[0].hostname`, written by `sym.__post2nvram` and read by `uci_safe_get`; a 32-byte `strncpy` copy with no character filtering
- Authentication: administrator session; `/apply.cgi` is not in the main listener's exempt list; `sym.get_access` fails closed; any default-credential state is a separate matter and is not the vector
- Recorded identity: `uid=0(root) gid=0(root) groups=0(root)` from the sink-level replication; the CGI interpreter itself is recorded as running as root
- Classification: CWE-78; no identifier assigned
- Independence: the record separates this MIPS32 big-endian `ssi` binary (MD5 `2bc22176b86a6e9f26f2c67eb4409bfb`, 622,896 bytes, sink `0x411cf0`, handler `sym.do_apply_cgi_now`, format `0x46633c`) from the TEW-827DRU hostname finding (ARM, 741 KB, sink `0x15c6c`, handler `fcn.00015a38`, format `0x78709`) and does not merge them

## CVSS Score

- Score: 7.2 High (`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`)
- Arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119; Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; base = 5.873119 + 1.234708 = 7.107827, rounded up to 7.2.
- Attack Vector: Network - the finding is on the web management listener reported on ports 80 and 443; the record does not establish wide-area exposure, and no such exposure is claimed.
- Attack Complexity: Low - one authenticated POST to `/apply.cgi` is the whole trigger; there is no race, timing window, memory-corruption groom or multi-step state machine.
- Privileges Required: High - `/apply.cgi` is not an exempt path, `sym.get_access` requires a `REMOTE_USER` value or the login-created `/tmp/web_authorization_record` and fails closed, and the record identifies no lower-privilege account tier that reaches the handler. The attacker must therefore already hold an administrator session.
- User Interaction: None - the credential holder sends the request directly; no victim action is involved.
- Scope: Unchanged - the injected command runs on the device, within the authority of the same component whose interface was abused.
- Confidentiality, Integrity, Availability: all High - the record demonstrates arbitrary command execution as `uid=0`, and the CGI interpreter runs as root.
- CWE: CWE-78 (OS command injection).
- Identifier: no identifier assigned.

Rejected reading - unauthenticated through the captive-portal listener: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8 Critical. The arithmetic is the same ISS (0.914816) and Impact (5.873119), with Exploitability = 8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.887043 and a sum of 9.760161, rounded up to 9.8. This reading is not published as the headline: the captive portal is disabled by default (`cameo.captive_portal.disabled=1`), starts only for a Wi-Fi interface with `portal_enable=1` and `up=1`, and wired LAN clients are ebtables-marked to bypass it, so the path is an administrator-enabled, non-default configuration rather than the recorded default route. The recorded authentication class is authenticated, which fixes Privileges Required at High.

Rejected reading - a hypothetical lower-privilege authenticated account: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 High. The arithmetic uses the same ISS (0.914816) and Impact (5.873119), with Exploitability = 8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255 and a sum of 8.708374, rounded up to 8.8. The record identifies the administrator session as the authentication class that reaches `/apply.cgi` and records no lower-privilege account tier, so a Low-privilege reading describes a principal the record does not document. Privileges Required remains High.

## Affected Products

- TRENDnet TEW-825DAP wireless access point. The source record does not record a firmware release string, so no version is asserted here; the affected artifact is the `/www/cgi/ssi` binary recorded as MD5 `2bc22176b86a6e9f26f2c67eb4409bfb`, 622,896 bytes, ELF 32-bit MSB MIPS32 rel2, dynamically linked.
- Affected component: `sym.do_apply_cgi_now` at `0x4111dc` (2,988 bytes) in `/www/cgi/ssi`, reached through `/apply.cgi` on the `uhttpd` main listener (ports 80 and 443); the sink is the `_system` call at `0x411cf0` with format string `0x46633c`.
- Source component: `sym.__post2nvram` at `0x40d850` and the POST dispatch tables at `0x49a258`, `0x49b218` and `0x49f730`; the affected key is `system.@system[0].hostname`.
- Authentication: administrator session on the management interface; `/apply.cgi` is not part of the main listener's exempt list.
- Independence: the record does not merge this finding with the TEW-827DRU hostname finding; the two differ in instruction set, MD5, binary size, sink address, handler and format-string address.
- Verification boundary: the dynamic evidence is a localhost end-to-end mock and a sink-level C replication; no live device request, device-side capture or firmware emulation is recorded.
- Not claimed: other TEW-825DAP firmware builds, other models, other handlers or persistence beyond the recorded process execution.

## Impact

- Arbitrary command execution with the identity of the `/www/cgi/ssi` interpreter, which the record states runs as root. The recorded markers contain `uid=0(root) gid=0(root) groups=0(root)` and the `whoami` marker is `root`; the sub-shell variant `a$(id>/tmp/m)#` is recorded as proof that the command body is arbitrary rather than fixed.
- The injection crosses from the product's settings interface into the operating system: the attacker supplies data to a management form field and the shell executes part of that data as a command. The holder of an administrator session is therefore converted into a root command executor on the access point.
- The `#` terminator in the recorded payload is a property of the payload, not of the finding: it suppresses the `> /proc/sys/kernel/hostname` redirect so the test does not change the device hostname. Other command bodies are not bounded by that terminator, as the sub-shell variant shows.
- The record does not test or claim persistence, credential extraction, child-host effects, radio behavior or hardware effects. Those must not be inferred from this advisory.
- The credential requirement defines the affected population: anyone holding the administrator session on the management interface, and anyone who has obtained that session by other means. No separate lower-privilege path is recorded.

## Mitigation / Fix Recommendations

The record contains no vendor response, no fixed firmware and no vendor statement; no patch is claimed here. The following are recommendations against the recorded chain.

1. Remove the shell from the hostname path. Use an argument-array execution interface (`execve` family or the framework's own helper) rather than building a command string, or perform the hostname write through a direct interface.
2. Do not pass the UCI hostname value through `_system` at all. If a command must be constructed, use a strict allowlist for hostname characters and length before the value is stored, and reject any value that could be interpreted after a second parse.
3. Treat the `uci_safe_get` value as untrusted at the sink even though it arrived through a POST field and UCI storage. The record shows that length limiting (`strncpy` with 32 bytes) is not sanitization.
4. Drop the privileges of the CGI interpreter. The record states `/www/cgi/ssi` runs as root; a non-root service identity would not repair the injection but would limit its consequences.
5. Keep the management interface on trusted networks, change any default administrator credential, and restrict access to `/apply.cgi` to administrators who need it while a fixed build is unavailable.
6. Add a regression test that posts `a;id>/tmp/marker;#` and a benign hostname and asserts that only the benign form is stored and no command is executed.

## References

- https://0day-rubbish.com/blog/hostname-command-injection-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---
Written by the 0day Rubbish Research Team.
