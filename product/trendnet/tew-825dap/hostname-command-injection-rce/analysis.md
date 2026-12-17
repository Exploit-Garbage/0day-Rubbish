# TRENDnet TEW-825DAP (firmware version not recorded) - ssi Hostname Command Injection

## 1. Overview

TRENDnet TEW-825DAP is a wireless access point built on the Realtek "cameo" SDK. Its management web plane is the standard `uhttpd` listener, which dispatches `.cgi`, `.javascript` and `.txt` requests to the proprietary CGI interpreter `/www/cgi/ssi`. The source record does not give a firmware release string, so this analysis is pinned to the recorded binary identity rather than to a version label: `/www/cgi/ssi` is a 622,896-byte ELF 32-bit MSB MIPS32 rel2 executable with MD5 `2bc22176b86a6e9f26f2c67eb4409bfb`, dynamically linked against `libsutil.so`, `libproject.so`, `libipv6.so`, `libvct.so`, `libxmo.so`, `libuci.so` and `libjson-c.so.2`. The record places the entry point at `0x4061a0` and records two load segments: the first at file offset 0 mapped to virtual address `0x400000` (read/execute, code and read-only data), and the second at file offset `0x85d58` mapped to `0x495d58` (read/write data), with string virtual addresses computed as `0x400000` plus the file offset. The CGI runs as root: the `uhttpd` interpreter mapping for `.cgi` points at `/www/cgi/ssi` and the record notes no setuid downgrade.

The record narrowed the surface before the sink was reached. Standard-service issues in `uhttpd` itself are excluded. `nginx` is present with a `do_lua` route, but the HTML directory carries no Lua handlers, so that route yields no in-scope sink. The custom LuaJIT modules under `lib/lua/module/` are cloud-driven and excluded as MITM-dependent. The install-wizard handlers `do_wizard_wan_*` are first-install paths and excluded. The `/iss/specific/*` and `/eap/*` paths that are exempt from authentication carry only static JavaScript or read-only display material and contain no sink. The finding therefore sits in the proprietary handler family, not in the standard web server.

The vulnerable path is the settings apply action. The handler `sym.do_apply_cgi_now` is recorded at `0x4111dc` with a size of 2,988 bytes. It reads the UCI value `system.@system[0].hostname`, copies it with a 32-byte `strncpy`, and passes it as the value argument to `_system`, whose fixed format string at `0x46633c` is `echo %s > /proc/sys/kernel/hostname`. `_system` in `libsutil.so` at `0x18d0` is `vsprintf(buf, fmt, ap)` followed by `system(buf)`. The hostname is therefore placed into a shell command line without quoting or character filtering, and the shell re-parses it. The record's working payload, `a;id>/tmp/tew825_marker;#` (25 bytes, inside the 32-byte cap), makes the command list `echo a;id>/tmp/tew825_marker;# > /proc/sys/kernel/hostname`.

The authentication gate is the administrator session on the normal listener. The `uhttpd` main listener on ports 80 and 443 has an exception list that does not contain `/apply.cgi`; `sym.get_access` at `0x45e9ac` requires `REMOTE_USER` or the login-created `/tmp/web_authorization_record` and fails closed. The default configuration keeps the session mechanism enabled and the default password flag unset. This advisory therefore treats the finding as authenticated. The record separately notes a conditional captive-portal listener on port 12250 that exempts `/apply.cgi`, but that listener is disabled by default and only starts for a Wi-Fi interface with `portal_enable=1` and `up=1`; wired LAN clients are ebtables-marked to bypass it. That conditional path is not the recorded default and is not the published authentication class.

The verification boundary is part of the finding and is stated here at the top. The record's dynamic evidence consists of two things: an end-to-end localhost mock that reproduces the POST, UCI, `uci_safe_get` and `_system` path, and a native-compiled C replica of the sink run under `unshare --uts` so that a hostname write cannot affect the host. Both produced markers containing `uid=0(root) gid=0(root) groups=0(root)`, and the benign control produced none. The record describes no live request against device hardware, no device-side capture and no firmware emulation. The request path, authentication gate, source extraction, string handling and sink location are established from the disassembly; the behavior of the sink is established by the replications.

One independence question is recorded explicitly. The TEW-825DAP `ssi` binary is MIPS32 big-endian with MD5 `2bc22176b86a6e9f26f2c67eb4409bfb`, 622,896 bytes, sink `0x411cf0`, handler `sym.do_apply_cgi_now` and format string `0x46633c`. The TEW-827DRU comparison is ARM, 741 KB, sink `0x15c6c`, handler `fcn.00015a38` and format string `0x78709`. Different instruction set, different digest, different size, different sink address and different handler: the record does not merge the two findings.

## 2. Vulnerability Summary

| Item | Value established by the record |
|---|---|
| Vendor | TRENDnet |
| Product | TEW-825DAP wireless access point |
| Version | not recorded in the source record |
| SDK | Realtek "cameo" |
| Web server | `uhttpd`, dispatching `.cgi`, `.javascript` and `.txt` to `/www/cgi/ssi` |
| Analyzed binary | `/www/cgi/ssi`, MD5 `2bc22176b86a6e9f26f2c67eb4409bfb`, 622,896 bytes |
| Binary format | ELF 32-bit MSB MIPS32 rel2, dynamically linked |
| Entry point | `0x4061a0` |
| Load segments | offset 0 to `0x400000` (read/execute); offset `0x85d58` to `0x495d58` (read/write) |
| Runtime identity | root; `uhttpd` starts the CGI without a setuid downgrade |
| Vulnerable handler | `sym.do_apply_cgi_now` at `0x4111dc`, size 2,988 bytes |
| Sink | `_system` at `0x411cf0`; helper `_system` in `libsutil.so` at `0x18d0` |
| Format string | `0x46633c`: `echo %s > /proc/sys/kernel/hostname` |
| Source | POST field `system.@system[0].hostname`, stored in UCI and read by `uci_safe_get` |
| Copy | `strncpy(sp+0x1c, value, 32)` after zeroing the buffer |
| Authentication class | authenticated: administrator session; `/apply.cgi` is not exempt |
| Working payload | `a;id>/tmp/tew825_marker;#` (25 bytes) |
| Observed result | markers `uid=0(root) gid=0(root) groups=0(root)` and `root`; clean control |
| Verification | localhost end-to-end mock and sink-level C replication under `unshare --uts` |
| CWE | CWE-78 |
| Identifier | no identifier assigned |

The handler's relevant control flow, recovered from the raw disassembly of the stripped binary, is recorded as follows:

```
0x411cc0  lw   t9, -sym.imp.uci_safe_get(gp)
0x411cc4  jalr t9                       ; uci_safe_get("system.@system[0].hostname")
0x411cc8  addiu a0, a0, 0x6320          ; (delay) a0 = 0x466320 = "system.@system[0].hostname"
0x411ccc  addiu a2, zero, 0x20          ; a2 = 32  (strncpy length)
0x411cd4  addiu a0, sp, 0x1c            ; a0 = sp+0x1c (dest buffer)
0x411cd8  lw   t9, -sym.imp.strncpy(gp)
0x411cdc  jalr t9                       ; strncpy(sp+0x1c, v0, 32)
0x411ce0  move a1, v0                   ; (delay) a1 = v0 = uci_safe_get return (hostname value)
0x411ce4  addiu a1, sp, 0x1c           ; a1 = sp+0x1c (2nd arg to _system)
0x411cf0  lw   t9, -sym.imp._system(gp)
0x411cf4  jalr t9                       ; _system("echo %s > /proc/sys/kernel/hostname", sp+0x1c)
0x411cf8  addiu a0, a0, 0x633c          ; (delay) a0 = 0x46633c = format string
```

The sequence contains three decisions that carry the finding. First, the value is read from the UCI key `system.@system[0].hostname` at `0x411cc0`, so a POST field that reaches that key reaches the sink. Second, the value is copied with a length limit of 32 and no character filter; the record notes that the buffer at `sp+0x1c` is zeroed first at `0x411c94`, and that the apparent `strtok` symbol load at `0x411cec` is a dead GOT-base load whose result is overwritten by the format-string load. Third, the only other operation between the copy and `_system` is the format call itself. There is no escaping layer, no quote handling and no allowlist in the recorded path.

The helper call is variadic in the device's ABI: `a0` receives the fixed format string and `a1` receives the copied hostname buffer. The helper's own code is recorded in `libsutil.so` as a format step followed by a shell step:

```
0x18e0  lw   t9, -sym.imp.vsprintf(gp)
0x191c  jalr t9                       ; vsprintf(buf, fmt, ap)
0x192c  lw   t9, -sym.imp.system(gp)
0x1930  jalr t9                       ; system(buf)
```

The format string is not attacker-controlled; the attacker controls the argument that fills `%s`. The defect is therefore a second parse of attacker data by `/bin/sh`, not a format-string read or write. `system()` is documented to invoke the shell with the command string, and the record's analysis is built on that `/bin/sh -c` boundary. The copy length of 32 is large enough for the recorded 25-byte payload and the payload's terminator; the record explicitly says the payload is within the `strncpy` limit.

The recorded preconditions are minimal: the attacker must hold the administrator session that `/apply.cgi` requires, and must be able to reach the management listener. The record does not describe a second account class that reaches the handler, and it classifies default credentials as a separate matter rather than as the vector. No memory groom, timing condition, reboot or additional device interaction is recorded.

## 3. Authentication Boundary

The main `uhttpd` listener on ports 80 and 443 has an explicit exception list. The record lists `/apply_sec.cgi`, `/log_clear_page.cgi`, `/chklst.txt`, `/tftpd_ready.txt`, `/secmark1524.cgi`, `/test_mode.cgi`, `/eap/*`, `/iss/specific/*`, `/static/*`, `/App.vue` and `/main.html`. `/apply.cgi` is not in that list. The function `sym.get_access` at `0x45e9ac` checks the `REMOTE_USER` environment value or the `/tmp/web_authorization_record` file created at login, and the record describes its behavior as fail-closed when neither is present. The default configuration keeps `graph_enable 'none'`, `session_timeout '180'` and `admin_password_changed '0'`, so the session-based gate is active. The consequence is straightforward: `/apply.cgi` is an authenticated management endpoint, and the finding is a post-authentication finding by construction.

The chain does not bypass that gate. It does not forge a session, does not read a credential, and does not rely on the password being in a default state. The record does note a default credential state (admin with an empty password) and classifies it as a separate CWE-798 matter; that note is not the vector and is not needed for the chain. The source record's authentication analysis is the administrator session, and the CVSS privilege metric in the summary is fixed from that same boundary.

The record also records a second listener with a different exemption rule. A captive-portal listener on port 12250 does exempt `/apply.cgi`, but the record states that the captive portal is disabled by default (`cameo.captive_portal.disabled=1`), that it only starts for a Wi-Fi interface with `portal_enable=1` and `up=1`, and that wired LAN clients are ebtables-marked to bypass it. This is a conditional, administrator-enabled configuration, not the recorded default. The advisory does not use it as the headline authentication class; the separate rejected CVSS reading in the summary is the arithmetic form of that conditional reading and is labeled as rejected.

The entry point is not an install-wizard gate. The handler `do_apply_cgi_now` opens with a check that compares `uci_safe_get("cameo.cameo.setup_wizard_rt")` with an empty string; if the value is empty it prints `Read only user cannot save settings` and returns. The default `/etc/config/cameo` sets `option setup_wizard_rt '1'`, so the comparison does not take the return path and the normal apply path reaches the sink. This is a read-only-user lockout, not a first-install condition. The authentication boundary and the post-install reachability condition are therefore independent facts: one closes the path to unauthenticated users, the other confirms that a normal installed device still runs the handler.

## 4. Attack Surface

The in-scope attack surface is the proprietary CGI interpreter attached to the management web server. `uhttpd` serves HTTP and dispatches `.cgi`, `.javascript` and `.txt` requests to `/www/cgi/ssi`. The standard `uhttpd` service itself is not the subject of this finding; standard-service issues in that server are excluded. `nginx` is also present with a `do_lua` route, but the HTML directory has no Lua handlers, so the route does not produce an in-scope sink. The custom LuaJIT modules under `lib/lua/module/` are cloud-driven and were excluded as MITM-dependent. The install-wizard handlers `do_wizard_wan_*` are first-install paths and were excluded. The `/iss/specific/*` and `/eap/*` unauthenticated paths carry only static JavaScript or read-only display material and no sink.

Within the CGI, the path under examination is the settings apply action. `sym.do_apply_cgi` at `0x4104d0` calls `sym.__post2nvram` at `0x40d850`, the generic cameo POST-to-UCI writer that walks the POST form fields, reads each value through `getenv`, and dispatches through `uci_set_option`, `uci_set_list` or `uci_add_list_value`. The hostname key `system.@system[0].hostname` appears as a data word in three POST dispatch tables at `0x49a258`, `0x49b218` and `0x49f730`, which is the record's evidence that the POST field is accepted and written to UCI. The apply handler then reads that UCI key back through `uci_safe_get` at `0x411cc0`, so the value supplied by the POST reaches the sink through the framework's own storage path.

The surface is therefore an authenticated management endpoint whose request data is stored in UCI and later consumed by a shell-command construction. The record's analysis does not rely on a standard web-server bug, a memory-safety issue, a Lua route or an install-wizard path. The attack surface is narrow and specific: one form field on one authenticated apply action that is routed through the framework's generic field writer into one UCI key, and one handler that reads that key into a fixed format for `_system`.

The observed runtime identity is an important property of the surface. The CGI interpreter runs as root. The command execution therefore occurs under the identity of the web management process, not under a confined service account. The record's sink-level replication used root deliberately to mirror that identity, and the markers it produced are the recorded proof of the identity at the sink.

## 5. Sink Identification

A string scan of `/www/cgi/ssi` located the format string at file offset `0x6633c`, which maps to virtual address `0x46633c` under the recorded load mapping (`0x400000 + 0x6633c`). A reference search from that address produced one hit in `sym.do_apply_cgi_now`:

```
$ r2 -q -B 0x400000 -c "aaa; axt 0x46633c" /tmp/tew825_ssi 2>/dev/null | sed "s/\x1b\[[0-9;]*m//g"
sym.do_apply_cgi_now 0x411cf8 [DATA] addiu a0, a0, str.echo__s____proc_sys_kernel_hostname
```

The format string is the first argument (`a0`) to a `_system` call inside `sym.do_apply_cgi_now`, the handler at `0x4111dc` of size 2,988 bytes. The string itself is:

```
echo %s > /proc/sys/kernel/hostname
```

The buffer passed as `%s` is the one filled by the `strncpy` at `0x411cdc`. The buffer at `sp+0x1c` is zero-initialized with `memset(sp+0x1c, 0, 0x20)` at `0x411c94`; the copy uses a length of 32 (`a2 = 0x20`) and the value read from UCI. The record identifies no character filtering in the copy. It also disposes of the only nearby candidate for a sanitizer: the `lw a0, -sym.imp.strtok(gp)` at `0x411cec` is a redundant GOT-base load whose register is immediately overwritten by `addiu a0, a0, 0x633c`, so it is not a `strtok` call on the hostname and does not filter the value.

The helper `_system` is recorded in `libsutil.so` at `0x18d0`. Its body performs `vsprintf(buf, fmt, ap)` and then calls `system(buf)`, with no escaping. The record's raw disassembly of that helper shows the two library calls:

```
0x18e0  lw   t9, -sym.imp.vsprintf(gp)
0x191c  jalr t9                       ; vsprintf(buf, fmt, ap)
0x192c  lw   t9, -sym.imp.system(gp)
0x1930  jalr t9                       ; system(buf)
```

There is one indirection at the sink: the format string is fixed and the hostname is the `%s` argument. The shell then parses the resulting command line. The hostname is not quoted and no escaping is applied, so the shell's own syntax applies to the hostname's bytes. This is the point at which the value becomes command text.

The sink runs in the context of the CGI interpreter, which the record states runs as root. The command list produced by the recorded payload is `echo a;id>/tmp/tew825_marker;# > /proc/sys/kernel/hostname`. `/bin/sh -c` splits it into three parts: `echo a`, `id>/tmp/tew825_marker`, and a comment `# > /proc/sys/kernel/hostname` that suppresses the hostname redirect. The record's sink-level replication confirmed that the injected command runs with the root identity and that a benign hostname does not create a marker.

## 6. Source Identification

The source is the POST field whose name is also the UCI key: `system.@system[0].hostname`. The dispatcher `sym.do_apply_cgi` at `0x4104d0` delegates the form to `__post2nvram` at `0x40d850`, the generic Realtek cameo POST-to-UCI writer. The record describes that writer as iterating over POST form fields, reading values through `getenv`, and dispatching to `uci_set_option`, `uci_set_list` or `uci_add_list_value`. The key string `system.@system[0].hostname` is at `0x466320` and appears as a data word in the three POST dispatch tables at `0x49a258`, `0x49b218` and `0x49f730`. That is the record's evidence that the POST field `system.@system[0].hostname=<value>` is written into UCI.

The sink-side read is `uci_safe_get("system.@system[0].hostname")` at `0x411cc0`, immediately before the `strncpy` copy. The record describes the resulting round trip as POST, then UCI, then `uci_safe_get`, then `_system`, and states that it was confirmed. The source is therefore not a URL parameter, a header or a cookie; it is a form field handled through the framework's generic writer, stored in the device configuration, and read back by the apply handler.

The 32-byte copy limit is the only constraint on the source value on this path. The recorded payload is 25 bytes:

```
a;id>/tmp/tew825_marker;#
```

That length is within the 32-byte limit. The payload's semicolon separates the initial `echo a` from the injected `id` command, and the `#` at the end comments out the fixed redirect to `/proc/sys/kernel/hostname`. The record also records a sub-shell variant, `a$(id>/tmp/m)#`, and treats it as proof that arbitrary command text can be executed, not merely the fixed `id` command. The record does not describe any server-side character filter or length check beyond the `strncpy` limit; the length check is a safety boundary on the copy, not sanitization.

The record does not claim that other request surfaces also reach this UCI key. It records the POST-to-UCI round trip and the handler read. The advisory follows that scope: the source is the POST field on the apply path, and the record's authentication analysis applies to that same path.

## 7. Data Flow

The recorded data flow is a string path from the HTTP request to the shell, with no memory-safety transition and no re-encoding step. In summary form:

```
POST /apply.cgi
  field  system.@system[0].hostname = a;id>/tmp/tew825_marker;#
    -> sym.__post2nvram (0x40d850)
    -> UCI key system.@system[0].hostname
    -> sym.do_apply_cgi_now (0x4111dc)
    -> uci_safe_get("system.@system[0].hostname") at 0x411cc0
    -> strncpy(sp+0x1c, value, 32) at 0x411cdc
    -> _system("echo %s > /proc/sys/kernel/hostname", sp+0x1c) at 0x411cf0
    -> libsutil.so _system at 0x18d0: vsprintf then system
    -> /bin/sh -c "echo a;id>/tmp/tew825_marker;# > /proc/sys/kernel/hostname"
    -> echo a ; id>/tmp/tew825_marker ; # > /proc/sys/kernel/hostname
```

The POST handler writes the field into UCI before the apply handler runs. The apply handler's read at `0x411cc0` returns the value from the configuration store. The record's `strncpy` call is length-limited to 32 bytes and preceded by a `memset` of the destination at `0x411c94`. The only transformation in that interval is the copy; there is no escaping or restriction of shell metacharacters. The value is then formatted into the fixed string at `0x46633c` and handed to `_system`, whose own implementation formats again and calls `system`.

The resulting command line has three syntactic parts. The prefix is `echo a` from the fixed template and the payload's first character. The injected part is `id>/tmp/tew825_marker`, which writes the `id` output to the marker file. The suffix `# > /proc/sys/kernel/hostname` is a shell comment because the payload supplies the `#`; the fixed redirect that the template would otherwise apply is therefore not executed. The record's output confirms the marker contains `uid=0(root) gid=0(root) groups=0(root)` and that a separate `whoami` marker contains `root`. The benign control `normalhost` produced no marker, which is the record's negative control against false positives.

The sub-shell variant follows the same path but uses command substitution: `a$(id>/tmp/m)#` makes the shell run `id` in a subshell and substitute its output. The record treats this as proof of arbitrary command execution. The data flow does not cross a memory boundary: it is string data passing from request to UCI, then into a stack buffer, then into a shell command line. No buffer overflow is claimed or required.

## 8. Exploit Construction

The recorded end-to-end exploit is a localhost mock: it stands up an HTTP server on `127.0.0.1:18089`, reproduces the vulnerable apply handler, posts the hostname field with the payload, and reads the marker. The shipped PoC is adapted from that recorded exploit. It is a standard-library Python script with `argparse` options `--target` (default `192.0.2.10`, the documentation address range) and `--port`, plus `--user`, `--password`, `--timeout` and a `--mock` switch that starts the recorded localhost replica. The default mode sends the request to the target; the mock mode targets the local replica so the reproduction can be exercised on a workstation.

The request shape recorded by the mock is:

```
POST /apply.cgi HTTP/1.1
Host: <access-point>
Authorization: Basic <credential used by the recorded mock>
Content-Type: application/x-www-form-urlencoded

system.@system[0].hostname=a%3Bid%3E%2Ftmp%2Ftew825_marker%3B%23
```

The request body is the URL-encoded form with the UCI key as the field name. The recorded mock adds a Basic Authorization header as its stand-in for the authenticated gate. The device-side gate analyzed in section 3 is session-based; the record does not record a login flow, and the PoC does not introduce one. The command payload, the field name and the endpoint are the recorded ones. The recorded mock's run output is preserved in section 9.

The payload is fixed to the marker-only form. The script has no option for an arbitrary command: it always sends `a;id>/tmp/tew825_marker;#`, whose injected part writes the `id` output to `/tmp/tew825_marker` and whose trailing `#` suppresses the hostname redirect. It therefore performs no destructive action on the access point beyond creating that marker. The 25-byte payload is within the recorded 32-byte copy. The hostname copy limit is checked by the script before sending, and a payload longer than the recorded cap is rejected locally rather than sent.

The recorded sub-shell variant `a$(id>/tmp/m)#` is described in the analysis but is not used by the script: the recorded semicolon form is the one exercised in the recorded end-to-end run. The script keeps the recorded endpoint `/apply.cgi` and field name; its `--mock` mode binds the replica to `127.0.0.1` and routes the same request to it, so the recorded end-to-end check can be reproduced without contacting a device.

## 9. Dynamic Verification

The record's dynamic verification is a sink-level and mock-level exercise, not a live-device test. The environment and method are recorded as follows:

| Element | Recorded value |
|---|---|
| End-to-end mock | localhost HTTP server bound to `127.0.0.1:18089`; pure standard library; `LC_ALL=C`; run as root on a cloud-hosted x86-64 Linux host |
| Mock target | `POST /apply.cgi` with the `system.@system[0].hostname` field and the 25-byte payload |
| Mock result | HTTP 200; marker created; marker content `uid=0(root) gid=0(root) groups=0(root)` |
| Sink-level replication | native-compiled C replica of `_system`, run as root under `unshare --uts` on a cloud-hosted x86-64 Linux host |
| Replica result | three marker-producing vectors and one clean control |
| Not performed | no live-device HTTP request, no device-side capture, no firmware emulation |

The recorded end-to-end output includes these lines:

```
[*] payload: 'a;id>/tmp/tew825_marker;#' (25 bytes, <= strncpy 32)
[+] POST /apply.cgi -> HTTP 200
[+] RCE CONFIRMED: marker created
[+] marker content: uid=0(root) gid=0(root) groups=0(root)
[+] uid=0(root) -> root RCE achieved
```

The sink-level replication implemented the `_system` behavior as `snprintf(buf, fmt, arg); system(buf)`, compiled it natively on a cloud-hosted x86-64 Linux host, and ran it as root under `unshare --uts`. The record states that the UTS namespace isolation prevents a hostname change from affecting the host. The replica used a C-level reproduction of the same one-format-then-`system` shape that the device helper disassembly shows (`vsprintf(buf, fmt, ap); system(buf)`). The record's vectors are:

```
vector 1  a;id>/tmp/tew825_marker;#       -> uid=0(root) gid=0(root) groups=0(root)
vector 2  a;whoami>/tmp/tew825_marker2;#  -> root
vector 3  a$(id>/tmp/tew825_marker3)#     -> uid=0(root) gid=0(root) groups=0(root)
control   normalhost                      -> no marker
```

The three positive vectors differ in the command body: `id`, `whoami`, and a sub-shell command substitution. The record uses the sub-shell vector to show that the executed text is not limited to one fixed command. The control is the load-bearing negative: a value with no shell metacharacters traverses the same handler and creates no marker, so the marker is attributable to the injected command rather than to the surrounding template. The record's identity in the markers is `uid=0(root) gid=0(root) groups=0(root)`, matching the record's statement that the CGI interpreter runs as root and that the replication was run under root to mirror that identity.

Two boundaries must remain attached to this evidence. First, the end-to-end run is a localhost mock, not a device; the record's authenticated request path is established by disassembly, while the successful execution is established by the replica. Second, the record's sink-level replication is a C reproduction of the formatting and `system` behavior, not the device firmware itself. The record's note about a `%s` hostname seen after vector 1 attributes that value to an earlier non-isolated run, not to the isolated run, and records that the host hostname was restored. The record contains no live-device request or device-side capture to widen the evidence.

## 10. Reachability and Security Impact

The reachability of the finding has two recorded dimensions. The first is the authentication gate: the main listener's exception list does not include `/apply.cgi`, and `sym.get_access` fails closed. The second is the post-install condition: `do_apply_cgi_now` returns early only when `uci_safe_get("cameo.cameo.setup_wizard_rt")` is empty, and the default `/etc/config/cameo` sets `option setup_wizard_rt '1'`. The handler therefore proceeds on a normal installed device. The install-wizard handlers `do_wizard_wan_*` are separate first-install paths and excluded; this handler is not one of them.

The attack position is therefore an administrator session on the management interface, reachable over the network listener reported on ports 80 and 443. The record does not establish wide-area exposure of that listener; the advisory does not claim it. The CVSS Attack Vector is Network because the interface is a network service, and the privilege requirement is High because the session is required. The conditional captive-portal path on port 12250 is not the default and is rejected as the headline, as stated in section 3.

The security impact recorded by the evidence is arbitrary command execution under root. The markers in the sink-level replication contain `uid=0(root) gid=0(root) groups=0(root)`, and the record states that `/www/cgi/ssi` runs as root. The `whoami` vector returns `root`, and the sub-shell vector shows that the command can be arbitrary. The attacker's position changes from holder of a settings session to a root command executor on the device. The record does not test persistence, credential exfiltration, effects on attached hosts, radio behavior or hardware; none of those is claimed.

The credential requirement defines the affected population: administrators on the management interface, and anyone who has obtained an administrator session by other means. The record's impact is a privilege escalation from management-plane access to shell access under root. It does not require a default credential, a memory-corruption primitive, a user interaction or a race. The benign control in the replication also shows that the surrounding handler does not create a marker on a normal hostname, so the impact is properly attributed to the injected command.

## 11. Fix Recommendations

The record contains no vendor response, no fixed firmware and no vendor statement, so no patch is claimed. The following recommendations address the recorded chain.

1. Do not build a shell command from the hostname value. Replace the `_system` call with an argument-array execution interface, or write the hostname through a direct interface that does not involve a shell. The record's chain depends on the second parse performed by `/bin/sh`; removing the shell removes that parse.
2. Validate the hostname at the point of storage as well as at the point of use. A strict allowlist for the characters and length the product permits is safer than a length-limited copy, and the allowlist should reject values that could be interpreted after a second parse. The recorded `strncpy` with 32 bytes is a length limit, not sanitization.
3. Do not treat UCI as a trust boundary. The value arrives through a POST field and is stored in configuration, but the sink must treat it as attacker-controlled. The record confirms the POST-to-UCI-to-`uci_safe_get` round trip.
4. Drop the privileges of the CGI interpreter. The record states `/www/cgi/ssi` runs as root; a dedicated non-root identity would not eliminate the injection but would limit what a successful injection can do.
5. Keep the management interface on trusted networks, change any default administrator credential, and restrict `/apply.cgi` to administrators who need it while a fixed build is unavailable. The record notes a separate default-credential state; that is not the injection vector, but it is an additional reason to manage the management plane carefully.
6. Add a regression test that posts the recorded `a;id>/tmp/tew825_marker;#` payload and a benign hostname, asserts that the benign value is stored normally, and asserts that no command marker is created. The record's own control `normalhost` is the model for the negative half of that test.

## 12. CWE

The recorded classification is CWE-78, Improper Neutralization of Special Elements used in an OS Command. The chain fits the class directly: a value supplied by a request is stored and later placed, without neutralization, into a command string that is passed to `system()`. The value is not an argument from an argument array; it is part of the command string that `/bin/sh -c` parses. The recorded payload uses `;` to terminate the `echo a` command and start `id>/tmp/tew825_marker`, and the sub-shell variant uses `$()` to prove arbitrary command substitution. That is command injection by the ordinary definition.

The neutralization gap is the missing restriction on shell metacharacters between the UCI read and the `_system` call. The `strncpy` length of 32 bounds the size of the value but does not change its characters; the record's payload fits within that bound. The fixed format string does not protect the sink because the hostname is inserted at `%s` and then passed to a shell. The `_system` helper's `vsprintf` followed by `system` supplies no escaping layer. The record's benign control confirms that ordinary hostnames do not trigger the injection, which isolates the metacharacter handling as the defect.

The record assigns no other class to this chain. It separately notes a default-credential state and calls that a CWE-798 matter, not the vector; that note is outside this classification. The finding's recorded class is CWE-78, and its recorded identifier state is no identifier assigned.

---

Written by the 0day Rubbish Research Team.
