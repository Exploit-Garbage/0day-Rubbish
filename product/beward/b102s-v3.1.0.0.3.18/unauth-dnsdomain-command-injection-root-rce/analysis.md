# BEWARD B102S IP camera FW v3.1.0.0.3.18 - Unauthenticated DDNS dnsdomain Command Injection to Root

## 1. Overview

The subject of this analysis is the BEWARD B102S, a network camera that identifies itself in its
web banner and firmware as the "B series H.264 IP Server". It is built on the Hi3518
system-on-chip and runs firmware FW v3.1.0.0.3.18. The device exposes an administrative web
plane on TCP port 80. The banner the record captured from that service is
`IPCamera-Webs/2.5.0 PeerSec-OpenSSL/3.1.3-OPEN`, and the application layer is a GoAhead server
whose vendor actions are registered under the `/webs/` prefix. One of those actions is
`netDDNSCfgEx`, dispatched by an HTTP POST to `/webs/netDDNSCfgEx` from the device's own DDNS
configuration form, `web/en/netddns.asp`.

The finding is a single-path command injection. The action takes the form field `dnsdomain` and
places it, unquoted, into a format string that the firmware's `ix3000` binary (the on-device
name `/usr/run`) prepares and gives to `system()`. The format string is

```
ez-ipupdate -a 0.0.0.0 -h %s -S qdns -u %s:%s &
```

Because `system()` runs the assembled string through `/bin/sh -c`, the value is parsed by a
shell after the firmware has already interpolated it. The record shows that the shell
metacharacters that make the injection possible survive every layer of the HTTP and form
handling, and that a semicolon, a backtick or a `$( )` substitution in `dnsdomain` produces a
root-owned marker. The authentication boundary is not merely absent in theory: the recorded
unauthenticated POST is answered with a redirect to `/netddns.asp`, the product's success
redirect, while sibling actions answer unauthenticated requests with a redirect to
`/relogin.asp`.

The research record documents the execution environment in detail, and that environment sets
the boundary of what this advisory claims. The target was the extracted firmware run under
`qemu-arm-static` inside a `chroot` at `/root/bw102s/c13arm`, inside a private namespace created
with `unshare -mnuip --fork --map-root-user`. The guest was ARMv5TE soft-float with uClibc; the
private network namespace contained `lo` and a dummy `eth0` at `192.168.1.100/24`. This is an
emulated device instance, not a physical camera. The record further states that the product
binary was not altered: `ix3000` retained md5
`78a0e1cf87ea77b319dd0860033829f8` and mode `4755`, no hex or binary patch was applied, and no
authentication, routing or sink branch was changed. The gate controls described in section 3
were re-run around the successful runs.

The conclusion the record supports is precise: an unauthenticated HTTP request to
`/webs/netDDNSCfgEx` carrying a `dnsdomain` value of the shell-breakout form causes a
root-context `execve("/bin/sh", ...)` whose argv contains the attacker's text, and the output
of the injected command can be written into the web root and retrieved over HTTP. The record
does not claim code execution on any host other than the camera, and it preserves a failed
control path (the `ntpHost` investigation) that was deliberately not counted.

The rest of this document follows the evidence in the order in which the record establishes it:
the boundary, the surface, the sink, the source, the data flow, the payload, the dynamic
verification, reachability and impact, and finally the fixes and the CWE classification.

## 2. Vulnerability Summary

| Item | Value established by the research record |
|---|---|
| Vendor | BEWARD |
| Product | B102S IP Camera, "B series H.264 IP Server" |
| Version analyzed | FW v3.1.0.0.3.18 |
| Platform | Hi3518, ARMv5TE, uClibc |
| Web stack | GoAhead web plane; banner `IPCamera-Webs/2.5.0 PeerSec-OpenSSL/3.1.3-OPEN` on port 80 |
| Handler binary | `ix3000` (on-device `/usr/run`), 3,544,148 bytes, md5 `78a0e1cf87ea77b319dd0860033829f8`, mode `4755` |
| Vulnerable action | `netDDNSCfgEx`, reached by `POST /webs/netDDNSCfgEx` |
| Source | `dnsdomain` form field; the same format string also consumes `dnsregname` and `dnspassword` |
| Sink | `system("ez-ipupdate -a 0.0.0.0 -h %s -S qdns -u %s:%s &")` at `0x27c147` |
| Breakout | `;`, backtick and `$( )` are accepted; single quote truncates, newline is rejected by the form parser |
| Execution identity | `uid=0(admin) gid=0(admin) groups=0(admin)` in the recorded markers |
| Authentication | Unauthenticated: the `/webs/netDDNSCfgEx` handler processes the `dnsdomain` value without a session |
| Primary CWE | CWE-78 |
| Published score | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8 (Critical) |
| Identifier | no identifier assigned |

The mechanics are short enough to state in one paragraph. `POST /webs/netDDNSCfgEx` is
dispatched by the GoAhead action named `netDDNSCfgEx`. The action obtains `dnsdomain` with the
web framework's variable getter and copies it into the DDNS configuration structure. The
configuration is saved, and the DDNS task then builds the `ez-ipupdate` command from the
configuration fields. The first `%s` takes `dnsdomain`. That field is not quoted in the format
string, and the command ends with `&`, so the intended command is backgrounded. A value such as
`1;LC_ALL=C id>/web/en/<marker>.htm 2>&1;echo X` turns the backgrounded `ez-ipupdate` line into
three shell segments, and the middle segment writes the marker.

The record's preconditions are equally narrow. The device's TCP port 80 must be reachable.
The attacker sets `provider=1` and `ckddns=1` in the same POST, so the DDNS feature does not
need to be enabled beforehand. No cookie, no `Authorization` header, no username and no password
are used. No man-in-the-middle position is needed, and no localhost-only or internal service is
in the chain. The record also notes that the product responds to a successful DDNS save by
running `sync && reboot`; that is a side effect of the trigger, not a precondition.

A second observation from the source belongs in this section because it affects how the finding
should be counted. The record identifies `dnsregname` and `dnspassword` as feeding the `-u %s:%s`
slots of the same format string. Those fields are the same root cause as `dnsdomain`, and the
record deliberately merges them instead of counting additional vulnerabilities. The published
package therefore presents the `-h` argument as the primary source but describes the full
format string, and does not inflate the finding into three issues.

The verification boundary needs to stay visible even in the summary. The successful evidence is
dynamic execution in a `qemu-user`/`chroot` device instance. It consists of marker files with a
`uid=0` identity, `qemu -strace` lines that show the payload inside `/bin/sh -c` argv, and HTTP
readback of the marker. It is not evidence collected from a physical camera, and the record
makes no claim that a physical camera was driven. That distinction is not a hedge about the
vulnerability's existence; it is a statement about which part of the chain was observed in the
emulated target and which part was established by reading the extracted firmware and its
configuration.

## 3. Authentication Boundary

The entire finding depends on who can reach the DDNS action. The record answers that question
with dynamic requests rather than with a static reading of a routing table. It compares the
DDNS action with actions the device clearly protects. The decisive signal is the redirect
target, because a status code alone is ambiguous in this web plane.

| Unauthenticated request | Recorded result | Meaning |
|---|---|---|
| `GET /log0.asp` | `401` | protected control |
| `GET /` | `302` to `login.asp` | authentication redirect control |
| `POST /webs/netRTSPCfgEx` with `a=1` | `302` to `/relogin.asp` | protected control |
| `POST /webs/netWIFICfgEx` with `a=1` | `302` to `/relogin.asp` | protected control |
| `POST /webs/netDDNSCfgEx` | `302` to `/netddns.asp` | action executed, success redirect |
| `POST /webs/umanageCfgEx` | `302` to `/umanage.asp` | configuration action reachable without a session |
| `POST /webs/sysTimeCfgEx` | `302` to `/systime.asp` | configuration action reachable without a session |
| `GET /systime.asp` | `200` with stored configuration | configuration readable without a session |

The contrast is the argument. The security handler is running: without it the protected
controls would not return `401` or send the caller to `/login.asp` or `/relogin.asp`. The DDNS
action nevertheless returns the success redirect `/netddns.asp`, and that redirect is the
product's post-save page for the action. The record treats this as the PRG (post/redirect/get)
success semantics of the action. In the exploit run the response to the DDNS POST was described
by the client as a final status of `200` at `http://127.0.0.1/netddns.asp`, which is the
redirect followed by the HTTP client; the `Location` was `netddns.asp`.

The record also documents the product's default administrator login. A request of the form
`GET /webs/httplogin?username=admin&password=admin` returned `200` with
`<html><body><level>4</level></body></html>`, and the product logged `@@@admin login!!!`. The
response did not issue a cookie, and the HTTP/1.0, no-keep-alive behaviour made the session
non-cookie and non-connection-bound by observation; the record suggests, without proving it,
that the session is keyed by address or an internal table. This information is included for
completeness and to identify the product's intended login surface. It is not part of the
finding: the DDNS exploit used no credential, no cookie and no default password, and the record
states explicitly that the finding does not depend on the default credential.

The record's authentication class is therefore: Unauthenticated: the `/webs/netDDNSCfgEx`
handler processes the `dnsdomain` value without a session. This is also the reason the CVSS
`PR` metric is `N` in the rating discussion in sections 2 and 10. Every exploit run in the record reran the
gate controls before and after the injection and observed `/log0.asp` = `401`, `/` = `302` to
`/login.asp`, and `netRTSPCfgEx` = `302` to `/relogin.asp`, with zero markers on those controls.
No authentication switch was widened, no session was forged, and no route was weakened. The
research record's own wording for this is that the gate was not dismantled.

The record also demonstrates that the configuration write is real rather than a discarded
parse. As a sanity check on the same unauthenticated surface, it wrote `ntpHost` through
`POST /webs/sysTimeCfgEx` and observed the product log change from a sync against
`time.nist.gov` to a sync against the attacker-supplied host. That is a separate non-RCE path
and is not counted as a finding; it is cited here because it shows that an unauthenticated
request to this web plane reaches runtime configuration state. The DDNS action was tested on
that same boundary.

## 4. Attack Surface

The attack surface is the camera's administrative HTTP service on TCP port 80. The web
application has a GoAhead action dispatcher, and its configuration operations are named with
the `*CfgEx` convention under `/webs/`. The DDNS form in the firmware,
`web/en/netddns.asp`, posts to `/webs/netDDNSCfgEx`. The record enumerated the form fields as
`ckddns`, `datamapport`, `dnsdomain`, `dnspassword`, `dnsregname`, `dnsregname2`, `dnssrvport`,
`dnssrvurl`, `interval`, `outcfg_frm`, `provider` and `webmapport`. The exploit uses
`provider`, `ckddns`, `dnsregname`, `dnspassword`, `interval`, `dnssrvport`, `dnssrvurl` and
`dnsdomain`.

Two of the form fields are enabling controls rather than data. `provider` and `ckddns` must be
set to the enabling state for the DDNS task to run; the record observes that setting them to
`1` is sufficient to trigger the update task. `outcfg_frm` and `textfield` are described by the
record as JavaScript noise fields. The useful observation for an attacker is that all of these
values are supplied by the same request: there is no separate authenticated "enable DDNS" step.
The unauthenticated request can carry the enable bits and the payload together.

The record's vulnerability scope includes `dnsregname` and `dnspassword` because they occupy
the other two slots of the same `sprintf()` format string. It keeps `dnsdomain` as the primary
source because that the `-h` placement was the demonstrated path. From an attack-surface
perspective, the entire `ez-ipupdate` command construction is the relevant surface: the three
fields `dnsdomain`, `dnsregname` and `dnspassword` are all attacker-influenced, and no part of
the format string is quoted.

The surrounding web plane is extensive. The record shows that only some of the configuration
actions are protected by `websSecurityHandler`. `netRTSPCfgEx` and `netWIFICfgEx` send
unauthenticated callers to `/relogin.asp`. `netDDNSCfgEx` sends them to `/netddns.asp`,
`umanageCfgEx` to `/umanage.asp`, and `sysTimeCfgEx` to `/systime.asp`. The record additionally
names `netLANCfgEx` and `netNASCfgEx` as actions exposed without that handler. The DDNS finding
is therefore one instance of a broader gap in which configuration actions are registered
without the protection the vendor applied to other actions. The package does not count those
other paths as vulnerabilities unless the record establishes a sink; it records the gap because
it is the same authentication boundary that this finding relies on.

The surface is not limited by authentication, but it is limited by reachability. The recorded
precondition is TCP port 80. The camera's web service binds `:80` and advertises itself with
the banner above. The record's lab instance used `127.0.0.1` inside the private network
namespace; the equivalent production request is a normal remote HTTP POST. The record contains
no claim about a wide-area management path, a cloud relay or a NAT traversal mechanism. An
attacker needs a network position from which the camera's HTTP port is reachable, and that is
the whole network condition.

## 5. Sink Identification

The sink is in `ix3000`, whose on-device path is `/usr/run`. The binary is 3,544,148 bytes and
is an ARM executable with `Version5 EABI`, `Tag_CPU_arch v5TE`, and the dynamic loader
`/lib/ld-uClibc.so.0`. The firmware starts it from `etc/init.d/rcS` at the end of that script,
in a command sequence that loads the `load3518` component and then starts `/usr/run` in the
background, without a user switch, a `su` wrapper or a `nobody` drop. The file is mode `4755`
(`-rwsr-xr-x`), so the process retains root even where a drop might otherwise have been
attempted. The record reads the live process's `/proc/<pid>/status` and finds
`Uid: 0 0 0 0` and `Gid: 0 0 0 0`.

The decisive string is at offset `0x27c147`:

```
ix3000 (= /usr/run) 3,544,148 bytes, ARM Version5 EABI, Tag_CPU_arch v5TE, /lib/ld-uClibc.so.0, mode 4755
md5 78a0e1cf87ea77b319dd0860033829f8
0x27c147  ez-ipupdate -a 0.0.0.0 -h %s -S qdns -u %s:%s &
```

The record lists companion strings recovered from the same area of the binary:
`DDNS Configuration`, `outNetDDNSCfgEx`, `netDDNSCfgEx`, `ddns_cgi`, `DdnsName=%s`,
`DdnsPass=%s`, `DdnsMapWebPort=%d`, `mvddns-update-%s %s [] (by hhdigital)` and
`SS_MVDDNS_RequestEntry: CMD_UPDATE %s (%x %s)`. Those strings are useful because they place
the format string inside the DDNS subsystem rather than in an unrelated code path. The record
also notes the `mvddns`/`hhdigital` naming as an OEM clue, and does not use that clue to claim a
different vendor or a wider set of affected products.

The injection property is a direct consequence of quoting. `-h %s` has no quotes around the
conversion, and the command is terminated with `&`, so the shell receives the assembled text as
one `-c` string. The record's own conclusion is that this is the opposite of the common
"unquoted variable but not injectable" case: this is a real injection, established by
`strace`. The shell parses `;`, the backtick and `$( )` as syntax, and the command after the
operator runs in the same `sh -c` invocation. The `-u %s:%s` slots are built from the same
format string, which is why the record merges `dnsregname` and `dnspassword` into the root
cause.

The executable path that follows the format string is `system()`. The record's dynamic
evidence is a `qemu -strace` capture in which the injected text appears inside the argv of
`execve("/bin/sh", ...)`:

```
379 execve("/bin/sh",{"/bin/sh","-c","ez-ipupdate -a 0.0.0.0 -h 1;id>/web/en/m_semi.txt;echo X -S qdns -u 1:1 &", ...})
387 execve("/bin/sh",{"/bin/sh","-c","sync && reboot &",NULL}) = 0
```

The second line is the product's post-save reboot. The record notes that it comes from the
product itself, not from the payload. It also notes a consequence that matters for evidence
collection: the injected `ez-ipupdate` command and the `id` segment are followed by a reboot a
few seconds later, so the window in which a marker can be retrieved is short. The PoC in this
package races that window by starting a retrieval thread before the POST.

The missing `ez-ipupdate` client is not a mitigation. The product log recorded
`/bin/sh: ez-ipupdate: not found`; the shell still parses and executes the segments around the
failed command, which is why the semicolon payload works. The record treats that error as
additional evidence that the shell was invoked and attempted the command, not as a reason to
downgrade the finding.

## 6. Source Identification

The source is the HTTP form field `dnsdomain` of the action `netDDNSCfgEx`. The firmware form
`web/en/netddns.asp` declares the action with `action="/webs/netDDNSCfgEx"`, and the field
names were enumerated from that form. `dnsdomain` feeds the `-h` conversion in the
`ez-ipupdate` string. The record also identifies `provider` and `ckddns` as the enable fields
and notes that they must be set to `1` in the same request for the DDNS task to trigger.

At the source boundary the record tested the server's character handling. The survey had 15
character classes, all sent unauthenticated, and it used the `outcfg_*.value` output of
`GET /systime.asp` plus the runtime log as two read-back oracles. The result is the table that
defines the usable payload surface:

| Test input class | Stored and passed to command | Triggered execution |
|---|---|---|
| baseline `ntp-base.aa_bb-cc.dd` | yes | not applicable |
| `;`, `|`, `&`, backtick, `$( )`, `>`, space, `"` | yes, verbatim | yes for `;`, backtick and `$( )` |
| single quote `'` | no, truncated to a prefix | no |
| newline, CR/LF | no, whole value rejected by the form parser | no |

The record is explicit that the newline result is not a designed filter. The form parser rejects
the value containing a newline, leaving only a prefix; that is a parsing side effect, not a
security control. The single-quote result is likewise described as truncation by the form
handling. The server-side path itself has no filter: the log shows the raw `;`, backtick and
`$( )` forms arriving in `szDdnsDomain`, and the same values reaching the command. The only
limiting characters the record observed are therefore incidental to how the form parser handles
them, not an allowlist.

The payload must still be valid for the device's shell. The web server's root filesystem has a
busybox environment, and the record's failed experiments established one practical constraint:
an environment-variable assignment prefix is only valid on a simple command in busybox ash, and
a construct such as `LC_ALL=C { a; b; }` is a syntax error. The working form prefixes each
simple command separately, for example
`LC_ALL=C id>f 2>&1;LC_ALL=C uname -a>>f 2>&1`. That detail is included because a payload that
looks valid to a POSIX-shell reader can silently produce a zero-byte marker under the device's
ash. It does not change the injection class; it changes the shape of the command that is
executed.

The record's source-side conclusion is that `dnsdomain`, `dnsregname` and `dnspassword` all
reach the same `sprintf()` construction. It uses `dnsdomain` as the representative field and
merges the other two under the same root cause. The source-identification section in the
research record also notes that the `provider` and `ckddns` fields have to be set, which is why
an attacker does not need a prior configuration step.

## 7. Data Flow

The record's data-flow account is anchored in product logs, not only in static reconstruction.
The following is the chain as the source describes it:

```
POST /webs/netDDNSCfgEx (dnsdomain=<payload>)
  -> GoAhead websDefineAction("netDDNSCfgEx") -> websGetVar("dnsdomain")
  -> SS_PARAM_SET_NETAPP_DDNS_CONFIG
  -> SS_FLASH_SaveParam / WriteParam(/config/param/myparams)
  -> SS_DDNS_Task
  -> sprintf("ez-ipupdate -a 0.0.0.0 -h %s -S qdns -u %s:%s &")
  -> system() -> execve("/bin/sh", {"/bin/sh","-c","ez-ipupdate ... -h <payload> ... &"})
  -> uid 0
```

The corresponding log lines in the record are `SS_PARAM_SET_NETAPP_DDNS_CONFIG` with
`dwDdnsType` and `szDdnsDomain`, `Start SS_DDNS_Task(pid=...)`, and `DDNS UP:<domain> ,<n>`. The
record uses these as ground truth that the value reached the DDNS task. It also shows the raw
payload in the log, which is evidence that the parser did not strip the metacharacters before
the task used them.

The save step is important for two reasons. First, the record logs
`SS_FLASH_SaveParam` and `WriteParam(/config/param/myparams)`, which places the value in the
device's configuration store, not just in a temporary HTTP buffer. Second, the save is followed
by the product's `sync && reboot`; the record observes this in the same `strace` capture that
contains the injected `execve`. That explains both the short retrieval window and the observed
side effect on a real device. The exploit package's marker is written into the persistent web
root, and the record's evidence manifest records the marker after the run.

A second, independent observation in the record supports the claim that unauthenticated writes
land in runtime configuration: an unauthenticated `POST /webs/sysTimeCfgEx` with
`ntpHost=NTPTESTB.example.com` changed the product log from a sync against
`time.nist.gov` to a sync against `NTPTESTB.example.com`, with a timezone change. The record
describes this as a sanity check on the unauthenticated write path. The NTP path later became
a negative result because the value was consumed by an internal SNTP client rather than a
`system()` call; that negative is discussed in section 9.

For the DDNS path, the record's reachability finding is taint-reach rather than a transitive
claim. The request, the value, the `system()` call and the `execve` occur in the same request
flow, and the marker is created in that flow. The measured trigger timing is that
`SS_DDNS_Task` runs about two to five seconds after the POST. The product's own reboot then
arrives. The record calls the forensic window short and describes the PoC as racing it with a
concurrent polling thread.

## 8. Exploit Construction

The request has the ordinary shape of a DDNS configuration POST. The record's key fields are a
`provider` of `1`, a `ckddns` of `1`, `dnsregname=user1`, `dnspassword=pass1`, `interval=60`,
`dnssrvport=80`, `dnssrvurl=example.com` and the payload in `dnsdomain`. The content type is
`application/x-www-form-urlencoded`. The recorded request carried no `Authorization` header and
no `Cookie` header. One captured request is:

```
POST /webs/netDDNSCfgEx HTTP/1.1
Content-Type: application/x-www-form-urlencoded

provider=1&ckddns=1&dnsregname=user1&dnspassword=pass1&interval=60&dnssrvport=80&dnssrvurl=example.com&dnsdomain=1%3BLC_ALL%3DC+id%3E%2Fweb%2Fen%2Fp92474273.htm+2%3E%261%3Becho+X
```

The payload shape is one of the three standard shell breakouts. The record's tested forms are:

```
1;CMD;echo X
1`CMD`
1$(CMD)
```

The semicolon, the backtick and `$( )` each produced a marker with the same `uid=0` content. A
representative payload that writes command output into the web root is
`1;LC_ALL=C id>/web/en/<marker>.htm 2>&1;echo X`. The record's HTTP readback retrieved
`uid=0(admin) gid=0(admin) groups=0(admin)` from `GET /p92474273.htm`. The injected text in the
`strace` line is `1;id>/web/en/m_semi.txt;echo X`, which shows the same structure with a
different marker name.

The package's PoC follows the recorded script. It sends the form with the enabling fields and
the payload, uses a marker path under `/web/en/`, and starts its retrieval loop before the POST
because the product may reboot a few seconds after the save. It performs the two gate controls
(`GET /log0.asp` and an unauthenticated `POST /webs/netRTSPCfgEx`) before the exploit so that
the operator can see that the security handler is active while the DDNS action still accepts
the request. Its payload namespace is the DDNS `dnsdomain` field only; it does not demonstrate
`dnsregname` or `dnspassword`, and it does not claim to.

The record's own exploitation output makes the limit of the evidence clear. In one run the
command string was `id; uname -a`, but only the `id` output was retrieved. The record explains
that the injection was followed by the product's own `sync && reboot` and that the second
command did not have time to write. The `id` segment had already landed and was retrieved. That
is a statement about the timing window, not about the injectability of the second segment. The
PoC's marker approach is arranged to write a single output file in the earliest segment, which
makes the evidence less dependent on the window.

The package's PoC is deliberately marker-only. It writes the identity output to a web-root
file and fetches it back; it does not overwrite configuration, delete files, disable services
or otherwise perform a destructive action. That matches the record's demonstration and keeps
the reproduction within the minimum evidence needed to show execution as root.

## 9. Dynamic Verification

The record's verification environment is a firmware extraction run under emulation. The
deployment form is `unshare -mnuip --fork --map-root-user` plus
`chroot /root/bw102s/c13arm` plus `qemu-arm-static`. The guest is ARMv5TE soft-float with
uClibc. The private namespace provides `lo` and a dummy interface `eth0` with `192.168.1.100/24`.
The target process is `ix3000` from `/usr/run`; the record records it as mode `4755`,
`Uid: 0 0 0 0`, `Gid: 0 0 0 0`, `Groups: 0`. The HTTP listener is `:80` with the banner
`Server: IPCamera-Webs/2.5.0 PeerSec-OpenSSL/3.1.3-OPEN`. The attacking client is Python in the
same network namespace and targets `http://127.0.0.1:80`. There are no credentials in the
request.

The environment has more supply than a bare binary execution. The record lists the missing
device nodes, a libc-free shim for `libcrypto.so.1.0.0`, a soft-float ARM `libgcc_s.so.1`, the
vendor's own busybox `v1.23.1` as `/bin/sh`, the dummy interface, and an inert `reboot`/`halt`.
The record describes those as environment supply, not product changes. The device nodes were
needed for the hardware clock path; the shim provided `round`, SHA-1, base64 and RC4 behaviour
needed by the firmware; the vendor busybox supplied the shell applets. The record states that
`ix3000`'s md5 and mode stayed unchanged throughout, that no hex or binary patch was applied,
that no authentication switch was widened, and that the gate controls were re-run in every
round.

The decisive dynamic evidence has three parts. The first is the marker. A marker file was
written into the persistent web root, not a tmpfs, and contained
`uid=0(admin) gid=0(admin) groups=0(admin)`. The record also retrieves that marker over HTTP,
which demonstrates remote readback rather than only on-device visibility. The second is the
`strace` line quoted in section 5, which shows the payload inside the `-c` argument of
`execve("/bin/sh", ...)`. The third is the process identity: the `ix3000` process is `Uid: 0`
and the marker itself is `uid=0`.

The record's marker matrix is:

| Payload class | Result |
|---|---|
| semicolon | marker present, `uid=0` |
| backtick | marker present, `uid=0` |
| `$( )` | marker present, `uid=0` |
| newline | absent; the form parser rejected the whole value |
| gate control | zero markers; `/log0.asp` `401`, `/` `302` to `/login.asp`, `netRTSPCfgEx` `302` to `/relogin.asp` |
| benign domain controls | zero markers; log shows only `DDNS UP:` for `ctrl-benign.example.com`, `benign1.example.com`, `pool.ntp.org` |

The benign control is important. It shows that a normal DDNS domain value does not produce a
marker, so the marker is not a background artefact of the harness. The gate control is
important for the opposite reason: it shows that the successful requests did not come from a
widened authentication setting. The record states that each exploit was bracketed by the gate
checks and that the checks produced zero markers.

The record also preserves a negative result that was not counted. A separate test wrote
`ntpHost` through the unauthenticated `sysTimeCfgEx` path. The value reached the product, but
the marker was not produced. The record's investigation found that the value was consumed by
an internal SNTP client, and that adding an empty `/config/smallapp/ntp` helper did not produce
any `system()` trace. The research record therefore judged that trigger unreachable and
declined to count it or to describe the action as hardened. This negative is stated here so
that the successful DDNS result is not generalized into a claim about every unauthenticated
configuration field. The record's discipline on this point is a useful boundary: an
unauthenticated write is not by itself an unauthenticated command execution.

The record's verification boundary, stated in its own terms, is therefore: dynamic evidence
from a firmware instance executed under `qemu-user` and `chroot`, with the product binary
unmodified and the authentication gate controls re-run; not a test on physical camera hardware.
The record explicitly notes that `/root/bw102s/c13arm` is a chroot, that the network namespace is
private, and that the target address is `127.0.0.1`. Those details are what make the marker
evidence meaningful, and they are the details a reader should use when comparing this finding
with a field test.

## 10. Reachability and Security Impact

The record characterizes the DDNS finding as taint-reach. The unauthenticated HTTP POST, the
form value, the `system()` construction and the `execve` are in the same request flow. The
record observes the execution in the same flow and retrieves the marker over HTTP. It does not
claim reachability through a chain of unrelated services, and it does not rely on a localhost
helper, a Redis instance, a container service or a man-in-the-middle position. The only
network precondition is that the device's TCP port 80 is reachable. The published CVSS vector
reflects this: `AV:N`, `PR:N`, `AC:L`, `UI:N`.

The measured timing is a practical constraint on exploitation rather than a barrier. The DDNS
task runs about two to five seconds after the POST, and the product's `sync && reboot` follows
the save. A single request therefore writes the marker and then causes the device to restart.
The record describes the device as repeatably exploitable; on a real device the visible effect
of a successful trigger includes one reboot. The PoC accounts for this by starting the
retrieval loop before sending the POST and by using a persistent web-root path.

The security impact is root command execution on the camera. The record's markers show
`uid=0(admin) gid=0(admin) groups=0(admin)`. That identity is reachable because the web process
runs as root and because the `ix3000` file is mode `4755`. The record also shows the command's
output being written into the web root and read back over HTTP. A root command channel on a
network camera has the ordinary consequences of root within that device: access to the
configuration and files the web process can read, the ability to modify the web content, the
ability to alter service state, and the ability to affect availability. The record demonstrates
the execution and the readback; the broader consequences follow from the demonstrated `uid=0`
authority and are stated as consequences of that authority, not as separately tested actions.

The confidentiality impact includes the configuration material that the DDNS action itself
writes to `/config/param/myparams`. The integrity impact includes the web root that the record
proves writable through the injected command and the configuration state that the same web
plane manages. The availability impact includes the reboot side effect that the product itself
performs and the general authority of root over services and files. This is why the CVSS
impact sub-score is `C:H/I:H/A:H`.

The scope boundary of the finding is the B102S image analyzed. The record reports no other
product merged into this root cause, and this package does not claim that other BEWARD models or
other firmware versions are affected. It also does not claim an escape from the camera to
attached hosts, a persistence mechanism that survives firmware reinstallation, or any
memory-corruption primitive. Those claims would require evidence the record does not contain.

The identifier status is also part of the boundary. The source record names no CVE, and this
package therefore states that no identifier is assigned. It does not infer an identifier from
the vendor, the product or the date, and it does not imply that a vendor assignment exists.

## 11. Fix Recommendations

The source record's fix direction is to remove the shell from the path rather than to extend a
blocklist. The recommendations below follow that direction and are scoped to what the record
establishes about the construction.

1. Replace the `system()` construction with an argument array and an `execv()`-family call.
   The current format string is assembled and then handed to a shell; a direct `execve()` of
   the `ez-ipupdate` binary with separate argv entries would not give the shell a parser to
   re-interpret `dnsdomain`, `dnsregname` or `dnspassword`. The record identifies the
   `system()` call plus the trailing `&` as the root cause.

2. If a shell must remain in the short term, constrain the domain value to the syntax a
   hostname actually needs and quote it correctly. The record suggests an RFC 1035 hostname
   allowlist of `[A-Za-z0-9.-]` with a length limit of 253 and no consecutive dots, plus
   single-quote wrapping with escaping of any literal single quote. The current path has no
   server-side filter; the record's survey found the metacharacters arriving verbatim.

3. Cover every `/webs/*CfgEx` action with the security handler. The record shows
   `netRTSPCfgEx` and `netWIFICfgEx` protected, while `netDDNSCfgEx`, `umanageCfgEx`,
   `sysTimeCfgEx`, `netLANCfgEx` and `netNASCfgEx` are not. Fixing only the DDNS action would
   leave the same authentication gap on the other configuration actions, including the
   unauthenticated administrator-password change path.

4. Treat the unauthenticated password-change action as part of the same defect family.
   `POST /webs/umanageCfgEx` is recorded as reaching `/umanage.asp` without a session. A
   mitigation that only changes the administrator password does not close the DDNS finding
   while the configuration actions remain sessionless.

5. Run the web service without root and remove the setuid bit. The record shows `etc/init.d/rcS`
   starts `/usr/run` as root with no drop, and the binary is mode `4755`. A non-root web
   process with only the capabilities it needs would not fix the command injection but would
   reduce what the injection yields.

6. Replace the external `ez-ipupdate` command with an in-process DDNS client. The record notes
   that the client binary was absent from the analyzed image and that the shell still executed
   the injected segments. The command-string construction, not the client's presence, is the
   exposure.

7. Add a handler-level regression test for `;`, backtick and `$( )` in `dnsdomain`, and assert
   rejection before the command is constructed. The record's three successful marker runs and
   its benign-domain control give the test both a positive and a negative case.

8. Until a fixed firmware exists, restrict TCP port 80 to trusted management hosts. The record's
   exploit needs only reachability to that port and does not depend on a credential.

## 12. CWE

The classification is CWE-78, Improper Neutralization of Special Elements used in an OS Command
("OS Command Injection"). The fit is direct. The `dnsdomain` value comes from an HTTP form and
is interpolated into an operating-system command string that is executed through `system()`;
the shell interprets the metacharacters, and the resulting command runs with the web process's
root identity. The record's three injection classes - semicolon, backtick and `$( )` - are the
standard special elements of that CWE, and the `-u %s:%s` slots show that the same construction
also takes `dnsregname` and `dnspassword`.

No second CWE is assigned. The research record does not classify the path as a memory-safety
issue, an authentication bypass by itself, or a code-injection issue in a managed runtime.
The missing authentication check is a separate access-control condition that makes the command
injection remotely unauthenticated; the record records it as the authentication boundary and
does not turn it into an additional vulnerability count. The identifier field of this package
is therefore CWE-78, and there is no CVE identifier: no identifier assigned.
