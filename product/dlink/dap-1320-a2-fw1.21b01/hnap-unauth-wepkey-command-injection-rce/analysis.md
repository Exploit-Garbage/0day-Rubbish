# D-Link DAP-1320 Wireless N300 Range Extender A2 FW 1.21B01 - HNAP Unauthenticated WEP Key Command Injection

## 1. Overview

### Overview of the finding

The D-Link DAP-1320 is a Wireless N300 range extender. This research covers hardware revision A2, firmware
1.21B01, described in the record as a QCA MIPS 32-bit big-endian build with uClibc 0.9.30. The web plane is
lighttpd 1.4.28 running as root, the CGI entry points are handled by /bin/ssi (about 231 KB), and /bin/cli
and /sbin/rc complete the configuration machinery. HNAP is the SOAP action interface: an HTTP POST to
/hnap.cgi carries a SOAPAction header that selects an action, and each action's handler receives an XML
instance document.

The chain recorded in the source is five steps long. An unauthenticated SetAPClientSettings action stores a
raw WEP key. An unauthenticated SetDeviceSettings action commits nvram and signals rc. The rc wireless
apply path sees a wlan1_security value containing the substring wep and calls fcn.00405170. That function
selects wlan1_wep128_key or wlan1_wep64_key and formats an iwconfig command line. _system formats the string
with vsprintf and passes it to system(), so /bin/sh parses the key again; backticks, a $( ) container or a
statement separator execute at shell parse time before iwconfig validates the key. The record's C13 sink
replication confirms both the ascii and factory hex branches with markers containing uid=0(root) gid=0(root)
groups=0(root).

The record contains two corrections that any reading must preserve. First, SetWLanRadioSecurity writes
wlan0_* nvram keys, while the rc sink always reads wlan1_* keys; the wlan0 key branch is dead code, so
SetAPClientSettings is the effective setter. Second, the hex branch's MIPS delay slot at 0x405394 loads the
raw key buffer unconditionally, so the factory default hex display mode is injectable even though the
branch select itself depends on the display value.

Verification boundary, stated exactly: the dynamic work runs the device's own firmware binaries. The HTTP
entry proof uses the real lighttpd, mod_graph_auth, mod_cgi, /bin/ssi, /bin/cli and /sbin/rc binaries as a
full stack under qemu-mips big-endian user-mode with binfmt_misc, chroot and network/mount namespace
isolation. The lighttpd configuration is the device-equivalent production configuration, including the
shipped /etc/conf.d/graph_auth.conf with its except_paths list, the original cgi.assign rules and
session_dir /tmp/graph, and the stack starts with no session state. The sink proof is a separate C13
replication in an isolated netns: the exact rc command string is executed, a prefixed echo first
demonstrates that the backticks are re-parsed, iwconfig's absent binary (exit 127) does not prevent the
injected command from running, and the markers record uid=0(root) gid=0(root) groups=0(root). No physical
DAP-1320 was driven during verification. The final segment that would connect nvram persistence to the rc
read and system() execution cannot be run in the same qemu-user environment because it has no /dev/nvram
kernel driver (the ioctl and mmap character device returns ENOSYS). The record closes the chain with three
independently deterministic segments: unauthenticated HTTP setter acceptance with a recorded write attempt
under strace, a static all-chain analysis of the raw value with no sanitization, and the dynamic sink
injection in both branches. This boundary is carried into the advisory rather than smoothed over.

### Overview of the product, platform and web stack

The firmware image is DAP1320A2_FW121B01.bin, a uImage with an LZMA kernel at 0x40 and a Squashfs 4.0
LZMA1 filesystem at 0xD0000 (590 inodes). The record notes that the standard unsquashfs failed with "lzma
uncompress failed" and that sasquatch produced the rootfs (9.7 MB, 393 files). The web architecture
recorded in the analysis is:

```
lighttpd 1.4.28 :80 (root)
  mod_auth: auth.require only "/HNAP1/" Basic (user=admin); /hnap.cgi is outside that prefix
  mod_graph_auth: session file /tmp/graph/<client-IP>_allow, timeout default 60s, utime renewal
    allow if except_paths prefix hits OR mod_auth authed_user OR access("/www"+uri) fails
  mod_cgi cgi.assign:
    .htm/.xml/.txt/generic .cgi -> /bin/ssi
    hnap.cgi/tr069.cgi/widget.cgi/save_configure.cgi -> /bin/sh wrapper -> /bin/ssi
```

The session gate deserves separate attention because it is the reason the HNAP endpoint is not simply
protected by mod_auth. lighttpd's mod_auth protects only the "/HNAP1/" URL prefix with Basic authentication
(user=admin). The mod_graph_auth module is a separate session gate with a per-client session file at
/tmp/graph/<client-IP>_allow, a default 60-second timeout renewed by utime, and an allow rule that accepts
any of: an except_paths prefix hit, an authenticated mod_auth user, or an access("/www"+uri) failure. The
vendor's shipped /etc/conf.d/graph_auth.conf is included unconditionally by modules.conf and lists 49
except_paths entries, including "/hnap.cgi" => "" and "/HNAP1/" => "/hnap.cgi", as well as /apply.cgi,
/widget.cgi, /tr069.cgi, /wifi_ssid_key.txt, /wps_default_pin.txt and /uplink_info.xml. The record concludes
that the unauthenticated HNAP surface is the vendor's shipped design.

The HNAP dispatch chain performs no authentication of its own. A POST to /hnap.cgi reaches the ssi main,
which dispatches POST to do_ssc(0x4056a0). The current_user and user_username nvram values are both empty
when no one is logged in, so the session comparison short-circuits. The POST plugin table maps "/hnap.cgi"
to handler 0x409ce8; the GET path at 0x409c90 executes execv("/bin/cgi", ["cgi", "hnap_main"]). The
cgi_tool_main lookup table at 0x436720 resolves hnap_main at 0x416bcc; hnap_main at 0x416bd0 reads
SOAPACTION through getenv (the record notes the quoted form and a strncpy length-minus-one strip of the
trailing quote), reads stdin up to CONTENT_LENGTH (at most 0x1000), and calls do_xml_mapping at 0x416868.
That function matches the action name after "/HNAP1/" in SOAPACTION against a tuple table at 0x44545c with
49 handlers. The record states that hnap_main, do_xml_mapping and the per-action handlers have no auth,
challenge or cookie check, and that a separate full disassembly of 0x416bcc-0x416e8c confirms only a
CONTENT_LENGTH check.

The record's dynamic observations match this architecture: GetDeviceSettings returns a complete SOAP
response, SetAPClientSettings with a 26-byte backtick Key returns REBOOT, SetDeviceSettings returns REBOOT,
and StartFirmwareDownload is processed; all are HTTP 200 real SOAP responses and none is rewritten to a
login page.

### Overview of public-record independence

The record's independence section distinguishes this chain from named prior disclosures. CVE-2015-2050 /
VU#184100 is described as a DAP-1320 RevAx (<1.21b05) firmware-update command injection requiring a MITM
precondition; the record describes a different root cause, sink and trigger, and notes this project
separately reproduced that known n-day and did not count it. CVE-2019-17505 is described as a partial
unauthenticated web-interface issue (uplink_info.xml information disclosure) on A2-V1.21; it corroborates an
unauthenticated exposure background but contains no RCE and no HNAP setter. CVE-2025-1538/1539 is described
as naming a DAP-1320 1.00 /dws/api/set_ws_action plus replace_special_char surface on another firmware line;
the analyzed binary has zero string hits for dws, storagein and set_ws_action, which the record treats as a
different code surface. The record also states that a search for "SetAPClientSettings" combined with DAP-1320
on exploit-db, GitHub and NVD returned no hits. No identifier is assigned to this chain.

### Overview of adjacent findings outside this advisory

The record lists additional findings in the same product that are explicitly not merged into this entry: a
pre-authentication stack overflow in the mod_graph_auth session gate, the known firmware-update n-day
reproduction, an unauthenticated information-disclosure family, a candidate unbounded write in the XML
decoder and in body accumulation, a guarded WPS hostapd path, a broader unauthenticated nvram-write surface,
and a high-confidence candidate in SetNetworkSettings. They are recorded as separate items; this advisory
addresses only the HNAP WEP-key command-injection chain above.

## 2. Vulnerability Summary

### Vulnerability Summary table

| Item | Value established by this research |
|---|---|
| Vendor | D-Link |
| Product | DAP-1320 Wireless N300 range extender |
| Affected version | A2, FW 1.21B01 |
| Platform | QCA MIPS 32-bit big-endian, uClibc 0.9.30 |
| Web stack | lighttpd 1.4.28 (root), /bin/ssi (about 231 KB), /bin/cli, /sbin/rc |
| Entry | POST /hnap.cgi; listed in graph_auth.except_paths; outside the /HNAP1/ prefix protected by mod_auth Basic |
| Vulnerable actions | SetAPClientSettings (WEP key setter) and SetDeviceSettings (commit and rc signal trigger) |
| Source | <Key> element of SetAPClientSettings, extracted by do_get_element_value, decoded by fcn.0041f774 |
| Gate | no character check; strlen(Key) must be 10 or 26 |
| Sinks | rc fcn.00405170 -> _system -> format "iwconfig ath%d enc s:%s [1]" or "iwconfig ath%d enc %s [1]" -> system() -> /bin/sh -c |
| Breakout | backtick, $( ) or statement separator in the raw key; 24 bytes inside backticks for a 26-byte key |
| Observed identity | uid=0(root) gid=0(root) groups=0(root) in C13 sink replication |
| Authentication | unauthenticated; no session, cookie, Authorization or CAPTCHA |
| Primary CWE | CWE-78 |
| Companion CWE | CWE-306 (recorded by the source for missing authentication) |
| Identifier | no identifier assigned |
| Published score | 9.8 Critical - CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |

### Vulnerability Summary mechanics

The handler sequence, as recorded, is:

```
POST /hnap.cgi
  SOAPAction: "http://purenetworks.com/HNAP1/SetAPClientSettings"
  <Key>`touch /tmp/dap1320_pwned`</Key>   (26 bytes)
  -> nvram_set("wlan1_wep128_key", raw value)
  -> nvram_set("wlan1_security", value containing "wep")
POST /hnap.cgi
  SOAPAction: "http://purenetworks.com/HNAP1/SetDeviceSettings"
  -> nvram_commit() + (killall -SIGHUP rc) &
/sbin/rc -> start_wlan -> _system("iwconfig ath1 enc %s [1]")
  -> /bin/sh re-parses the backticks -> command runs as root
```

Three decisions carry the finding. First, the Key extraction and the XML entity decoder provide no
sanitization: the extractor does no filtering, the decoder restores raw characters, and the only gate is a
length check of 10 or 26 bytes. Second, SetAPClientSettings does not commit; SetDeviceSettings, also
unauthenticated and needing no parameters, performs nvram_commit and signals rc. Third, rc formats the raw
key into an unquoted iwconfig command and _system passes that string to system(), so /bin/sh re-parses the
key and executes the injected command at parse time.

### Vulnerability Summary preconditions

1. Network access to the HNAP HTTP endpoint. No session, cookie, Authorization header or CAPTCHA is
   required, because /hnap.cgi is in the vendor's graph_auth.except_paths list and outside the /HNAP1/
   prefix that mod_auth protects.
2. A Key of exactly 10 or 26 bytes. The 26-byte path writes wlan1_wep128_key; the 10-byte path writes
   wlan1_wep64_key. A 26-byte Key leaves 24 bytes of shell text inside the backticks.
3. SecurityType WEP-OPEN or WEP-SHARED with Encryptions/string WEP-64 or WEP-128, so that wlan1_security is
   set to a value containing the substring wep. The record's SetAPClientSettings request supplies those
   fields.
4. A trigger request: SetDeviceSettings, which commits nvram and sends the rc signal, or the recorded
   alternative HNAP Reboot path that applies wireless configuration at boot.
5. The rc wireless apply path must run and select either display mode. The record's factory default is
   wlan1_wep_display = hex; the C13 replication also covers the ascii branch.

## 3. Authentication Boundary

### Authentication Boundary - what the gate is

The HNAP actions reach lighttpd through POST /hnap.cgi. lighttpd's mod_auth rule protects only the "/HNAP1/"
URL prefix with Basic authentication (user=admin); /hnap.cgi is outside that prefix. The actual session gate
is the custom mod_graph_auth module: a per-client session file at /tmp/graph/<client-IP>_allow, a default
60-second timeout renewed by utime, and an allow decision that passes if any of three conditions holds - an
except_paths prefix hit, an authenticated mod_auth user, or an access("/www"+uri) failure. The vendor's
shipped /etc/conf.d/graph_auth.conf is included unconditionally by modules.conf and lists 49 except_paths
entries. /hnap.cgi is one of them, with an empty value; /HNAP1/ is mapped to /hnap.cgi as well. The HNAP
dispatch chain inside /bin/ssi performs no auth, challenge or cookie check at the hnap_main, do_xml_mapping
or handler layers, and a separate full disassembly of 0x416bcc-0x416e8c confirms only a CONTENT_LENGTH
check.

### Authentication Boundary - what the chain does not do

- It does not defeat a session. The HNAP endpoint is outside the session gate by the vendor's own shipped
  configuration, so no session exists to bypass.
- It does not use default credentials or a credential leak. The attacker supplies no account and no secret.
- It does not require user interaction or a CAPTCHA. The record's request carries no cookie, no
  Authorization header and no CAPTCHA.
- It does not attack SOAP parsing, XML entity handling or transport security; it uses ordinary HNAP actions
  and receives HTTP 200 SOAP responses.

### Authentication Boundary - the dynamic evidence

| Request with no session, cookie or Authorization | Result recorded |
|---|---|
| POST /hnap.cgi GetDeviceSettings | HTTP 200 + complete SOAP response (OK) |
| POST /hnap.cgi SetAPClientSettings, Key = 26-byte backtick value | HTTP 200 + REBOOT (accepted) |
| POST /hnap.cgi SetDeviceSettings | HTTP 200 + REBOOT (trigger) |
| POST /hnap.cgi SetWLanRadioSecurity, Key = 23 bytes | HTTP 200 + ERROR (length-gate negative control) |
| GET /index.htm?x (non-whitelisted control) | session gate active; URI rewritten to login_real.htm |

The control row is the load-bearing negative: an ordinary page outside the exemption list is redirected to
login_real.htm, so the session gate is functioning and the HNAP acceptance is specific to the exempted
surface rather than a global failure of the gate.

### Authentication Boundary - why the boundary does not soften impact

There is no credential boundary on this chain to soften the impact. The endpoint is deliberately exempted
from the session gate, and the record's POC and dynamic runs send the two HNAP requests with no session
state. The security consequence is therefore not "an administrator can execute commands" but "a party that
can reach /hnap.cgi can execute commands." This is the condition recorded as CWE-306 alongside the command
injection. The fix must restore authentication to the HNAP actions, not merely harden a password.

## 4. Attack Surface

### Attack Surface - the web stack and dispatch model

The web plane is lighttpd 1.4.28 running as root, with /bin/ssi as the CGI monolith (about 231 KB), /bin/cli
and /sbin/rc. The cgi.assign rules route .htm/.xml/.txt and generic .cgi requests to /bin/ssi, and route
hnap.cgi, tr069.cgi, widget.cgi and save_configure.cgi through a /bin/sh wrapper to /bin/ssi. The HNAP
dispatch chain starts at the ssi main's POST path:

```
POST /hnap.cgi   (no cookie, no Authorization, no CAPTCHA)
  -> /bin/sh wrapper: PATH_TRANSLATED= PATH_INFO=/hnap.cgi /bin/ssi
  -> ssi main: REQUEST_METHOD=POST -> do_ssc(0x4056a0)
       current_user / user_username nvram compare: both empty when logged out -> short-circuit pass
       POST plugin table "/hnap.cgi" -> handler 0x409ce8 (GET handler 0x409c90 -> execv("/bin/cgi", ["cgi","hnap_main"]))
  -> cgi_tool_main -> lookup_subcmd table @0x436720 entry {hnap_main, 0x416bcc}
  -> hnap_main(0x416bd0) -> do_xml_mapping(0x416868) -> per-action handler
```

### Attack Surface - the effective setter correction

The record corrects one adjacent action that looks like a second setter:

```
SetWLanRadioSecurity -> wlan0_wep64_key / wlan0_wep128_key   (radio index string "0" at 0x42937c)
/sbin/rc wireless apply -> wlan1_wep64_key / wlan1_wep128_key (ifidx hardcoded 1; wlan0 key branch dead code)
```

SetWLanRadioSecurity writes wlan0_* keys, while the rc side always reads wlan1_* keys at a call site whose
ifidx is hardcoded to 1. The wlan0 key branch is dead code, so the effective setter for this chain is
SetAPClientSettings. The same record keeps SetWLanRadioSecurity in the dynamic negative-control table with
a 23-byte Key returning ERROR; that row is a length-gate check, not a second working setter.

### Attack Surface - components that narrowed out

- The mod_auth Basic rule covers only the /HNAP1/ prefix and does not protect /hnap.cgi; the shipped
  graph_auth.except_paths entry is the actual reason the HNAP endpoint is reachable.
- Non-whitelisted pages are still gated: GET /index.htm?x is rewritten to login_real.htm in the record, so
  the exemption is specific to the listed paths.
- The other recorded HNAP observations (GetDeviceSettings and StartFirmwareDownload) show the dispatcher is
  live but are not part of this chain. The chain uses SetAPClientSettings for the plant and
  SetDeviceSettings for the trigger.
- The record's adjacent findings (the mod_graph_auth pre-authentication stack overflow, the known
  firmware-update n-day reproduction, the information-disclosure family, the candidate decoder and body
  overflow issues, the guarded WPS hostapd path, the broader unauthenticated nvram-write surface, and the
  SetNetworkSettings candidate) are separate items and are not merged into this advisory.

## 5. Sink Identification

### Sink Identification - the rc command constructions

The rc sink is reached through the wireless apply path. The record's reconstruction is:

```
/sbin/rc: handler 0x401180 -> action_flags[0] = 1 -> start_wlan(0x4068e4)
  fcn.00406068(1): strstr(nvram_get("wlan1_security"), "wep") hit
    -> fcn.00405170(1, sec)
       key = nvram_get(sec contains "128" ? "wlan1_wep128_key" : "wlan1_wep64_key")
       if strcmp(nvram_get("wlan1_wep_display"), "ascii") == 0:
           _system("iwconfig ath%d enc s:%s [1]", 1, key)
       else:  // factory default: wep_display = hex
           _system("iwconfig ath%d enc %s [1]", 1, key)
_system (libsutil.so 0x38e0): vsprintf(buf520, fmt, ...) -> system(buf)
```

The exploit record places the factory hex branch at 0x4053a4-0x4053ac and the ascii branch at 0x405398.
Both formats interpolate the key without quotes, and both are executed through system(). Because the shell
performs substitution while it parses the whole command line, the injected command runs before the
surrounding iwconfig operation completes, and the iwconfig key-format check cannot prevent it.

### Sink Identification - the _system primitive

The disassembled _system is a formatting wrapper around system():

```
uint sym._system(char *string) {
    uchar auStack_214 [520];
    uVar1 = vsprintf(auStack_214, string, varargs);
    system(auStack_214);
}
```

There is no quoting, no escaping and no filtering between the format operation and the shell. The 520-byte
buffer is sized for the fixed command templates; the injected key text is carried as string data, not as a
length-bounded field, and the record does not describe a memory-safety boundary here.

### Sink Identification - the hex branch delay slot

The record resolves a disagreement about the factory default hex form at the instruction level:

```
0x405390  bnez v0, 0x4053a4      ; display != ascii -> hex branch
0x405394  addiu a2, sp, 0x20     ; delay slot, executed unconditionally: RAW key buffer
```

The MIPS delay slot at 0x405394 loads the raw key buffer unconditionally. The hex format string has two
placeholders, for ifidx as a1 and the key as a2, so the factory default hex state passes the raw key into
system() as well. The record's C13 hex replication reproduces that exact string and obtains uid=0, so the
hex branch is not a theoretical path.

### Sink Identification - injection timing and execution identity

The injection executes at shell parse time. In the C13 replication, iwconfig is absent (exit 127), yet the
injected id command still produces its marker; the record notes that a failed iwconfig key validation only
affects iwconfig's own error, not the already-executed substitution. The device's lighttpd, rc and cli
components run as root (lighttpd_base.conf sets server.username="root"), which is why the C13 markers
contain uid=0(root) gid=0(root) groups=0(root). The chain contains no memory corruption and no
transport-layer defect; the defect is the gap between a length-only gate and the shell parser.

## 6. Source Identification

### Source Identification - the parameter and its gates

The source is the <Key> element of the SetAPClientSettings instance document. The recorded handler flow is:

```
SetAPClientSettings (do_set_ap_client_settings_to_xml, ssi 0x420300)
  Key = do_get_element_value(body, dst, "Key")          extractor 0x416e90, zero filtering
  fcn.0041f774(dst)                                     XML entity decoder, raw bytes survive
  if strlen(Key) == 10:  nvram_set("wlan1_wep64_key",  Key)
  elif strlen(Key) == 26: nvram_set("wlan1_wep128_key", Key)
  else: return
  SecurityType=WEP-OPEN|WEP-SHARED, Encryptions/string=WEP-64|WEP-128
    -> nvram_set("wlan1_security", <value containing "wep">)
```

The extractor at 0x416e90 performs strstr/strchr boundary handling and a memcpy of the raw value; the record
describes it as zero filtering. The XML entity decoder fcn.0041f774 restores the transport-layer entity
encoding - &amp; to &, &quot; to a double quote, &apos; to a single quote, &lt; to <, &gt; to > - and passes
the backtick, semicolon, pipe, dollar sign, parentheses and space through byte-for-byte. The net effect is
no sanitization. The handler then enforces only a length check:

| Key length | nvram target |
|---|---|
| 10 bytes | wlan1_wep64_key |
| 26 bytes | wlan1_wep128_key |
| any other length | return |

The <Key> length gate is the only input control recorded on this path. The record's C13 replication and the
recorded exploit run both use a 26-byte Key of the form "`touch /tmp/dap1320_pwned`", leaving 24 bytes of
shell text between the backticks. A 10-byte Key leaves 8 bytes of shell text for the same construction. The
record notes that longer command text can be staged with repeated short requests that append to a file,
followed by a final short execute request.

### Source Identification - no character-set or hex validation

The record states that the length gate has no character-set or hexadecimal check. The value is written as a
raw nvram string. The XML decoder is not a validator: it converts entity encoding back to raw characters
and explicitly passes the shell-relevant bytes. The <Key> length is therefore the only constraint the
attacker must respect, and the injected shell text can use backticks, a $( ) container or statement
separators without any transformation by the product.

### Source Identification - the trigger parameter is empty

SetDeviceSettings is recorded as accepted with an empty parameter set, so the trigger request carries no
attacker-controlled value to validate. The action's tail calls hnap_rc_app_restart (0x417308), which
performs nvram_commit and then forks and executes:

```
execlp("/bin/sh", "-c", "(killall -SIGHUP rc) &")
```

The rc daemon registers the same handler 0x401180 for SIGHUP, SIGINT, SIGUSR1 and SIGCHLD, so the record
notes the chain is unaffected by which of those signals is used. The recorded alternative trigger is HNAP
Reboot, which calls system("reboot -d 5 &") and whose boot-time rc main sets action_flags[0] = 1, causing the
wireless configuration to be applied.

## 7. Data Flow

### Data Flow - end to end

The end-to-end data flow is a two-request sequence with a re-parse at the sink:

```
attacker
  |
  |  HTTP POST /hnap.cgi (no session)
  |  SOAPAction: SetAPClientSettings
  |  Key = `touch /tmp/dap1320_pwned`  (26 bytes)
  v
/bin/sh wrapper -> /bin/ssi -> hnap_main -> do_xml_mapping -> SetAPClientSettings handler
  do_get_element_value (zero filter) -> fcn.0041f774 (XML entity decode, raw)
  strlen gate: 26 -> nvram_set("wlan1_wep128_key", raw key)
  SecurityType/Encryptions -> nvram_set("wlan1_security", wep value)
  |
  |  HTTP POST /hnap.cgi (no session)
  |  SetDeviceSettings (empty body)
  v
hnap_rc_app_restart: nvram_commit + (killall -SIGHUP rc) &
  |
  v
/sbin/rc handler 0x401180 -> start_wlan -> fcn.00405170
  key = nvram_get("wlan1_wep128_key")  (raw)
  factory hex: _system("iwconfig ath%d enc %s [1]", 1, key)
  ascii:       _system("iwconfig ath%d enc s:%s [1]", 1, key)
  |
  v
vsprintf -> system -> /bin/sh -c -> backticks re-parsed -> command runs
```

### Data Flow - properties worth naming

- The taint never crosses a memory-safety boundary. It is string data carried from the SOAP element to the
  nvram value, to the formatted command, to the shell. There is no overflow in this chain.
- The decisive re-parse is performed by the component the product itself invokes: _system calls system(),
  which invokes /bin/sh -c. It is the product's own execution interface for both sink formats.
- Both display modes are live. The record's factory default is hex, and the C13 hex replication and the C13
  ascii replication both prove execution. An operator fix that only changes the display mode would not
  close the chain.
- The trigger is separate from the plant. SetAPClientSettings does not commit, and SetDeviceSettings does
  not carry the Key. The chain therefore needs both requests, and an authentication fix that covers only
  one of them is incomplete.
- The injection needs no malformed document, no timing condition and no specific client. The request is an
  ordinary HNAP SOAP call.

## 8. Exploit Construction

### Exploit Construction - the shipped PoC

The PoC for this advisory is exploit/dlink_dap1320_hnap_wepkey_poc.py. It is adapted from the recorded
exploit script and is a marker-only, two-request HNAP client: standard library only, --target and --port
arguments, a default target of 192.0.2.10, a default port of 80, a --marker path (default
/tmp/dap1320_pwned) and a --dry-run mode that prints the two SOAP bodies. It wraps the marker command in
backticks and refuses to send unless the resulting 26-byte Key matches the wep128 length gate. It validates
the marker path as a plain marker path and does not expose an arbitrary command argument.

```
python3 exploit/dlink_dap1320_hnap_wepkey_poc.py --target 192.0.2.10 --port 80 --dry-run
```

The recorded exploit run used the original script against 127.0.0.1:8081 with
--cmd "touch /tmp/dap1320_pwned"; the target in that run was the local qemu harness. This advisory's PoC
keeps the same two-action sequence and the same 26-byte payload budget but limits the payload to a marker
file.

### Exploit Construction - request shape

The first request is:

```
POST /hnap.cgi HTTP/1.0
Host: <target>
SOAPAction: "http://purenetworks.com/HNAP1/SetAPClientSettings"
Content-Type: text/xml; charset=utf-8
Content-Length: <n>

<?xml version="1.0" encoding="utf-8"?>
<soap:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><SetAPClientSettings xmlns="http://purenetworks.com/HNAP1/"><RadioID>RADIO_2.4GHz</RadioID><Enabled>true</Enabled><SSID>uplinkap</SSID><SecurityType>WEP-OPEN</SecurityType><Encryptions><string>WEP-128</string></Encryptions><Key>`touch /tmp/dap1320_pwned`</Key></SetAPClientSettings></soap:Body></soap:Envelope>
```

The second request carries SetDeviceSettings with an empty body. The script's SOAPAction uses the quoted
HNAP1 form, as the record's hnap_main parsing expects, and the Content-Length covers the XML body.

### Exploit Construction - payload engineering

The payload is a 26-byte Key of the form "`touch /tmp/dap1320_pwned`". The record's payload budget is strict:
a 26-byte Key leaves 24 bytes of shell text inside the backticks, and a 10-byte Key leaves 8. The record
notes that backticks, $( ) and statement separators are all available because the XML decoder passes them
unmodified and the sink does not quote the key. The PoC uses the 26-byte WEP-128 path because it provides
the larger command budget; both the C13 hex and ascii replications use the same construction.

### Exploit Construction - what the PoC deliberately does not do

- It does not brute-force, guess or collect credentials. No credential is sent because the HNAP chain is
  unauthenticated.
- It does not send an arbitrary command. Its only payload is a marker-file creation; the trigger is the
  required SetDeviceSettings request.
- It does not install persistence, open an interactive channel, or read the target filesystem.
- It does not attempt destructive operations. The marker path is validated, and the default target is the
  documentation address 192.0.2.10.
- It does not claim the marker is present: it reports the two HTTP responses and leaves out-of-band
  verification to the operator, matching the record's documented verification boundary.

## 9. Dynamic Verification

### Dynamic Verification - environment and method

| Element | Recorded value |
|---|---|
| Verification method | The device's own firmware binaries running as a qemu-mips big-endian user-mode stack with binfmt_misc, chroot and network/mount namespace isolation |
| Stack | lighttpd 1.4.28, mod_graph_auth, mod_cgi, /bin/ssi, /bin/cli, /sbin/rc |
| Configuration | Device-equivalent production lighttpd configuration: shipped /etc/conf.d/graph_auth.conf with except_paths, original cgi.assign, session_dir /tmp/graph, started with no session state |
| HTTP segment | Two-request exploit run (plant and trigger), length-gate controls, and the session-gate control |
| Sink segment | C13 replication in an isolated netns, both the ascii and factory hex command strings |
| Intermediate segment | strace of the setter driving cgi hnap_main |
| Physical device | None driven; the record's devices are firmware binary stacks under emulation |

### Dynamic Verification - HTTP setter and trigger

The two-step exploit run produced HTTP 200 for both requests. Step 1's SetAPClientSettings result was
REBOOT: the 26-byte backtick Key was accepted and entered the nvram_set flow. Step 2's SetDeviceSettings
returned REBOOT, which the record ties to nvram_commit plus the killall -SIGHUP rc trigger. The run's
stdout ends with an out-of-band verification instruction (marker file or callback listener); it does not
read a marker back from a physical device. The record's length-gate controls returned ERROR: 13 bytes in
the technical analysis and 23 bytes in the exploit run, while 10-byte and 26-byte keys were accepted. The
23-byte row is SetWLanRadioSecurity, which the technical analysis separately corrects to the wlan0_* dead
branch; the effective setter remains SetAPClientSettings.

### Dynamic Verification - the C13 sink replication

The decisive sink evidence is the C13 replication. The record executed the exact rc command strings in an
isolated netns, with the payload fixed as a literal and passed only through the sink's own sh -c string:

```
ascii branch (C13), isolated netns:
  sh -c "iwconfig ath1 enc s:`id>/tmp/C13_PWNED2`x [1]"
  -> /tmp/C13_PWNED2 = "uid=0(root) gid=0(root) groups=0(root)"

factory hex branch (C13), isolated netns:
  sh -c "iwconfig ath1 enc `id>/tmp/C13_HEX_PWNED`ab [1]"
  -> /tmp/C13_HEX_PWNED = "uid=0(root) gid=0(root) groups=0(root)"
```

The record's echo-prefix step first displayed the re-parsed command line, proving that the backticks are
interpreted by the shell. iwconfig is absent in the isolated environment (exit 127), and the markers still
appear, so the injection does not depend on iwconfig's success. The ascii branch is listed at 0x405398 and
the hex branch at 0x4053a4-0x4053ac in the exploit record.

### Dynamic Verification - the intermediate strace segment

The record also runs the setter path under strace, with the device's cgi hnap_main binary. It observes the
nvram write attempt and the restart child:

```
11x open("/dev/nvram", O_RDWR) + ioctl(3, 0x40044b01, ...) = -1 ENOSYS
response write(1, ..., 538) = <SetWLanRadioSecurityResult>REBOOT
fork + nanosleep child
```

The 11 open/ioctl attempts are the real nvram_set/commit execution path; they fail with ENOSYS because the
qemu-user harness has no /dev/nvram kernel driver (the ioctl and mmap character device is absent). The
response write and the fork/nanosleep child show that the handler accepted the 26-byte backtick Key and
reached the restart path. This segment establishes the write attempt and the trigger, not persistence.

### Dynamic Verification - the residual gap, stated exactly

The record is explicit about the remaining gap. The qemu-user environment has no /dev/nvram kernel driver
(ioctl and mmap character device, ENOSYS), so the final sequence - nvram_set persists the key, rc reads it
back, and system() executes the command - cannot be connected in one environment. The source closes the
chain with three independently deterministic segments: the unauthenticated HTTP setter and trigger
acceptance, the raw-value no-sanitization analysis along the full static chain, and the dynamic sink
injection in both branches. The difference from a physical device is the presence of the nvram driver; the
record states that the logic path is the same. No physical DAP-1320 was driven, and this advisory does not
claim a single live-device HTTP-to-marker run.

### Dynamic Verification - negatives, stated

- No end-to-end HTTP-to-marker run on device hardware is recorded for this chain.
- No persistence across reset or reflash, no radio-firmware effect and no memory-corruption primitive was
  tested or is claimed.
- No firmware version other than A2 FW 1.21B01 was analyzed for this chain.
- No second setter is claimed: SetWLanRadioSecurity targets wlan0_* keys and is the dead branch on the rc
  side; the effective setter is SetAPClientSettings.

## 10. Reachability and Security Impact

### Reachability

The entry point is an HTTP POST to /hnap.cgi, a network service in the device's management web plane. The
record's dynamic harness reaches it over TCP (the exploit run used 127.0.0.1:8081 against the local
qemu harness), and no session, cookie, Authorization header or CAPTCHA is required. The record does not
establish that an unmodified device answers on a wide-area interface, and this advisory does not claim
that. What the record does establish is that a party able to reach the HNAP service can send both actions
without any credential or user interaction. The reachability condition is therefore the HNAP endpoint's
network exposure, not an account.

### Security impact

The impact is command execution as root on the range extender. The C13 replication produced markers
containing uid=0(root) gid=0(root) groups=0(root) in both sink branches, and the device's lighttpd, rc and
cli components are recorded as running as root. The attacker who reaches the HNAP service can plant the
raw WEP key and trigger the rc apply without a session. The 26-byte Key leaves 24 bytes of shell text, and
the record notes that longer command text can be staged through repeated short requests that append to a
file before a final execute request. The chain therefore converts an unauthenticated HNAP request pair
into arbitrary root shell text on the device. The chain contains no memory corruption, no transport-layer
defect and no reliance on a login screen, CAPTCHA or user interaction.

### What is not claimed

- No escape from the device to attached hosts, no persistence across reset or reflash, and no radio-firmware
  behavior are claimed.
- No behavior on hardware revisions other than A2 or firmware builds other than 1.21B01 is claimed.
- No wide-area exposure of the management plane is claimed; the record does not map physical interfaces.
- No CVE identifier is claimed for this chain.

## 11. Fix Recommendations

1. Restore authentication on the HNAP actions. Remove /hnap.cgi and the /HNAP1/ mapping from
   graph_auth.except_paths, and make the HNAP action dispatcher require a valid session. The 49-entry
   exemption list should be audited as a class, since any other listed path carries the same exposure.
2. Validate the Key by an allowlist for the selected encoding: hex characters for hex display, the
   intended character set for ascii display, with the 10-byte and 26-byte lengths enforced. The length-only
   gate is the recorded control and it does not restrict shell metacharacters.
3. Remove the shell from the wireless apply path. Do not build an iwconfig command line and pass it to
   _system(); use an execve-family call with an argument vector, or the wireless interface API, so no shell
   parses the key. This closes the class at the sink rather than at the character gate.
4. If a shell must remain for one release, quote every interpolated value with literal-quote escaping and
   add a post-construction assertion that the command string contains no shell substitution characters.
   The current XML decoder and length gate provide no such protection.
5. Fix both actions together. SetAPClientSettings does not commit and SetDeviceSettings does not carry the
   Key; a patch that authenticates only one of them leaves the other step available.
6. Reduce the web stack's privilege. lighttpd, rc and cli run as root in the image; run the CGI under a
   dedicated unprivileged identity and grant only the resources the configuration path needs. This does
   not fix the injection, but it caps what an injected command can reach.
7. Add regression tests at the HNAP boundary: a sessionless POST to /hnap.cgi must be rejected, and a Key
   containing a backtick, a $( ) container, a semicolon and a pipe must be rejected by the key gate or
   produce no shell execution. Cover both the ascii and factory hex display modes and both the 10-byte and
   26-byte length paths.
8. Until a fix is available, treat A2 FW 1.21B01 as unpatched and restrict network reachability to the HNAP
   service to trusted networks. Monitor HNAP SetAPClientSettings and SetDeviceSettings traffic for
   out-of-normal activity. This advisory makes no claim that a vendor patch is available.

## 12. CWE

### CWE - classification rationale

- CWE-78 (Improper Neutralization of Special Elements used in an OS Command, OS command injection) is the
  primary class. The attacker-controlled Key reaches an iwconfig command line created by string
  interpolation, and the shell that system() invokes re-parses the key; backticks, $( ) or a statement
  separator become executed command text. Every element of the chain - the unquoted interpolation into the
  iwconfig format, the _system-to-system execution interface, and the backtick-based breakout - is exactly
  this class.
- CWE-306 (Missing Authentication for Critical Function) is recorded alongside CWE-78 by the source. The
  HNAP actions are placed in the vendor's shipped graph_auth.except_paths, mod_auth Basic protects only the
  /HNAP1/ prefix, and the hnap_main/do_xml_mapping/handler layers perform no authentication check. That
  missing authentication is why the command injection is reachable without a session; it is the access
  condition for the primary CWE-78 sink.
- The length gate and the XML entity decoder are not input validation in the CWE-20 sense; the record does
  not classify this chain as CWE-20. The XML decoder restores raw characters, and the length check accepts
  the shell-relevant bytes. The applicable classification is the command-injection sink plus the missing
  authentication at the HNAP boundary.
- No CVE identifier is claimed for this chain; the record's public search for the action name returned no
  matching record, and the chain is distinguished from the prior DAP-1320 disclosures described in the
  overview.
