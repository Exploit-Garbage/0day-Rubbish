# D-Link DAP-1320 Wireless N300 Range Extender A2 FW 1.21B01 - HNAP Unauthenticated WEP Key Command Injection

Advisory: https://0day-rubbish.com/blog/hnap-unauth-wepkey-command-injection-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

The D-Link DAP-1320 is a Wireless N300 range extender. The build analyzed in this research is hardware
revision A2, firmware 1.21B01: a QCA MIPS 32-bit big-endian image using uClibc 0.9.30. Its management web
plane is lighttpd 1.4.28 running as root, with the firmware's CGI entry points handled by /bin/ssi, a
roughly 231 KB monolith, and with /bin/cli and /sbin/rc as further configuration components. HNAP is the
device's SOAP action interface: an HTTP POST to /hnap.cgi carries a SOAPAction header that selects an
action, and the action's handler receives an XML instance document. The shipped /etc/conf.d/graph_auth.conf,
included unconditionally by modules.conf, places /hnap.cgi in graph_auth.except_paths with an empty value
inside a 49-entry exemption list. lighttpd's mod_auth Basic protection covers only the /HNAP1/ URL prefix
and does not cover /hnap.cgi. The HNAP endpoint therefore answers without a session, and the record
identifies this unauthenticated surface as the vendor's shipped configuration rather than a bypass.

The vulnerable action is SetAPClientSettings, whose handler do_set_ap_client_settings_to_xml reads the
<Key> element with do_get_element_value. The record describes that extraction as zero-filtering
strstr/strchr boundary handling plus a memcpy of the raw value. The value then passes through the XML
entity decoder fcn.0041f774, which restores XML entities to raw characters and passes the backtick,
semicolon, pipe, dollar sign, parentheses and space through byte-for-byte; the net effect is no
sanitization. The only remaining gate is a length check: a 10-byte Key is written to wlan1_wep64_key, a
26-byte Key to wlan1_wep128_key, and any other length returns. There is no character-set check and no
hexadecimal validation. Setting SecurityType to WEP-OPEN or WEP-SHARED with Encryptions/string WEP-64 or
WEP-128 causes wlan1_security to be set to a value containing the substring wep. The same record corrects
an adjacent handler: SetWLanRadioSecurity writes wlan0_* keys, while the rc side always reads wlan1_*, so
SetAPClientSettings is the effective setter.

SetAPClientSettings does not commit the configuration; the record says the payload remains in the nvram RAM
cache. A second unauthenticated action, SetDeviceSettings, accepts an empty parameter set and runs
hnap_rc_app_restart: nvram_commit is followed by a fork and
execlp("/bin/sh", "-c", "(killall -SIGHUP rc) &"). The rc daemon registers the same handler for SIGHUP,
SIGINT, SIGUSR1 and SIGCHLD, and the record notes that the chain does not depend on which of those signals
is used. When the wireless configuration is applied, start_wlan reaches fcn.00405170 with the raw key. If
wlan1_wep_display is ascii, the command is built as "iwconfig ath%d enc s:%s [1]"; in the factory default
hex state it is built as "iwconfig ath%d enc %s [1]". Both forms interpolate the key unquoted. The _system
helper in libsutil.so is a vsprintf into a 520-byte buffer followed by system(), with no quoting, escaping
or filtering. /bin/sh therefore parses the key a second time: a backtick, a $( ) container or a statement
separator in the key executes at shell parse time, before iwconfig's own key-format validation. A 26-byte
Key leaves 24 bytes of shell text inside the backticks.

- Component: the HNAP actions SetAPClientSettings and SetDeviceSettings behind POST /hnap.cgi, handled by
  /bin/ssi through the /bin/sh wrapper, with the configuration applied by /sbin/rc
- Sink: the rc command constructions "iwconfig ath%d enc s:%s [1]" and "iwconfig ath%d enc %s [1]",
  executed through _system (vsprintf then system) and therefore through /bin/sh -c
- Source: the <Key> element of SetAPClientSettings, extracted by do_get_element_value and returned raw by
  the XML entity decoder fcn.0041f774
- Sanitization: length only (10 or 26 bytes) and no character-set or hex check; the XML decoder explicitly
  passes shell-relevant bytes such as backtick, semicolon, pipe, dollar and parentheses
- Authentication: the HNAP endpoint is listed in the shipped graph_auth.except_paths; mod_auth Basic covers
  only the /HNAP1/ prefix, so the action chain runs without a session or credential
- Identifier: no identifier assigned; the record's search for "SetAPClientSettings" with DAP-1320 on
  exploit-db, GitHub and NVD returned no hits
- Verification boundary: the device's own firmware binaries were run as an emulated qemu-mips big-endian
  stack; the HTTP segment proved unauthenticated setter and trigger acceptance, the sink segment proved
  both rc branches execute injected commands as uid=0, and the final nvram-to-rc segment could not be
  connected in the same environment because the qemu-user harness lacks a /dev/nvram kernel driver (ioctl
  and mmap character device, ENOSYS)

The dynamic record separates the evidence into three independently deterministic segments. In the HTTP
harness, GetDeviceSettings returned a complete SOAP response, SetAPClientSettings with a 26-byte backtick
Key returned REBOOT, and SetDeviceSettings returned REBOOT, all without a session; a control GET
/index.htm?x was rewritten to login_real.htm, showing that the session gate was active for ordinary pages.
The recorded exploit run reached both steps with HTTP 200; its negative length controls, 13 bytes in the
technical analysis and 23 bytes in the exploit run, returned ERROR, while 10-byte and 26-byte keys were
accepted. In the sink harness, the exact rc command strings were executed in an isolated netns and both the
ascii and factory hex forms created markers containing uid=0(root) gid=0(root) groups=0(root). The final
link, in which nvram_set persists the key, rc reads it back and system() executes the command, is
established by the static raw-write chain and the dynamic sink result rather than by a single live-device
run. No physical DAP-1320 was driven during verification.

## CVSS Score

- Score: 9.8 Critical - `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- Attack Vector: Network - the entry point is an HTTP POST to the HNAP CGI service; no physical access and
  no local-only interaction is required by the recorded chain. The record does not claim that the
  unmodified device answers on a wide-area interface
- Attack Complexity: Low - two ordinary HNAP requests with fixed payloads; no race, no timing window, no
  memory-corruption groom and no multi-step state machine beyond the setter and trigger
- Privileges Required: None - the HNAP endpoint is shipped in the graph_auth exempt list and the dynamic
  record shows the full chain of accepted setter and trigger requests without a cookie, an Authorization
  header or a CAPTCHA; the attacker supplies no account and no secret
- User Interaction: None - no victim action is involved; the attacker sends both requests
- Scope: Unchanged - the injected command runs inside the device, within the authority of the component
  whose interface was abused; no crossing into another security authority is claimed
- Impact C/I/A: all High - root command execution on the range extender, with the sink replication
  producing uid=0 markers
- CWE: CWE-78 primary (OS command injection); the record also records CWE-306 for the missing
  authentication of the HNAP surface
- Arithmetic: ISS = 1 - (1-0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119; Exploitability =
  8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.887043; sum 9.760162, rounded up to 9.8

Why Privileges Required is None, stated explicitly: the record's authentication section is the
load-bearing evidence. The vendor's shipped graph_auth.conf lists /hnap.cgi in graph_auth.except_paths, and
lighttpd's mod_auth Basic rule covers only the /HNAP1/ prefix. The HNAP dispatch chain in /bin/ssi performs
no auth, challenge or cookie check at the hnap_main, do_xml_mapping or handler layers; the session-gate
comparison short-circuits because both current_user and user_username are empty when logged out. The
dynamic table shows GetDeviceSettings, SetAPClientSettings and SetDeviceSettings all accepted without a
session and with real SOAP responses, while a non-whitelisted GET /index.htm?x is rewritten to
login_real.htm. There is no credential in the chain to express as a privilege requirement.

Rejected reading - authenticated administrator: `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2
High, with Exploitability 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708, Impact 5.873119, and sum 5.873119
+ 1.234708 = 7.107827 rounded up to 7.2. That reading is rejected because it would require the HNAP chain
to be gated behind an administrator session, which the shipped except_paths and the recorded unauthenticated
responses contradict. It describes a different, authenticated boundary, not this chain.

## Affected Products

- D-Link DAP-1320 Wireless N300 range extender, hardware revision A2, firmware 1.21B01 - the build analyzed
  end to end at the binary level in this research: QCA MIPS 32-bit big-endian, uClibc 0.9.30, lighttpd
  1.4.28 running as root, /bin/ssi (about 231 KB), /bin/cli and /sbin/rc
- Affected components: the HNAP action SetAPClientSettings (the raw WEP-key setter), the HNAP action
  SetDeviceSettings (the nvram commit and rc signal trigger), the HNAP dispatch through /hnap.cgi, and the
  rc wireless-apply path that builds the iwconfig command lines
- Firmware image: the record extracts the DAP-1320 A2 firmware image, a uImage with an LZMA kernel at 0x40
  and a Squashfs 4.0 LZMA1 filesystem at 0xD0000 (590 inodes); standard unsquashfs reported "lzma uncompress
  failed", so sasquatch produced the rootfs (9.7 MB, 393 files)
- Not claimed: hardware revisions other than A2, firmware builds other than 1.21B01, other D-Link models,
  physical-device exploitation, persistence across reset or reflash, and radio-firmware effects. The
  record's dynamic work is the firmware binary stack under emulation, not a physical unit
- Verification boundary: the HTTP segment, the strace write-attempt segment and the C13 sink replication
  are three separately deterministic pieces; the nvram-write-to-rc-read link cannot be run in the qemu-user
  harness because /dev/nvram is absent (ioctl and mmap character device, ENOSYS). No physical DAP-1320 was
  driven
- Identifier: no identifier assigned

## Impact

- Unauthenticated command execution as root on the range extender. The C13 sink replication produced
  markers containing uid=0(root) gid=0(root) groups=0(root) for both the factory hex command line and the
  ascii command line, and the device's own lighttpd, rc and cli components are recorded as running as root
- The entry barrier is the HNAP HTTP endpoint, not a credential: the action chain is accepted without a
  session. A party able to reach the HNAP service can plant the key and trigger the rc apply; the record
  does not map which physical interfaces serve that service
- The command budget is tight but usable: a 26-byte Key leaves 24 bytes inside the backticks, and the
  record notes that longer actions can be staged through repeated short requests that append to a file
  before a final execute request
- Arbitrary root commands follow from the two sink formats; the record's own example is
  `touch /tmp/dap1320_pwned`, and it records both sink branches, not just the hex branch, as injectable
- No memory corruption and no transport-layer defect are involved; the entire defect is the gap between a
  length-only gate and the shell parser that re-reads the interpolated key
- The chain is silent in product terms: two ordinary HNAP SOAP requests, with no malformed envelope and no
  login rewrite
- Not claimed: escape from the device to attached hosts, persistence across reset or reflash,
  memory-corruption primitives, and any behavior on hardware revisions or firmware not listed above

## Mitigation / Fix Recommendations

1. Remove /hnap.cgi and the HNAP mapping from graph_auth.except_paths, and make the HNAP actions require an
   authenticated session. The exemption list is the vendor's shipped configuration and is the reason the
   endpoint is reachable without a session, so the first fix is to stop exempting it; audit the remaining
   entries in the 49-item list for the same exposure
2. Replace the length-only key gate with an allowlist appropriate to the selected encoding: hex characters
   for hex mode, the intended character set for ascii mode, with the 10-byte and 26-byte lengths enforced.
   Reject shell metacharacters before any storage, even if a later fix also removes the shell path
3. Remove the shell from the wireless apply path: do not build an iwconfig command string and pass it to
   _system. Use an execve-family call with an argument vector, or a direct wireless interface API, so that
   no shell parser ever sees the key. This closes the class at the sink rather than at the character gate
4. If a shell must remain for one release, quote every interpolated value and escape literal quotes, and
   add a post-construction check that the final command string contains no shell substitution characters.
   The record's XML decoder and the length gate provide no such protection today
5. Treat both HNAP actions as a pair: fixing the setter while leaving SetDeviceSettings unauthenticated
   preserves the commit-and-signal trigger, and vice versa. The authentication and the shell-sink fixes
   should be applied together
6. Reduce the blast radius: lighttpd, rc and cli run as root in the image. Run the web CGI under a
   dedicated unprivileged identity and grant only the resources the configuration path needs; this does not
   remove the injection but caps what root execution can reach
7. Add regression tests at the HNAP boundary: a sessionless POST to /hnap.cgi must be rejected, and a Key
   containing a backtick, a $( ) container, a semicolon and a pipe must either be rejected by the key gate
   or produce no shell execution. Exercise both the ascii and factory hex display modes and both the
   10-byte and 26-byte length paths
8. Until a fix exists, treat A2 FW 1.21B01 as unpatched and restrict reachability to the HNAP service to
   trusted networks. Monitor HNAP SetAPClientSettings and SetDeviceSettings requests for out-of-normal
   activity; this advisory makes no claim that a vendor patch is available

## References

- https://0day-rubbish.com/blog/hnap-unauth-wepkey-command-injection-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com
- No identifier assigned
