# TRENDnet TEW-825DAP - CDP Multicast Hostname Command Injection to Root RCE

## 1. Overview

TRENDnet's TEW-825DAP is a wireless access point. Beyond its web management interface the device
runs `/sbin/cdp`, the Cameo Discovery Protocol daemon. The research record describes that daemon as a
MIPS32 big-endian ELF of 101,973 bytes, md5 `9e59b395fbc3ef2647fdcbf81497b555`, with base address
`0x400000`. It is dynamically linked and reaches a shell through `_system`, which the record locates
in `libsutil.so` at `0x18d0`. The runtime identity is root: the record notes there is no user drop,
and the start path is unconditional. `etc/init.d/cdp` sets `START=99`, its `start()` function is
`/sbin/cdp &`, and the `etc/rc.d/S99cdp` link carries it into the boot sequence. No configuration
gate stands between boot and the daemon.

The discovery socket is exposed to the local network. `fcn.0040e1d4` creates
`socket(AF_INET, SOCK_DGRAM, UDP)` at `0x40e204`, binds `0.0.0.0:64515` at `0x40e2d0`, and joins
multicast group `239.255.255.100` at `0x40e368`; the group string is at `0x416f2c`. The record's
firewall description gives the LAN zone `option input ACCEPT`. On an access point the LAN is its
wireless and wired client population, so any attached client can send UDP to
`239.255.255.100:64515` and reach the socket. That socket is the network surface of this chain.

The defect lies in the hostname path. A packet of type 2 is dispatched to a hostname handler that
copies the packet's hostname field into a buffer behind a length-only test and passes it to a
`system()`-style call. There is no shell-character filtering between the copy and the shell. The
daemon is root, so the command text runs as root. The record's static analysis establishes the
socket setup, the parser chain, the six-byte protocol-signature comparison, the password gate, the
type dispatch, the handler address, the length test, the copy, and the `_system` call at
disassembly level. Its dynamic evidence, described in section 9, is a gate-and-sink replication plus
a local UDP mock; the record describes no live-device exchange.

The record also treats a separate hostname-injection finding in the device's web CGI handler
`/www/cgi/ssi` over HTTP POST `/apply.cgi` as independent of this one: the binary, the vector, and
the authentication mechanism differ. That separation matters for scoping. This advisory covers only
`/sbin/cdp`, the UDP discovery path, the password gate, and the hostname sink described below.

Two boundary statements belong at the top of any reading of this advisory. First, the affected
firmware version is not stated in the source record; the finding is tied to the recorded `/sbin/cdp`
binary and its digests, not to a named release. Second, the dynamic evidence is replication. The
device-side addresses and control flow come from disassembly; the execution result comes from a
native C replica and a local UDP mock, not from a physical access point. Section 9 keeps those two
halves explicitly separated, and section 8 states which packet layout the shipped proof of concept
uses.

## 2. Vulnerability Summary

| Item | Value established by the research record |
|---|---|
| Vendor | TRENDnet |
| Product | TEW-825DAP wireless access point |
| Version | not recorded in the source record; no firmware or hardware revision is claimed |
| Platform of the component | MIPS32 big-endian, dynamically linked |
| Binary | `/sbin/cdp`, Cameo Discovery Protocol daemon, 101,973 bytes, md5 `9e59b395fbc3ef2647fdcbf81497b555`, base address `0x400000` |
| Runtime identity | root, no user drop |
| Start path | `etc/init.d/cdp` with `START=99`, `start()` running `/sbin/cdp &`, plus `etc/rc.d/S99cdp`, with no configuration gate |
| Network socket | UDP, `bind(0.0.0.0:64515)` at `0x40e2d0`, multicast `239.255.255.100` at `0x40e368` |
| Network admission | LAN zone `option input ACCEPT` in the recorded firewall configuration |
| Protocol signature | six bytes, `CAMEO`/`SOARNEX`/`DEFAULT`, compared in `fcn.0040a898`, a fixed identifier and not authentication |
| Password gate | `fcn.00410a58` at `0x4096a4`, against `multiuser.@multiuser[0].password`, default `admin` in `etc/config/multiuser`, checked with `strncmp` plus a length equality |
| Gate behaviour | zero-length bypass blocked; wrong password blocked; no bypass reported |
| Type dispatch | jump table at `0x417310` on `lhu fp+0x3a`; type 2 at `0x4097b8` |
| Hostname source | pointer at `fp+0x40`, length at `lhu fp+0x3c` |
| Hostname handler | `fcn.0040f1e8`, called at `0x4097c4` |
| Sanitization | length only: `len < 22` then `strncpy(buf, hostname, len)`, with no shell-character filter |
| Sink | `_system("echo %s > /proc/sys/kernel/hostname", buf)` at `0x40f2b4`; format string at `0x418258` |
| `_system` | `vsprintf` followed by `system`, in `libsutil.so` at `0x18d0`, with no escaping |
| Recorded payload | `a;id>/tmp/m;#`, 13 bytes, below the 22-byte limit |
| Observed marker | `uid=0(root) gid=0(root) groups=0(root)` in the replication |
| CWE | CWE-78 |
| CVSS | `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2 (High) |
| Identifier | no identifier assigned |

The chain in one paragraph: a LAN client sends a UDP datagram to `239.255.255.100:64515`; the
daemon reads it with `recvfrom`; the parser call chain reaches `fcn.0040a898`, which checks the
six-byte protocol signature; `fcn.00410a58` checks the password against the configured `multiuser`
password; the dispatch jump table at `0x417310` reads the type at `lhu fp+0x3a`; type 2 reaches the
hostname handler at `0x4097b8`; the handler copies the packet's hostname field with a length-only
test and invokes `_system` with the fixed format string. Shell metacharacters in the hostname are
then interpreted by `/bin/sh -c`.

The preconditions are correspondingly short and specific:

1. The attacker is on the access point's LAN and can send a UDP datagram to
   `239.255.255.100:64515`. The record's firewall admits LAN input, and the daemon accepts the
   datagram on its bound socket.
2. The attacker knows and presents the configured administrator password in the packet. The recorded
   default is `admin`, and the gate requires an exact match with equal length. The record reports no
   bypass, and the zero-length form is rejected.
3. The attacker sets the six-byte protocol signature to a value the daemon accepts. This is a fixed
   protocol identifier, so a party who knows the device model can construct it; the record does not
   treat it as a secret.
4. Nothing else is required. The record does not describe a race, a memory-corruption primitive, a
   client-side component, or a multi-step state machine.

The result is authenticated command injection at the sink, with the daemon's root identity. The
separate default-credential condition is noted in section 3 and section 12; it is not the injection
vector and is not what makes the command text execute.

## 3. Authentication Boundary

The authentication boundary is the password gate `fcn.00410a58`, entered at `0x4096a4` before the
type dispatch. The record's reconstruction is:

```c
int password_gate(char *packet_pwd, uint16_t len) {
    char buf[20];
    uci_get_option("multiuser.@multiuser[0].password", buf, 20);  /* default "admin" */
    if (strncmp(packet_pwd, buf, len) == 0 && len == strlen(buf))
        return 1;
    /* log "cdp_agent: admin password verify fail" to /dev/console */
    return 0;
}
```

The recorded details matter. The default `etc/config/multiuser` contains
`option password 'admin'` in plaintext. The comparison requires both a prefix match and equal
length, so a `len` of 0 is rejected even though `strncmp("", "admin", 0)` returns 0. A failed check
logs `cdp_agent: admin password verify fail` to `/dev/console` and aborts dispatch. The gate is
called before the type dispatch, so it applies to every packet type, including type 2. The record
reports no bypass.

The six-byte protocol signature is not an authentication boundary. The record's analysis is explicit:
`CAMEO`/`SOARNEX`/`DEFAULT` is a fixed protocol identifier built from local configuration, analogous
to an Ethernet type; an attacker who knows the device model can set it. It identifies the protocol;
it does not prove a credential. The password gate is the only credential check on this path.

The authentication class of the finding is authenticated. The attacker must hold the access point's
administrator credential on its management interface. In this daemon that credential is carried
inside the CDP packet and compared against the configured `multiuser` administrator password. The
record's mechanism is therefore a password-in-packet gate, not an HTTP session; the class is still
authenticated because no anonymous path reaches the sink. The recorded default is `admin`. Whether
the operator has changed that value, the gate still requires the configured administrator password.
The record's dynamic control with a wrong password produced no marker, and the zero-length control
produced no marker, which is the evidence that the gate is enforced rather than decorative.

This boundary explains the CVSS privilege metric. The attacker must cross a real credential check
before the hostname handler runs, so the published vector carries `PR:H`. The default credential
lowers the practical cost for a device left in its shipped state; it does not remove the credential
requirement and does not make the vector `PR:N`. Section 12 separates the default-credential
condition from the command-injection class, and the summary presents the rejected no-authentication
reading with its own arithmetic.

The boundary does not soften the impact. An administrator credential normally buys a settings
interface: hostname fields, network configuration, service controls. It does not normally buy an
operating-system shell. This chain turns a packet that the daemon already accepts and authenticates
into arbitrary command execution with the daemon's root identity. The escalation is from an
authenticated management credential to command execution as root, not from anonymous access.

## 4. Attack Surface

The attack surface is a single UDP service. The record's socket setup is:

- `socket(AF_INET, SOCK_DGRAM, UDP)` at `0x40e204`;
- `bind(0.0.0.0:64515)` at `0x40e2d0`, with `INADDR_ANY` rather than a loopback address;
- `setsockopt(IPPROTO_IP, IP_ADD_MEMBERSHIP, {group=239.255.255.100, iface=ANY})` at `0x40e368`;
- the multicast group string at `0x416f2c`.

The daemon is started by `etc/init.d/cdp` with `START=99` and `/sbin/cdp &`, enabled through
`etc/rc.d/S99cdp`, with no configuration gate. It runs as root and does not drop privileges. The
record's firewall configuration has the LAN zone at `option input ACCEPT`, so the multicast service
is reachable from the LAN by default. The attack surface therefore includes every wireless or wired
client the access point admits, plus any party already on the LAN.

Two properties narrow the attacker's work. The protocol signature is fixed and known from the model,
not a secret; the record treats it as constructable. The password gate is a real check, but its
default is the shipped plaintext `admin`, so a device in its default state presents only that
credential. The combination is an authenticated network service with a default credential and a
hostname sink; the record's classification is authenticated.

The attack surface should not be widened beyond the record. The record does not document a
wide-area-facing listener for this daemon, a second discovery service, or an alternate transport. It
documents a UDP socket bound to all addresses, a multicast join, a LAN firewall admission, and a
lower-level packet path to the sink. It does not describe a requirement for a client to complete a
handshake before the password or type fields are parsed. The packet path is the surface.

The web management surface is a separate subject. The record's web-plane hostname finding is in
`/www/cgi/ssi` over HTTP POST `/apply.cgi` with a session-based authentication mechanism; it is a
different binary, a different vector, and a different gate. This advisory does not rest its
reachability or its CWE on that finding. The `/sbin/cdp` packet path is independent of the web
interface and can be exercised without an HTTP request.

## 5. Sink Identification

The sink is `fcn.0040f1e8`, called at `0x4097c4` from the type-2 branch at `0x4097b8`. The record's
reconstruction is:

```c
void cdp_sink(char *hostname, uint16_t len) {
    char buf[32];
    memset(buf, 0, 32);
    if (len >= 22) return;          /* sltiu v0, len, 0x16 */
    strncpy(buf, hostname, len);    /* length-only, no shell-character filter */
    _system("echo %s > /proc/sys/kernel/hostname", buf);   /* @0x40f2b4 */
}
```

The hostname is a pointer into the received packet buffer, at `fp+0x40`, and its length is `lhu
fp+0x3c`. It is not a local configuration value and not a value read from UCI. The only check before
the copy is `len < 22`; `strncpy(buf, hostname, len)` copies the first `len` bytes. There is no
`strchr`, no escaping, and no character filter between the copy and the call. The format string is
`echo %s > /proc/sys/kernel/hostname` at `0x418258`; the call is at `0x40f2b4`. `_system` in
`libsutil.so` at `0x18d0` is `vsprintf(buf, fmt, ap); system(buf);` with no escaping, so the hostname
is interpolated verbatim into the string that `/bin/sh -c` parses.

The construct is not a buffer overflow. The buffer is 32 bytes and the copy is bounded by
`len < 22`, which is smaller than the buffer. The record does not claim a memory-corruption
primitive. The defect is semantic: a length check is used where a character or command validator is
needed, and the copied bytes are then given to a shell. The recorded payload demonstrates the
semantic path: `a;id>/tmp/m;#` becomes
`echo a;id>/tmp/m;# > /proc/sys/kernel/hostname`. The shell runs `echo a`, then `id>/tmp/m`, and the
trailing `#` starts a comment that absorbs the hostname redirect. Because the daemon is root, the
marker is written by a root `id`. The record also demonstrates a subshell form,
`a$(id>/tmp/m2)#`, which shows that the problem is not limited to the semicolon.

The sink is reached after the signature and password checks, and after the type dispatch. The shell
therefore executes under the daemon's authority, not under a separate confined identity. The record's
dynamic replication reproduces this sink exactly, including the 22-byte bound and the `_system`
format string; the replication ran as root and produced root markers. Section 9 records the boundary
of that replication.

## 6. Source Identification

The source of the injected data is the hostname field of the received CDP packet. The record places
the hostname pointer at `fp+0x40` and its length at `lhu fp+0x3c`; the type is read from
`lhu fp+0x3a`. The parser call chain begins with `recvfrom` at `0x40e168` in `fcn.0040df6c`, passes
through the parser `fcn.00402438` at `0x40e198`, the handler `fcn.0040d288` at `0x40257c`, and
`fcn.0040aaf8` at `0x40d5b0`, checks the six-byte protocol signature in `fcn.0040a898` at `0x40ab58`,
and reaches the dispatch `fcn.00409528` at `0x40abb0`. The password gate is called at `0x4096a4`;
the type jump table is at `0x417310`.

The source is attacker-controlled in the strongest useful sense: it is a pointer into the packet the
daemon just received, not a configuration value the administrator would have to set through a
different interface. The signature and the password are the two gates before it. The signature is a
fixed protocol identifier, not a secret. The password gate is the real credential boundary and is
described in section 3. Once those pass, the hostname field is copied and executed.

One limitation in the record must be stated, because it affects how the packet is constructed. The
record documents the hostname field at `fp+0x40`, its length at `lhu fp+0x3c`, the type at
`lhu fp+0x3a`, the six-byte signature comparison, and the password gate. It does not give a complete
native field map for the signature and password positions, and its verification script builds an
explicit mock TLV rather than a native frame. The mock TLV is described in section 8. The handler
addresses, the gate, and the sink are disassembly-level; the mock TLV is the recorded harness's
packet layout. This advisory does not invent missing field offsets. Section 8 says exactly which
layout the shipped proof of concept uses.

The type dispatch is another part of the record that deserves precision. On the device, the type is
read at `lhu fp+0x3a` and the jump table at `0x417310` selects the type-2 branch. The recorded mock
TLV does not carry a type field; its server routes a packet that passes the signature and password
checks straight to the sink, standing in for the type-2 branch. That is a property of the harness,
not a claim that the device lacks the dispatch. The record's static analysis proves the dispatch; the
mock proves the gate and the sink. Section 9 keeps the two proofs distinct.

## 7. Data Flow

The end-to-end flow, with the recorded addresses and field offsets, is:

```
[LAN client]
   | UDP datagram to 239.255.255.100:64515
   v
/sbin/cdp
   socket(AF_INET, SOCK_DGRAM, UDP) @0x40e204
   bind(0.0.0.0:64515) @0x40e2d0
   IP_ADD_MEMBERSHIP 239.255.255.100 @0x40e368
   |
   v
recvfrom @0x40e168 (fcn.0040df6c)
   -> parser fcn.00402438 @0x40e198
   -> handler fcn.0040d288 @0x40257c
   -> fcn.0040aaf8 @0x40d5b0
   -> fcn.0040a898 @0x40ab58      six-byte protocol signature
   -> dispatch fcn.00409528 @0x40abb0
   -> fcn.00410a58 @0x4096a4      password gate
   -> jump table @0x417310 on lhu fp+0x3a
   -> type 2 @0x4097b8
   -> fcn.0040f1e8(hostname=fp+0x40, len=lhu fp+0x3c) @0x4097c4
   -> strncpy(buf, hostname, len) with len < 22
   -> _system @0x40f2b4, format string @0x418258
   -> system(buf) in libsutil.so @0x18d0
   -> /bin/sh -c "echo a;id>/tmp/m;# > /proc/sys/kernel/hostname"
   -> echo a, then id>/tmp/m, then a comment
```

The taint is plain data: packet bytes become a pointer and length, the handler copies the bytes into
a 32-byte buffer, and the buffer becomes the `%s` argument to `_system`. No memory-safety boundary
is crossed. The decisive second parse is performed by the shell that the handler itself invokes,
because `_system` calls `system()`. The recorded format string wraps the hostname in `echo %s >
/proc/sys/kernel/hostname`, so a semicolon ends the `echo` and begins a second command; the trailing
`#` makes the rest of the line a comment. The shell therefore executes injected text before it
attempts the redirect.

Two properties of this flow are worth naming. First, the injected command inherits the daemon's
root identity, because `_system` runs in the same process context and the daemon has not dropped
privileges. Second, the flow needs only one datagram. There is no request/response handshake in the
recorded chain, no session to establish, and no state that a prior packet must set up. The
password, the signature, the type, and the hostname can all be present in the packet that reaches
the handler.

The record also shows that the sink is not limited to the semicolon form. The subshell form
`a$(id>/tmp/m2)#` produces a second marker in the recorded replication. That matters as a
diagnostic: a fix that blocks only `;` would not close the class. The underlying problem is that the
hostname reaches a shell parser, not that one particular metacharacter is available.

## 8. Exploit Construction

The recorded verification script builds a packet with an explicit mock TLV. The layout and the
recorded 28-byte total are:

```
mock TLV used by the recorded verification
  [ signature: 6 bytes "CAMEO\x00" ]
  [ password length: uint16, big-endian ]
  [ password: 5 bytes "admin" ]
  [ hostname length: uint16, big-endian ]
  [ hostname payload: 13 bytes "a;id>/tmp/m;#" ]
  total: 6 + 2 + 5 + 2 + 13 = 28 bytes
```

The record's run output reports the packet as 28 bytes. The password is the default `admin` with
length 5; the hostname payload is `a;id>/tmp/m;#` with length 13. The hostname is below the recorded
22-byte bound. The payload's structure is: a leading `a` so the enclosing `echo` has a word, a
semicolon that ends that word, `id>/tmp/m` as the injected command, a second semicolon, and a `#`
that comments out the hostname redirect. The record's subshell variant is `a$(id>/tmp/m2)#`.

The mock TLV is not a native frame. The record does not provide a complete native field map for the
signature and password, so the shipped proof of concept does not pretend to one. Its target mode
sends the same 28-byte mock TLV to `--target` and `--port`, with `--target` defaulting to
`192.0.2.10` and `--port` defaulting to `64515`; its self-test mode starts the recorded local UDP
mock on `127.0.0.1:18090`, exercises the gate and the sink, and checks the marker. A reader who
needs a native-frame client must supply the device's field layout from the disassembly, which the
record does not fully spell out. This is a statement about the source record, not a claim about the
device's ability to parse the mock layout.

The shipped proof of concept is `exploit/trendnet_tew825dap_cdp_hostname_poc.py`. It uses only the
standard library and is ASCII. It accepts `--target` (default `192.0.2.10`), `--port` (default
`64515`), `--password` (default `admin`), `--marker` (default `/tmp/m`), `--timeout`, and
`--self-test`. Its injected command is `id>{marker}`, wrapped as `a;id>{marker};#`; the trailing `#`
keeps the hostname redirect from running. The self-test starts a loopback mock that reproduces the
recorded gate and sink, sends a wrong-password packet and a zero-length-password packet to confirm
the gate blocks them, then sends the correct packet and confirms the marker. It removes the marker
after the check. It does not run the benign `normalhost` control locally, because that control would
write the host's hostname; the recorded benign control was run inside `unshare --uts`, and the target
mode's embedded payload carries the `#` so a live target's hostname is not changed either.

The proof of concept deliberately does not do several things. It does not brute-force, guess, or
collect the administrator password; the password is an argument. It does not enumerate the LAN or
discover the access point. It does not install persistence, open an interactive channel, or perform
an action other than writing the marker. It does not claim to reproduce the device's type dispatch,
because the mock TLV has no type field; the dispatch is a disassembly-level finding. The default
marker path is short enough for the 22-byte hostname bound; the script rejects a marker path that
would exceed the bound or contain shell-unsafe characters.

## 9. Dynamic Verification

The record contains two dynamic artifacts. The first is a faithful C replica of the password gate
`fcn.00410a58` and the sink `fcn.0040f1e8`, compiled with native gcc, run as root, and isolated with
`unshare --uts`. The second is a local UDP mock in the recorded Python script: it binds
`127.0.0.1:18090`, reproduces the protocol-signature check, the password gate, and the sink, and
reports a marker. The record's environment is summarized below.

| Element | Recorded value |
|---|---|
| Analysis host | a cloud-hosted x86-64 sandbox; the run used root |
| Why root | the recorded run user is root, matching the `/sbin/cdp` runtime user, so a marker can show uid 0 |
| C replica | native gcc; password gate and sink replicated; `unshare --uts` isolation |
| UDP mock | pure standard library; local UDP on `127.0.0.1:18090`; protocol signature, gate, and sink |
| Not recorded | a live-device CDP exchange, a packet capture from physical hardware, or firmware emulation |
| Observation | marker file `/tmp/m` (and `/tmp/m2` for the subshell variant), read from the harness filesystem |
| Controls | wrong password, zero-length password, benign hostname |

The E2E mock reported the following key lines; the recorded banner is omitted:

```
[+] sent CDP packet (28 bytes) to 127.0.0.1:18090
  [gate] password OK (default admin)
[+] RCE CONFIRMED: marker created
[+] marker content: uid=0(root) gid=0(root) groups=0(root)
[+] uid=0(root) -> root RCE achieved
```

The C gate-and-sink replication produced the result set:

| Run | Password | Hostname | Marker | Result |
|---|---|---|---|---|
| Semicolon vector | `admin` | `a;id>/tmp/m;#` (13 bytes) | `uid=0(root) gid=0(root) groups=0(root)` | root command execution |
| Subshell vector | `admin` | `a$(id>/tmp/m2)#` | `uid=0(root) gid=0(root) groups=0(root)` | root command execution |
| Wrong password | `wrong` | `a;id>/tmp/m;#` | absent | gate blocked the packet |
| Zero-length password | `admin` (length 0) | `a;id>/tmp/m;#` | absent | the length comparison blocked the bypass |
| Benign hostname | `admin` | `normalhost` | absent | no injection without a metacharacter |

The C replica's output for the semicolon vector included `[gate] password OK (default admin)`,
followed by the marker content. The wrong-password run logged `[gate] admin password verify fail`
and produced no marker, and the zero-length run did the same with length 0. The benign control
produced no marker, which excludes a false positive in the harness. The `unshare --uts` isolation
kept the benign control's hostname write inside the namespace; the injection payload's trailing `#`
also prevents the redirect on the host.

The boundary of this evidence is exact. The addresses, the gate, the dispatch, and the sink are
established from disassembly. The dynamic runs prove that the replicated gate accepts the recorded
password and rejects the wrong and zero-length forms, and that the replicated sink turns the
recorded hostname into a shell command that creates a root marker. They do not prove that the
physical access point's parser accepts the mock TLV, because the mock TLV is the harness's layout.
The record describes no live-device exchange, no packet capture from physical hardware, and no
firmware emulation. The device-side root identity is read from the recorded start script and the
absence of a user drop; the replication used root deliberately to match it. Nothing in the record
measures persistence across reboot, factory-reset survival, or radio-firmware behavior, and this
advisory claims none of them.

## 10. Reachability and Security Impact

Reachability is the access point's LAN. The daemon binds `0.0.0.0:64515`, joins
`239.255.255.100`, and the record's firewall configuration accepts LAN input. The recorded attacker
is therefore a client attached to the access point's wireless or wired LAN, or any party already on
that network. The record does not document a wide-area listener for this daemon, and this advisory
does not claim one. The published CVSS vector uses `AV:N` for the network-service attack path: the
target is an IP datagram to a daemon bound to an all-addresses socket, and the vector's network
metric is not a claim that the service is exposed to the public internet. The LAN scoping of the
default deployment is stated here and in the summary.

The credential requirement defines the affected population precisely: anyone holding the access
point's administrator password, plus anyone who has already obtained it by another means. On a
device left in its shipped state that password is the recorded default `admin`. On a device where
the password has been changed, the attacker must know the new value; the gate still enforces it.
The separate default-credential condition therefore lowers the practical cost of reaching the
vulnerable path without moving the injection class or the CVSS privilege metric.

The impact is root command execution on the access point. The sink is a root daemon, and the
recorded markers show `uid=0(root) gid=0(root) groups=0(root)`. With root on an embedded access
point the attacker has the device's configuration store, process and firmware state, and any
material readable by root; the device's own capabilities define the ceiling. An access point sits
at a chokepoint for the clients it serves, so control of it is an interior position on that
network, not merely a change to one setting. Availability is also at the attacker's discretion: a
root command can alter services, and the hostname write itself is a system-level write. The
recorded marker payload deliberately preserves the hostname, but that is a property of the payload,
not a limit on the vulnerability.

The finding changes the meaning of the administrator credential. Before the chain, that credential
buys a management interface. After it, the credential plus one authenticated discovery packet buys a
root shell. The record's dynamic evidence shows the shell re-parse and the root marker; the
disassembly shows the call path from the packet to the shell. The record does not establish
persistence, lateral movement to attached hosts, or effects beyond the access point, and this
advisory does not claim them. What it does claim is command execution as the daemon's root identity
on the device.

## 11. Fix Recommendations

1. Remove the shell from the hostname path. Write the hostname with `open()` and `write()` on
   `/proc/sys/kernel/hostname`, or invoke an argument-array `execve()`-family helper. The recorded
   sink is `_system("echo %s > /proc/sys/kernel/hostname", buf)`; any `system()` or `popen()` with
   an interpolated hostname re-enters the shell parser. Argument-array execution closes that class
   rather than chasing metacharacters.
2. Validate the hostname as a name. Use an allowlist of hostname characters and labels, reject
   shell metacharacters and control bytes, and check the total length. The recorded control is a
   length-only `len < 22` check; it is a buffer bound, not a sanitization step, and it does not
   constrain the character set.
3. Retire the shipped default administrator password. The record's `etc/config/multiuser` stores
   `option password 'admin'` in plaintext. Require a unique credential at first boot, store a
   salted hash rather than the cleartext, reject the factory value, and force a change where the
   product supports it. This is the separate credential condition; it reduces reachability but does
   not repair the injection.
4. Drop the daemon's privilege. `/sbin/cdp` runs as root with no user drop. Run the packet parser
   and the discovery handler as a dedicated unprivileged account, and confine any hostname write
   behind a narrow, audited privileged helper. A parsing defect in an unprivileged daemon does not
   automatically become uid 0.
5. Restrict or disable the discovery service. If the access point does not need CDP multicast, do
   not start `/sbin/cdp`. If it does, limit the socket to a management VLAN or a trusted interface
   rather than accepting LAN-wide input on `239.255.255.100:64515`. The record's firewall admits LAN
   input, so the default network policy is part of the exposure.
6. Instrument the recorded failure signal. The gate logs `cdp_agent: admin password verify fail` to
   `/dev/console`; repeated failures are a sign of password guessing or packet fuzzing and should be
   routed to an alerting path where the device supports one.
7. Add regression tests for the packet path. Submit hostnames containing `;`, `$()`, and backticks,
   hostnames at and beyond the 22-byte limit, wrong passwords, and zero-length passwords; assert
   that the gate fails closed and that no shell is invoked. Audit every remaining `_system` caller
   in the daemon for the same interpolated-hostname pattern.
8. Until a fix is available, treat the administrator password as the boundary that it is, keep the
   discovery service on trusted LAN segments, and prefer disabling a discovery daemon that is not
   operationally required.

## 12. CWE

CWE-78, Improper Neutralization of Special Elements used in an OS Command (OS command injection), is
the primary class. The hostname field is attacker-controlled packet data, the handler copies it
behind a length check, and the copied value is interpolated into a command string passed to
`_system`, which calls `system()`. The shell parses the metacharacters in the hostname and executes
the injected text. The recorded semicolon and subshell vectors both exercise this class, and the
root marker demonstrates the executing identity. The defect is not a lack of length checking; it is
the absence of any character or argument boundary between a packet field and a shell command line.

CWE-798, Use of Hard-coded Credentials, is a separate condition in the same image. The recorded
`etc/config/multiuser` stores a plaintext default `admin` password, and the gate checks that value.
The record treats the default credential as separate from the RCE vector: the gate is a real
check, the zero-length and wrong-password controls fail, and the injection itself requires the
password gate to pass. This advisory keeps the two apart. The command-injection class is CWE-78;
the default credential is a distinct weakness that affects how easily the authenticated path is
reached, not a classification of the sink. No identifier is assigned to this finding in the source
record.

Other CWE labels were not introduced. The record names CWE-78 for the command injection and CWE-798
for the default credential. It does not claim a memory-corruption class, an authentication-bypass
class, or a path-traversal class, and the evidence in sections 5 through 9 does not support one:
the buffer is 32 bytes with a 22-byte copy limit, the gate is enforced, and the only path to the
sink that the record demonstrates is the authenticated packet path described above.

---

Written by the 0day Rubbish Research Team.
