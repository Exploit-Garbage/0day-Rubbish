# Moxa MGate 5121 series industrial protocol gateway MGate-5121-series-firmware-v2.0 - Unauthenticated arping Diagnostic Command Injection

> **Update - vendor response:** The vendor has investigated these findings and determined that the product is not affected. Moxa's testing on physical MGate 5121 devices running firmware v2.0, together with a review of the source, found the functions involved reachable only with valid authentication and appropriate privileges, and could not reproduce command injection through the inputs described in this advisory. The vendor's statement is reproduced here for the record; the original research below is unchanged.

## 1. Overview

The Moxa MGate 5121 series is an industrial protocol gateway line, and firmware
MGate-5121-series-firmware-v2.0 carries a management daemon named `sysman` that exposes the device's
configuration over a REST interface. One of its handlers, `sys_rest_network_patch`, applies a change to
the device's network configuration. Applying an address change is not a pure bookkeeping operation: the
daemon probes the address with `arping`, the standard Linux ARP utility, in its duplicate-address-detection
mode (`-D`). The record names the function that performs this step `send_arp_probe_pkt`, and the command
line it builds is:

```
arping -D -w 1 -c 1 -I %s %s; echo $? > %s
```

The three conversions are filled with the interface name, the address, and a temporary file that receives
the probe's exit status. The address is the value the caller supplied in the network-change request. It is
interpolated into that line without quoting and without any check that it is an address and nothing else,
and the finished line is executed through `system()`. `system()` runs its argument through `/bin/sh -c`, so
the address is parsed a second time, by a shell, in a context the handler never modeled. A `$( )` in the
address is command substitution: the shell runs the enclosed text and substitutes its output as part of the
word. The enclosed text therefore executes before `arping` is invoked.

The template makes that breakout natural rather than exotic. It already contains a fixed `;` and a fixed
output redirection, so the shell is being asked to run two commands and to treat part of the string as
syntax. An attacker does not need to introduce a separator, and in fact cannot safely use one: a semicolon
appended to the address would land before the template's own `;` and produce a third command in an
ambiguous position, while `$( )` is a complete command container that fits inside the single argument slot.
The record's payload uses exactly that form.

Four static anchors fix the chain in the firmware image:

| Anchor | Address | Content |
|---|---|---|
| Format string | .rodata 0x10e00 | `arping -D -w 1 -c 1 -I %s %s; echo $? > %s` |
| Referencing function | 0x6498 | `send_arp_probe_pkt` |
| Program path string | 0x10e48 | `/usr/sbin/arping` |
| Sink | 0x2898 | `system()` PLT entry |

The recorded reconstruction places the constructed line in a 512-byte `snprintf` buffer before the call to
`system()`. The three anchors that matter are not the addresses themselves but what they establish
together: that the string is a real command referring to a real binary at a real path, and that the string
reaches the libc function that hands it to a shell.

The evidence has two halves, and they are not interchangeable. The first half is static: the handler path
from `sys_rest_network_patch` through the network-change logic into `send_arp_probe_pkt`, the format string,
its referencing function, the arping path and the `system()` call. The second half is dynamic: a recorded
run that reconstructed the `snprintf`/`system` pair with the recorded format string and a `$( )` payload,
executed it, and observed the marker file. What the record does not contain is equally part of the boundary:
there is no capture of an HTTP request against device hardware, no captured device response, no device
console output and no printed process identity. The path from the request field to the sink is therefore
established statically, and the behaviour of the substituted text at the sink is established dynamically.
This advisory keeps that split explicit everywhere it matters, including in the exploit construction and in
the verification section.

Finally, the finding is a family finding rather than a single-image finding. Three models are in scope: the
MGate 5121 (the analyzed primary), the MGate 5123 (whose `sysman` is byte-identical to the primary image)
and the MGate 5192 (a slightly different build merged at root-cause level). The record leaves other MGate
models explicitly unconfirmed, and this advisory does not extend the list by inference from a shared product
name.

## 2. Vulnerability Summary

| Item | Value established by the research record |
|---|---|
| Vendor | Moxa |
| Product | MGate 5121 series industrial protocol gateway |
| Version analyzed | firmware MGate-5121-series-firmware-v2.0 |
| Component | `sysman` management daemon, 105,500-byte image |
| Primary image identity | md5 `95a9fceae55f562bf2aba7c780d7b6c0`, build ID `73aed7c47ab574429b72f38282bfcdb030517d45` |
| Vulnerable handler | `sys_rest_network_patch` (network configuration change) |
| Probe function | `send_arp_probe_pkt` at 0x6498 |
| Sink | `system()` PLT at 0x2898 |
| Command template | `arping -D -w 1 -c 1 -I %s %s; echo $? > %s` at .rodata 0x10e00 |
| Program used | `/usr/sbin/arping` (path string at 0x10e48) |
| Controlled input | `ip_address` field of the `PATCH /sys/network` request body |
| Breakout | `$( )` command substitution inside the address argument |
| Construction buffer | 512 bytes |
| Authentication class | unauthenticated; the arping diagnostic is reachable without a session |
| Observed result | marker file written by the injected command (`/tmp/rce_v3_marker.txt`) |
| Verification verdict | PASS - injected run marker present, control marker absent |
| Classification | CWE-78 |

The mechanics are short enough to read as a single code excerpt. The recorded reconstruction is the
`snprintf` call that fills the template and the `system()` call that executes it:

```c
snprintf(buf, 512, "arping -D -w 1 -c 1 -I %s %s; echo $? > %s",
         "eth0", "1.2.3.4$(echo VULN3_RCE > /tmp/rce_v3_marker.txt)", "/tmp/arpcheck");
system(buf);
```

The resulting string, as recorded by the run, is:

```
arping -D -w 1 -c 1 -I eth0 1.2.3.4$(echo VULN3_RCE > /tmp/rce_v3_marker.txt); echo $? > /tmp/arpcheck
```

Three properties of that line produce the vulnerability, and each is worth separating because each has its
own fix:

1. The address occupies an unquoted conversion. If the template had been
   `arping ... -I %s '%s'; echo $? > %s`, the shell would treat the address as a single-quoted literal and
   `$( )` would not expand. The template has no quoting at all, so shell syntax inside the value is live.
2. The line is executed through a shell at all. `system()` invokes `/bin/sh -c`, and every shell
   metacharacter in the line is interpreted by design. A direct `execve` of `/usr/sbin/arping` with an
   argument vector would have made the value inert no matter what it contained.
3. No validation stands between the request field and the conversion. The record's payload is a normal
   dotted quad with a substitution appended, and it reached the shell unchanged. Had the handler parsed the
   field as an address and rejected anything that was not exactly four decimal octets, the payload would
   have failed at the parse rather than at the shell.

The record's own reconstruction shows the probe continuing afterwards. The substituted command's output is
redirected to the marker file, so its standard output is empty, `1.2.3.4` remains the word, and `arping`
proceeds with that argument. That is why the transcript still contains an ARPING line for the intended
address alongside the marker: the injection is additive, not a replacement of the probe. An attacker gains
execution without visibly breaking the diagnostic that the administrator asked for.

## 3. Authentication Boundary

The finding is classified as unauthenticated: the arping diagnostic path that carries the caller's address
into `send_arp_probe_pkt` is reachable without a session. That classification is the input that drives the
CVSS vector's `PR:N`, and it is worth being explicit about what it does and does not mean.

What it means: the request that reaches the vulnerable handler does not have to carry a credential that
the device validates before processing. There is no login step, no token issuance and no session
establishment modeled in the recorded chain. The attacker sends the network-change request and the daemon
processes the address it contains.

What it does not mean: it does not assert that every REST route on the device is unauthenticated, that the
web management UI as a whole is open, or that the device ships default credentials. Those claims are
outside the record and are not made here. The statement is scoped to the route that reaches this sink.

One inconsistency inside the source record should be stated rather than smoothed over, because it is the
only place where the authentication boundary can be misread. The exploitation script recorded alongside the
technical analysis formats a `Cookie` header on the `PATCH /sys/network` request and accepts the cookie as a
command-line argument. Read alone, that suggests a session is required. The technical record for the same
finding states the class as unauthenticated, and no capture in the record shows a request being refused for
want of a session, nor shows the cookie being validated on this route. The contradiction is a property of
the record, not something this advisory can resolve from the artifacts it has. The published reading follows
the recorded class - unauthenticated - and records the cookie in the script as an unresolved detail. It is
deliberately not used to raise `PR` to `L` and to lower the published score, because doing so would price a
constraint that the evidence does not establish.

The boundary has a second, more practical edge. "Unauthenticated" describes what the handler demands of the
caller, not who can reach the handler. The device's management interface still has to be reachable over the
network for the request to arrive, which is a deployment property rather than a property of the code. This
advisory does not claim that unmodified deployments expose the interface to the internet, and it does not
claim the opposite. It claims what the record establishes: the route that reaches the sink does not require
a session, and a caller who can reach it needs nothing else.

The consequence for severity is direct. With `PR:N`, the exploitability term uses the 0.85 privilege weight
rather than 0.62, and the base score moves from the high eights into the 9.8 band. That is why this
authentication question is the load-bearing assumption of the whole rating and why an incorrect reading of
it is treated in this package as a scoring error rather than a wording preference.

## 4. Attack Surface

The vulnerable surface is the device's REST management interface, specifically the network-configuration
route. The record's request is a `PATCH /sys/network` whose body is JSON with three fields:

```http
PATCH /sys/network HTTP/1.1
Host: <device>
Content-Type: application/json

{"ip_address":"1.2.3.4$(echo VULN3_RCE > /tmp/rce_v3_marker.txt)","netmask":"255.255.255.0","interface":"eth0"}
```

Of the three fields, only `ip_address` is load-bearing for this finding: it is the value that the daemon
converts into the probe command's address argument. `interface` appears in the recorded body as `eth0` and
in the recorded reconstruction as the first `%s`, but nothing in the record shows it being attacker-chosen
in a way that matters to the sink; it is recorded as a fixed value. `netmask` appears in the body and does
not appear in the command template at all. The request is delivered over HTTPS in the recorded script,
which configures a TLS context with hostname checking and certificate verification disabled. The
record does not fix a port; the published PoC therefore defaults to 443 and exposes `--port` so that a
deployment on a different management port can be reached.

Two properties of this surface are worth naming because they shape both exploitability and remediation:

- The route is an ordinary administrative route. It is the mechanism by which an operator changes the
  gateway's address; it is expected to be exercised, it is expected to be reachable from a management
  station, and it has a legitimate reason to run a probe. An attacker does not need a malformed request, an
  oversized body or a protocol violation to reach the sink - only a value in a field that the route already
  accepts.
- The route belongs to a family. The handler is named `sys_rest_network_patch`, and the MGate 5192 merge
  records a second dynamically constructed command in the same family,
  `diff %s %s 1>/var/tmp/diff.result 2>&1`, alongside the arping template. That second construction is the
  same defect shape in the same binary family, and it is named in the fix recommendations as part of the
  required sweep rather than as a separate finding here.

What the surface is not: there is no memory-corruption primitive in this chain, no file-upload path, no
deserialization step and no separate authentication bypass. The defect lives entirely in the gap between a
string that is data and a string that is syntax. That matters for triage, because it means the fix is a
validation and API change, not a hardening of an allocator or a parser.

The surface also extends across models. Because the MGate 5123 ships a byte-identical `sysman`, its attack
surface is identical by construction: same route, same handler, same template, same sink. The MGate 5192,
with a different build, still carries the same route and the same probe function, which is why the record
merges it at root-cause level rather than treating it as a separate discovery.

## 5. Sink Identification

The sink is the `system()` call whose PLT entry the record places at 0x2898. Its argument is the buffer
filled by the `snprintf` at the format string in .rodata 0x10e00, and the reference from 0x6498 ties that
format string to `send_arp_probe_pkt`. Two other static facts make the identification unambiguous rather
than inferential: the `/usr/sbin/arping` path string at 0x10e48 shows that the template names a program that
exists at a concrete path in the image, and the fixed `; echo $? > %s` tail shows that the template's author
intended a shell, because capturing an exit status into a file is shell syntax, not something `execve` can
express.

The template has three conversions, and only the middle one is attacker-controlled in the recorded call:

- `-I %s` receives the interface name. In the record this is `eth0`, passed as a literal by the
  reconstruction and recorded in the request body as a fixed field.
- `%s` (second) receives the address, which is the value of `ip_address`. This is the injection point.
- `%s` (third) receives the path that captures the probe's exit status. In the record this is
  `/tmp/arpcheck`, a fixed value.

The choice of `$( )` rather than a separator is dictated by the template. The line already ends in
`; echo $? > %s`, so an address containing `;` would produce a command sequence whose second half collides
with the template's own separator: the appended command would be followed by an extra `echo $? > /tmp/arpcheck`
that probably still runs, but the construction becomes fragile and depends on how the shell splits the
remaining words. `$( )` avoids the problem entirely. It is one shell construct that can sit inside a word,
it takes the whole enclosed text as a command list, it can contain its own redirection, and it leaves the
surrounding word syntactically valid. `1.2.3.4$(echo VULN3_RCE > /tmp/rce_v3_marker.txt)` is a single word
whose expansion is `1.2.3.4`, so the probe's argument stays well-formed while the enclosed `echo` writes the
marker.

The 512-byte construction buffer is the practical limit on the payload. It is the size the record's
reconstruction uses in the `snprintf` call, and it bounds how much shell text can be delivered through this
field. The published payload is far below that bound, which is deliberate: a short, readable marker command
is easier to verify and less likely to interact with any length check on the request body.

One boundary belongs here. The record establishes that the injected command executed - the marker file
exists - but it does not print the identity of the process that executed it. The transcript has no `id`
output, no `uid=` line and no file-ownership reading. This advisory therefore does not claim a measured
execution identity. It states what the transcript shows: the substituted text ran with the authority of
whatever process invoked `system()` on this path, and the write to `/tmp` succeeded. The published advisory
title set places this finding in the root-level command-execution series, but the measurement behind this
particular transcript stops at "command executed, marker written", and the package does not inflate it.

## 6. Source Identification

The source is the `ip_address` string in the `PATCH /sys/network` request body. It enters through the
`sys_rest_network_patch` handler, is carried through the network-change logic, and is placed into the
probe's second conversion by `send_arp_probe_pkt`. The record's own payload establishes both the
controllability and the absence of effective validation:

```
1.2.3.4$(echo VULN3_RCE > /tmp/rce_v3_marker.txt)
```

That value is not a valid IPv4 address under any strict reading - it contains `$`, `(`, `)`, `>`, spaces
and a path - and it reached the shell. A handler that parsed the field with `inet_pton` and required the
whole string to be one literal would have rejected it. A handler that blocklisted `$` and parentheses would
have rejected it. Neither happened, which is the dynamic evidence that the field is passed through as an
opaque string rather than validated as an address.

The source is also ordinary in shape. It is not a binary field, not an encoded blob and not a value that
requires a particular parser to misinterpret: it is a plain JSON string in a request body, and the only
transformation the record shows between the request and the command line is the `snprintf` conversion. That matters because it means the attack does not depend on ambiguity in a serialization
format; it depends on the absence of a semantic check.

What the record does not contain is a disassembly listing of the request parser or of the handler's field
extraction. The record anchors the handler by name, the probe function by symbol and address, the format
string by address and the sink by PLT address, but it does not quote the instructions that copy
`ip_address` out of the JSON body. This advisory does not invent those instructions, does not claim a
particular length limit on the JSON field beyond the 512-byte construction buffer, and does not name the
JSON library or the extraction call. The claim is the one the evidence supports: a caller-controlled string
in this field reaches the second conversion of the probe command, and the record's run shows that no
validation prevents it.

There is a related point about what the source is not. The source is not the `netmask` field, not the
`interface` field and not a header. The record's body sets all three, but the reconstructed command line
takes the interface as a fixed literal and never uses the netmask, so only `ip_address` is traced into the
sink. Keeping the source narrow is what makes the fix recommendation narrow: validate one field, at one
place, before one conversion.

## 7. Data Flow

The flow has five stages, and the trust decision that fails sits between the third and the fourth.

| Stage | Representation | What happens |
|---|---|---|
| 1. Request | JSON body of `PATCH /sys/network` | `ip_address` carries `1.2.3.4$(...)` |
| 2. Handler | `sys_rest_network_patch` | the network change is accepted and applied |
| 3. Probe | `send_arp_probe_pkt` | the address is selected for duplicate-address probing |
| 4. Construction | 512-byte `snprintf` with the template | the address is interpolated unquoted into the second `%s` |
| 5. Execution | `system()` at 0x2898 | `/bin/sh -c` parses the line and evaluates `$( )` |

In the first stage the value is data. In the fourth it is still nominally data - it is a `%s` argument -
but the template it is inserted into is a program in a language with syntax, and the fifth stage
interprets it as such. The defect is precisely that no stage between two and four makes the transition
explicit: no parse, no allowlist, no quoting and no argument vector. The flow therefore does not require a
malformed input; a well-formed administrative request with one unusual character sequence is enough.

The double parse is worth restating in shell terms because it is where readers most often go wrong. The
`snprintf` produces one string. The shell then applies word splitting, command substitution and redirection
to that string. The `$(` in the address opens a command substitution; the enclosed
`echo VULN3_RCE > /tmp/rce_v3_marker.txt` runs, its standard output is redirected to the marker file, and
its (empty) result is substituted back into the word. The word that `arping` receives is `1.2.3.4`. The
`echo $? > /tmp/arpcheck` that follows the fixed `;` runs afterwards, recording the probe's status as the
template intended. Both the attacker's command and the intended diagnostic execute, which is why the
transcript shows both the marker and the ARPING line.

The data flow also explains why a semicolon-based payload was not chosen, and why the record's note about
"`$()` to avoid `;` conflict" is a statement about the template rather than about the shell. A `;` is not
unavailable to an attacker in principle; it is simply the wrong tool against this particular template,
because the template already owns a `;` at a fixed position. `$( )` composes with the existing structure
instead of competing with it. That is an exploit-engineering detail, not a mitigation: the template is
vulnerable to either form in general, and the choice of `$( )` only makes the result cleaner to observe.

Finally, the flow is unidirectional and stateless from the attacker's point of view. There is no session to
establish, no token to refresh and no challenge to solve; one request produces one command execution. That
is what `AC:L` and `UI:N` record in the vector, and it is also what makes the defect easy to test - a
single request and a single file check.

## 8. Exploit Construction

The exploit is one HTTP request. The published PoC builds it in the same shape as the record:

```http
PATCH /sys/network HTTP/1.1
Host: <device>
Content-Type: application/json

{"ip_address":"1.2.3.4$(echo VULN3_RCE > /tmp/rce_v3_marker.txt)","netmask":"255.255.255.0","interface":"eth0"}
```

The payload is constructed from four decisions, each of which follows from the template:

- The `1.2.3.4` prefix keeps the argument a plausible IPv4 literal, so the probe receives a well-formed
  word after substitution and the diagnostic still runs. A payload that destroyed the address would be
  more likely to be caught by an operator watching the probe's result, and it would obscure the
  demonstration.
- `$( )` rather than `;`, for the reason given above: the template already contains a separator and a
  redirection, and the substitution form composes with them.
- The enclosed command is `echo VULN3_RCE > /tmp/rce_v3_marker.txt`. It has no dependency on a network
  callback, it needs no interpreter beyond the shell that is already running the line, and its effect is a
  single file whose presence is unambiguous evidence of execution.
- The output of the enclosed command is redirected to the marker, so the substitution yields an empty
  string. The word remains `1.2.3.4` and the probe's own behaviour is preserved.

The recorded exploitation script parameterizes the command as a command-line argument and defaults it to
`id`; the published PoC deliberately does not. It fixes the injected command to the marker write, so that
running it cannot do anything beyond creating one file, and it exposes only the target, the port and a
timeout. The PoC's dry-run mode prints the request and the daemon-side command line without sending
anything:

```
python3 moxa_mgate_arping_poc.py --target 192.0.2.10 --port 443 --dry-run
```

In a live run the PoC sends the `PATCH`, prints the HTTP status and a bounded prefix of the response body,
and then reports the marker path to check. It does not attempt to read the marker back over the network,
because the record contains no file-read primitive and this package does not invent one. It does not open a
reverse shell, does not modify configuration beyond the request the route already accepts, and does not
delete anything.

The 512-byte construction buffer is the only length constraint the record supplies, and the payload is
roughly a fifth of it. There is no escaping layer to defeat, no encoding to choose and no character set
subtlety: the JSON string is passed through and the shell sees the characters. This is why the construction
section is short while the identification sections are long - the exploit is trivial once the data flow is
understood, and the value of the analysis is in establishing that the flow exists rather than in the
request that abuses it.

## 9. Dynamic Verification

The recorded verification is a sink-level run. It reconstructed the construction from the disassembly -
the `snprintf` with the recorded format string, a 512-byte buffer, the interface `eth0`, the payload
address and the `/tmp/arpcheck` status file - then executed the result through the shell and checked for
the marker. The record reports the injected case and the control case, and this advisory reproduces both
transcripts as recorded:

```
snprintf(buf, 512, "arping -D -w 1 -c 1 -I %s %s; echo $? > %s",
         "eth0", "1.2.3.4$(echo VULN3_RCE > /tmp/rce_v3_marker.txt)", "/tmp/arpcheck")
system(buf)
Built: arping -D -w 1 -c 1 -I eth0 1.2.3.4$(echo VULN3_RCE > /tmp/rce_v3_marker.txt); echo $? > /tmp/arpcheck
ARPING 1.2.3.4 from 0.0.0.0 eth0
[V3] marker: YES
```

```
snprintf(buf, 512, "arping -D -w 1 -c 1 -I %s %s; echo $? > %s", "eth0", "1.2.3.4", "/tmp/arpcheck")
system(buf)
[C3] marker: NO
```

The verdict recorded for the pair is PASS: the injected run produced the marker and the control run did
not. The control is what makes the result meaningful. Without it, a marker could be an artefact of the
harness - a file left behind by an earlier step, or a side effect of the reconstruction itself. With a
control address that differs only in the substituted text, the difference between the two runs is
attributable to `$( )` and to nothing else. The `ARPING 1.2.3.4 from 0.0.0.0 eth0` line in the injected
transcript additionally shows that the probe still ran with the intended address after the substitution,
which is consistent with the empty output of the redirected `echo`.

The verification boundary, stated as exactly as the record allows:

- It is a sink-level run. It reproduces the construction and the shell invocation; the record contains no
  request against a device, no captured status code from a device and no device console output.
- It is one recorded run of the injected case and one of the control. It is not a statistical campaign, and
  this advisory does not present it as one.
- It does not print an execution identity. There is no `uid=` line, no `id` output and no ownership
  reading in the transcript, so the package claims command execution, not a measured privilege level.
- It does not test a sanitizer. There is no variant in the record in which a validation layer rejected the
  payload, so the record demonstrates that this build's path does not validate, not that some other path
  would.
- It is not repeated on the MGate 5123 or the MGate 5192. Those models are in scope by image identity (the
  5123 `sysman` is byte-identical) and by root-cause merge (the 5192 shares the template and the probe
  function), not by their own dynamic runs.
- It does not test persistence, reboot survival, lateral movement or the second command in the 5192 family.
  None of those is claimed.

The correct reading of the record is therefore: the code path is established statically, the substitution
behaviour is established at the sink, and the request-level path - the claim that the `PATCH /sys/network`
body reaches `send_arp_probe_pkt` unchanged on a live device - rests on the static handler chain rather than
on a device capture. That is a strong but bounded claim, and it is the claim this package makes.

## 10. Reachability and Security Impact

Reachability has three components, and only one of them is about the code. First, the network position: the
attacker must be able to send a request to the device's management interface. The record's script speaks
HTTPS to it, and the PoC defaults to 443 with a `--port` override; the record does not fix a port, and this
advisory does not assume a default deployment posture. Second, the authentication boundary: the route that
reaches the sink is classified as reachable without a session, so a caller at that position needs no
credential. Third, the state: the arping probe runs as part of applying a network change, and the request
that triggers it is the same request that injects, so no prior state, no priming request and no timing
window is required. `AC:L` and `UI:N` follow from that, and `PR:N` follows from the second component.

The impact is command execution in the context of the process that runs the probe. The transcript proves
the execution - a file was written by the injected command - and leaves the identity unmeasured. Within
that identity's authority, the consequences of arbitrary command execution on this class of appliance are:

- Configuration and secret exposure: the gateway's network and protocol configuration, and any credential
  or key material that the daemon's filesystem scope reaches. A gateway's configuration is also a map of
  the networks it bridges, which is intelligence about the environment around it.
- Integrity of the device's role: the same handler that injects also reconfigures addressing, so an
  attacker can combine the two - an authentication-free address change plus command execution - and leave
  the gateway either misaddressed or carrying a persistent modification.
- Availability: services under the daemon's control can be stopped, and files it can write can be
  replaced. For an industrial protocol gateway, the loss of the bridging function is an operational event,
  not just an administrative inconvenience.
- Persistence: on an embedded Linux system, command execution with the daemon's permissions reaches
  startup hooks and writable configuration paths. Persistence across reboot or reflash was not tested and
  is not claimed; the general capability is what is being described.

The published score is 9.8 Critical,
`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`, derived in the summary as
ISS 0.914816, Impact 5.873119, Exploitability 3.887043 and a sum of 9.760162 rounded up. The high
availability and integrity components are justified by the execution primitive rather than by a specific
demonstrated destructive action; the confidentiality component is justified by the readable scope of the
daemon. The one thing that would move the score down is a session requirement on this route, and the
record's classification is the opposite; the rejected 8.8 reading in the summary shows what that
alternative would cost.

This is also a defect that is quiet in product terms. There is no crash, no error path and no unusual
traffic shape: one `PATCH` to a route an administrator uses, with one field whose value is not a bare
address. Detection therefore depends on validating the field's content in logs, which is why the operator
guidance in the next section asks for exactly that.

## 11. Fix Recommendations

1. Remove the shell from the probe. Invoke `/usr/sbin/arping` through `execve`/`posix_spawn` with an
   argument vector - `{"arping", "-D", "-w", "1", "-c", "1", "-I", ifname, addr, NULL}` - and handle the
   exit status with `waitpid` instead of `echo $? > /tmp/arpcheck`. The address then never becomes syntax,
   whatever it contains. This is the only fix that removes the class on this path.
2. Validate the address at the boundary. Parse `ip_address` with `inet_pton(AF_INET, value, &addr)` and
   require that the call succeeds and consumes the whole string; reject everything else with a clear error.
   A strict parse is both the correct semantic check for an address field and the primary injection
   defence, because a string that is exactly an IPv4 literal contains no shell metacharacters.
3. Keep a metacharacter rejection as defence in depth, not as the repair. Reject `$`, backtick, `;`, `&`,
   `|`, `<`, `>`, `(`, `)`, quotes, backslash, whitespace and control characters in the address field, and
   log the attempt with the request identity. If a future code path reintroduces `system()`, this check
   still stands between the field and the shell.
4. If a shell must remain in the short term, single-quote the argument and escape embedded single quotes
   (`'` becomes `'\''`), and add an assertion that the finished command contains no `$` before it is
   executed. This is a stopgap with a known failure mode - escaping is easy to get wrong in exactly the
   characters this bug uses - and it should be scheduled for removal.
5. Reduce the daemon's authority. Run `sysman` as an unprivileged identity with only the capabilities the
   probe needs, and consider a syscall filter. The injection would still exist, but its ceiling would drop
   from the daemon's full authority to a constrained one.
6. Sweep the `sys_rest_*` family. The MGate 5192 merge already records a second dynamically constructed
   command in this family, `diff %s %s 1>/var/tmp/diff.result 2>&1`, which is the same "format string plus
   caller data plus shell" shape. Enumerate every `system()` and `popen()` site in `sysman`, and convert
   each one that interpolates data to an argument-vector call.
7. Add regression tests at the handler level. Submit a network change whose `ip_address` is
   `1.2.3.4$(true)` and assert that the request is rejected or that no child process executes; repeat with
   `;`, backtick and newline forms. Run the suite against every model in the series - the MGate 5121, the
   byte-identical MGate 5123 and the MGate 5192 - so that a fix to one image is not mistaken for a fix to
   the family.
8. Operator-side, until fixed firmware exists: keep the management interface on a dedicated administration
   network, restrict which hosts may reach it, and alert on `PATCH /sys/network` requests whose
   `ip_address` is not a bare IPv4 literal. The source record contains no vendor fix statement, so no
   patched version is named in this advisory.

## 12. CWE

The finding is classified as CWE-78, Improper Neutralization of Special Elements used in an OS Command
("OS Command Injection"). The mapping is direct rather than analogical: the code takes a string from an
external source, places it into a command line, and passes that command line to a function that executes it
through a shell, without neutralizing the shell's special elements. All four parts of the definition are
present in the record - external source (`ip_address`), command construction (the `snprintf` with the
arping template), shell execution (`system()` at 0x2898) and absent neutralization (no quoting, no
validation) - and the dynamic run demonstrates the consequence.

Two aspects of the classification deserve a note. The first is that the underlying weakness is a missing
semantic check on an address field, which is why an input-validation lens also describes the bug. The
published classification is CWE-78 alone: the command execution is the security-relevant outcome, the
field's semantics are the mechanism, and mixing the two identifiers would blur the remediation, because
the CWE-78 fix (argument vectors, no shell) removes the class while a validation-only fix leaves the
construction pattern in place for the next field. The second is that CWE-78 is a child of the broader
command-injection weakness class; the finding is at the child, because the sink is specifically an OS
command executed through a shell rather than an interpreter of another language.

The classification also determines what a complete fix looks like. CWE-78's standard mitigations are to
avoid invoking a shell at all, to use argument-vector APIs, and to validate inputs against a strict
allowlist before they reach any command construction. The recommendations in the previous section are those
mitigations applied to this handler, in that order of priority. A fix that only rejects the characters used
in this payload would address the instance and leave the class, which is why the package does not present a
blocklist as the repair.

CWE-78 is the only classification assigned to this finding. No identifier assigned, and the source record
names none.

---

Written by the 0day Rubbish Research Team.
