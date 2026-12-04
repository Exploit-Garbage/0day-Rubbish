# Moxa MGate 5121 Series Firmware MGate-5121-series-firmware-v2.0 - Local Log Clear diff Command Injection

Advisory: https://0day-rubbish.com/blog/diff-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

> **Update - vendor response:** The vendor has investigated these findings and determined that the product is not affected. Moxa's testing on physical MGate 5121 devices running firmware v2.0, together with a review of the source, found the functions involved reachable only with valid authentication and appropriate privileges, and could not reproduce command injection through the inputs described in this advisory. The vendor's statement is reproduced here for the record; the original research below is unchanged.

## 1. Overview

This advisory documents a command injection in the local-log clear action of Moxa's MGate 5121
series industrial protocol gateway, firmware MGate-5121-series-firmware-v2.0. The defect is a
single string that crosses a boundary it should never cross: the caller's log path travels from a
JSON request body into a `diff` command line and from there into `system()`, where `/bin/sh` parses
it a second time and executes whatever the semicolons in it introduce. No memory corruption, no
deserialization and no transport-layer weakness is involved. The entire chain is one unquoted `%s`
in one format string.

The component is the device's management program, recovered from the firmware image under the name
`sysman`. In the analyzed image that binary is 105,500 bytes with full MD5
`95a9fceae55f562bf2aba7c780d7b6c0` and BuildID `73aed7c47ab574429b72f38282bfcdb030517d45`. Its
handler names follow a mechanical convention that identifies the resource and the HTTP verb -
`sys_rest_<resource>_<action>_<verb>` - and the handler this advisory concerns is
`sys_rest_local_log_clear_post`, whose name already states that it serves a POST to the local-log
clear action of the device's REST-style interface. The same convention makes the handler set
enumerable from the binary's symbol and string material, which is how the research record narrowed
to this one.

The action's purpose is legible from three adjacent strings in the image's read-only data. The image
contains the format string `diff %s %s 1>/var/tmp/diff.result 2>&1`, together with
`cat /var/tmp/diff.result` and `rm -f /var/tmp/diff.result`. Read as a sequence, they describe an
action that compares two operands with `diff`, keeps the comparison output in a temporary file,
reads that file back so it can be returned in the response, and removes it afterwards. Only one of
the two operands can be derived from request content; the rest of the command line - the shell
redirection and the second operand - is fixed by the handler. That asymmetry matters for the
exploit, and it is treated again in sections 6 and 8.

The execution path is short enough to state in one line: `sys_rest_local_log_clear_post` builds the
command with `snprintf` into a 512-byte buffer and passes the buffer to `system()`. `system()` is
imported by `sysman` at PLT offset `0x2898`, and the research record locates two call sites, at
`0x34d4` and `0x10372`. `system()` does not execute a program directly; it hands its argument to
`/bin/sh -c`, so the assembled line is parsed twice - once as a C format string, once as shell
syntax. The second parse is the vulnerability.

The authentication boundary is what raises the finding above a routine authenticated-injection
report. The authentication class recorded for this finding is Unauthenticated: the diff
action is reachable without a session. An attacker therefore needs a TCP path to the management
interface and nothing else - no account, no cookie, no user action. The recorded client script does
take a cookie argument and does forward it, and section 3 explains why that detail is a property of
the client rather than evidence of a server-side gate.

Verification was performed at the sink, and the advisory keeps that boundary visible everywhere it
matters. The record reproduces the construction - the same format string, the same 512-byte
`snprintf`, the same `system()` call - and runs it twice: once with a first operand containing a
semicolon and a marker write, and once with two benign operands. The injected run creates
`/tmp/rce_v2_marker.txt` and the benign run does not, and the record prints the command line the
shell received, so the reader can see the parse rather than infer it. What the record does not
contain is a live HTTP request against MGate hardware. Everything on the request side - the
endpoint, the JSON member name, the verb - comes from the recorded client and from the handler
strings; everything on the execution side comes from the differential reproduction. Sections 9 and
10 keep those two evidence classes apart.

## 2. Vulnerability Summary

| Element | Detail |
|---|---|
| Product | Moxa MGate 5121 series industrial protocol gateway |
| Firmware | MGate-5121-series-firmware-v2.0 |
| Component | `sysman`, 105,500 bytes, MD5 `95a9fceae55f562bf2aba7c780d7b6c0`, BuildID `73aed7c47ab574429b72f38282bfcdb030517d45` |
| Handler | `sys_rest_local_log_clear_post` |
| Entry | HTTPS POST to `/sys/local_log/clear`, JSON body, member `log_file_path` |
| Sink | `snprintf` into a 512-byte buffer with `diff %s %s 1>/var/tmp/diff.result 2>&1`, then `system()` |
| Shell interface | `/bin/sh -c`; `system()` imported at PLT `0x2898`, call sites `0x34d4` and `0x10372` |
| Injection character | `;` - ends the `diff` command and starts a new one |
| Sanitization | none recorded between the JSON member and the assembled command |
| Authentication | Unauthenticated; reachable without a session |
| Result | arbitrary command execution in the `sysman` process context |
| Verification | sink-level differential reproduction, marker present for the injected operand, absent for the control |
| Identifier | no identifier assigned |

The mechanics fit in four sentences. The handler reads a caller-supplied path out of the JSON body.
It substitutes that path, unquoted and unfiltered, into the first `%s` of a `diff` command template.
It assembles the result in a fixed 512-byte buffer and calls `system()`. The shell that `system()`
spawns sees the semicolon in the path, terminates the `diff` invocation there, and executes the
remainder of the string as a fresh command under `sysman`'s identity.

Two preconditions bound the finding, and both are trivially met. The attacker must be able to send
an HTTPS request to the management interface, and the injected text must fit in the buffer alongside
the template. The recorded payload is 47 characters and the command line it produces is 87 bytes,
well inside the 512-byte buffer, so the length constraint costs an attacker nothing. What an
attacker cannot do through this path is choose the second operand, which is the handler's own
value - but as section 8 shows, that operand is not needed.

## 3. Authentication Boundary

The authentication class for this finding is Unauthenticated (Target A): the diff action is
reachable without a session. That classification is the single most load-bearing fact in the
advisory, because it moves the CVSS privileges-required weight from 0.62 to 0.85 and because it
decides whether the finding belongs in a perimeter conversation or an insider one. The handler
itself contains no session check in front of the command construction, and the attack path
documented here consists of the request body and the format string with nothing in between.

The recorded client script is the one place in the material that could be read as contradicting
that. It takes a cookie as its second command-line argument and sets a `Cookie` header on every
request it sends. Two readings are possible: that the endpoint requires a session and the client
therefore carries one, or that the client was written to carry one and the requirement is an
assumption. The record's authentication class settles the question in favour of the second reading,
and the client's argument is what it is - a string the operator supplies, not a check the handler
performs. The PoC shipped with this advisory is written to the same class: it sends no cookie, and
its request is the bare JSON POST. Anyone reproducing the finding on their own hardware will learn
the boundary in a single request.

What the boundary does not do is soften the impact. This is not a case where the attacker "only" has
an unauthenticated action with a limited effect. The action's effect is arbitrary command execution,
so the absence of a session requirement converts a management-plane feature into a network-reachable
execution primitive. The reverse case - an authenticated injection - is common and is scored lower
precisely because the attacker has already convinced the device that they are an operator; here
there is no such step, and the rejected scoring reading in the summary exists to keep that
difference explicit.

The boundary also has a defensive consequence that section 11 leans on. A handler that is meant to
be reachable before authentication must be written to a stricter standard than an authenticated
one, because its input is by definition untrusted at the point of arrival. The local-log clear
action takes a path from an unauthenticated caller and puts it in a shell command; whatever the
intent of the feature was, the implementation treats unauthenticated text with the confidence of
authenticated text, and that mismatch is the root cause as much as the missing filter is.

## 4. Attack Surface

The attack surface is the device's management interface: an HTTPS service on the gateway that
answers REST-style paths, with request and response bodies in JSON. The recorded client posts to
`/sys/local_log/clear`, and the path shape - a `/sys/` prefix, a resource segment, an action
segment - is consistent with the handler naming convention `sys_rest_<resource>_<action>_<verb>`
that `sysman` uses internally. The interface is small and enumerable, which is what makes a
string-driven audit productive on this target: the handler set maps almost one to one onto the
request paths.

Within that surface the audit narrowed to the handlers that build command lines. The record's
sweep found `system()` imported at PLT `0x2898` and called from two sites, `0x34d4` and `0x10372`,
and found the `diff` template among the image's read-only strings next to the `cat` and `rm -f`
companions that belong to the same action. Two call sites are a small enough set to enumerate by
hand, and the `diff` template is the member of that set whose operands come from request content.
The other call site is recorded as a site but is not characterized in the material behind this
advisory, so it is not described here; it is named in section 11 only as something a fix must
review.

The surface has three properties that matter for exploitation. It is network-facing, so the
attacker's position is a socket rather than a console. It is unauthenticated for this action, so
there is no credential step to prepare. And it is a management interface with an ordinary
management shape, so a POST carrying a `/sys/local_log/clear` path and a JSON body is
indistinguishable in form from legitimate traffic. The last property is a detection problem rather
than an exploitation one, and section 10 treats it as such.

Components that narrow out of the surface: the firmware image's update and reset flows are not part
of this finding and were not audited here; the gateway's protocol-bridging data plane is not
reachable through this handler; and nothing in the record suggests that the diff action can be
reached through any interface other than the HTTPS management service. The record also contains no
statement about which network the management service listens on by default, so the advisory does
not predict a default exposure posture - an operator knows their deployment, and section 11 asks
them to apply it.

## 5. Sink Identification

The sink is the pair `snprintf` and `system()` in `sys_rest_local_log_clear_post`. Reconstructed,
the construction the record analyses is:

```c
snprintf(buf, 512, "diff %s %s 1>/var/tmp/diff.result 2>&1",
         "/safe1;echo VULN2_RCE > /tmp/rce_v2_marker.txt;", "/safe2");
system(buf);
```

Three features of that snippet carry the finding. The format string is a shell command, not a
program invocation. The first `%s` is the caller's value, inserted verbatim. The buffer is passed to
`system()`, which is defined to execute its argument with `/bin/sh -c`; the library call is the
guarantee that a shell parser sits between the handler and the kernel, and it is the product's own
choice of interface rather than anything the attacker supplies.

The recorded run shows exactly what the shell receives, which is more convincing than any paraphrase
of it:

```
diff /safe1;echo VULN2_RCE > /tmp/rce_v2_marker.txt; /safe2 1>/var/tmp/diff.result 2>&1
```

The parse is mechanical. The shell reads the line into command separators at the two semicolons and
gets three command lists: `diff /safe1`, then `echo VULN2_RCE > /tmp/rce_v2_marker.txt`, then
`/safe2 1>/var/tmp/diff.result 2>&1`. The first fails immediately because `/safe1` does not exist;
that failure is irrelevant, because the shell had already decided where the command boundaries were
before it ran any of them. The second writes the marker. The third attempts to execute `/safe2`,
which also does not exist, and its redirection truncates the diff result file. The marker's presence
is attributable to the second list alone.

The trailing semicolon in the payload is deliberate and worth naming, because it is the difference
between a payload that merely injects and one that leaves the rest of the line well formed. Without
it, the handler's second operand - `/safe2` in the reproduction - would be concatenated onto the
injected command as an argument, turning `echo ... > /tmp/rce_v2_marker.txt` into
`echo ... > /tmp/rce_v2_marker.txt /safe2` and writing `/safe2` into the redirection's argument
list. With it, the injected command closes cleanly and the second operand begins its own list. The
attack does not care either way, but a payload that keeps the surrounding line syntactically sane
produces less anomalous output, and it is the form the record used.

The `system()` import at PLT `0x2898` with call sites at `0x34d4` and `0x10372` is the static
evidence that this handler family executes through the shell rather than through `execve` with an
argument vector. That distinction is the whole class boundary: `execve` with an argument vector
would pass `/safe1;echo ...` as a single operand and `diff` would fail to open a file with that
name; `system()` interprets it. A fix that keeps `system()` and adds filtering is a filter problem;
a fix that moves to an argument vector is not.

## 6. Source Identification

The source is the `log_file_path` member of the JSON body posted to `/sys/local_log/clear`. The
recorded client builds it as a JSON object with one member and posts it with
`Content-Type: application/json`:

```json
{"log_file_path": "/safe1;echo VULN2_RCE > /tmp/rce_v2_marker.txt;"}
```

The client's code path is a single call: serialize the object, construct a POST request to the
target's `/sys/local_log/clear`, wrap it in a TLS context with certificate verification disabled -
a lab convenience that the record states explicitly - and send it with a ten-second timeout. The
response status is reported and the script does not interpret the body. That is the entire
client-side surface, and it is why the request-side claim is easy to state precisely: the only
externally controlled value in the request is the one that becomes the first `%s`.

No sanitization step is recorded between that member and the format string. There is no length
check, no character class check, no allowlist, no `realpath` confinement and no quoting. The record's
static evidence is the format string and its companions; its dynamic evidence is the built command
line. Neither shows a filter, and the differential result shows that a semicolon survives whatever
the handler does. For the purposes of this advisory, the absence of a recorded filter is the
finding: the value's only processing is the substitution itself.

The companion strings tell us what the handler does around the sink, and they are worth reading as a
group because they explain why this action is attractive cover. `cat /var/tmp/diff.result` is how
the result reaches the response. `rm -f /var/tmp/diff.result` is the cleanup that runs afterwards.
Both are constant strings, so neither is a second injection point - but both confirm that the action
is designed to produce an artefact and then destroy it, which is the behaviour section 10 discusses
as an audit-evasion property.

What the source does not have to be is long. The recorded payload fits in the buffer with room to
spare, and the character set it needs is one character wide: a semicolon. Everything after the
semicolon is ordinary shell. An attacker who wanted a larger command would be bounded only by the
512-byte buffer and by what the handler's remaining literal text contributes, and even that bound
is not a real obstacle on an embedded device, where the standard second stage is a short command
that fetches or writes a longer one.

## 7. Data Flow

End to end, the flow is a straight line with one reinterpretation in the middle:

```
[attacker]
   |  HTTPS POST /sys/local_log/clear
   |  Content-Type: application/json
   |  body: {"log_file_path": "/safe1;echo VULN2_RCE > /tmp/rce_v2_marker.txt;"}
   v
[sysman]  sys_rest_local_log_clear_post
   |  extract log_file_path                       (no filter recorded)
   |  snprintf(buf, 512, "diff %s %s 1>/var/tmp/diff.result 2>&1", path, other)
   |  buf = "diff /safe1;echo VULN2_RCE > /tmp/rce_v2_marker.txt; /safe2 1>/var/tmp/diff.result 2>&1"
   v
system(buf)  ->  /bin/sh -c "<buf>"
   |  shell splits on ";" into three command lists
   |    list 1: diff /safe1                                        (fails, irrelevant)
   |    list 2: echo VULN2_RCE > /tmp/rce_v2_marker.txt            (marker written)
   |    list 3: /safe2 1>/var/tmp/diff.result 2>&1                 (fails, truncates result file)
   v
[device filesystem]
   /tmp/rce_v2_marker.txt                       (attacker-controlled content)
   /var/tmp/diff.result                         (truncated by list 3)
   |  cat /var/tmp/diff.result                  (response path, constant string)
   |  rm -f /var/tmp/diff.result                (cleanup path, constant string)
```

Four properties of that flow are worth naming. First, the taint never crosses a memory-safety
boundary: the path is a string, the buffer is fixed and the record shows no overflow, so nothing in
this chain depends on a corrupted length or a stale pointer. Second, the reinterpretation happens
inside the product: `system()` is `sysman`'s own call, so the attacker does not need to smuggle a
shell through any layer - they only need one metacharacter that survives. Third, the second operand
is not attacker-controlled in this path, which is why the payload closes itself with a trailing
semicolon and lets the handler's own operand form the third command list; the attack works around
the fixed operand rather than through it. Fourth, the response path reads only
`/var/tmp/diff.result`, so the injected command's output is not returned to the attacker directly -
the marker file is the evidence channel in the record, and any real operation would use its own
channel rather than the HTTP response.

The truncation of `/var/tmp/diff.result` by the third command list is a side effect that the
exploit does not need and cannot fully avoid: the handler's redirection is on the last list, so it
always runs. It is worth noting because it is the one observable, device-local artefact of an
otherwise invisible request, and because it shows that the injected request still leaves the action
looking as though it did its job.

## 8. Exploit Construction

The payload is the recorded one, and its anatomy is worth spelling out because each part has a job:

```
/safe1;echo VULN2_RCE > /tmp/rce_v2_marker.txt;
```

- `/safe1` is a well-formed first operand. It keeps the `diff` invocation syntactically ordinary up
  to the semicolon, so the line looks like a comparison of two paths until the shell reaches the
  separator.
- `;` ends the `diff` command list. This is the entire injection primitive: one character that the
  handler does not neutralize and that the shell treats as a command boundary.
- `echo VULN2_RCE > /tmp/rce_v2_marker.txt` is the injected command. In the PoC it is a marker
  write; the record's reproduction uses exactly this text so the result is unambiguous.
- The trailing `;` closes the injected list so that the handler's second operand begins a list of
  its own instead of being folded into the previous command as an argument.

The request that carries it is the whole exploit:

```http
POST /sys/local_log/clear HTTP/1.1
Host: <target>
Content-Type: application/json
Content-Length: 68

{"log_file_path": "/safe1;echo VULN2_RCE > /tmp/rce_v2_marker.txt;"}
```

The PoC shipped with this advisory is `exploit/moxa_mgate_diff_poc.py`. It is a single-request
client, standard library only, with `argparse` for `--target` and `--port`; the default target is
`192.0.2.10`, an address from the documentation range that cannot route to a real device, so an
operator who forgets to pass a target gets a connection attempt against nowhere rather than against
someone else's gateway. It uses HTTPS with certificate verification disabled, matching the recorded
client's lab behaviour, and it sends no cookie, matching the authentication class. Its only action
is the marker write; it does not accept an arbitrary command to run, does not delete anything, does
not attempt to read device state and does not retry.

Two engineering choices in the PoC are deliberate and should be stated rather than discovered. The
payload is built from a fixed template with the marker path interpolated, so the injected command is
always a marker write and never an operator-supplied string - this keeps the tool from becoming a
general-purpose remote executor. And the marker path is `/tmp/rce_v2_marker.txt`, the same path the
record used, so a reproduction against the record's material produces comparable evidence. The PoC
reports the HTTP status and the payload it sent, and it does not claim to have verified execution:
the record's evidence channel for the marker is the device's filesystem, and a client that cannot
read that filesystem must say so instead of inferring success from a 200.

What the PoC deliberately does not do: it does not guess credentials or sessions, because none are
needed; it does not attempt a chain into the gateway's protocol bridging, because the record does
not support one; it does not try the sibling models, because their merge is by code identity and
root cause rather than by a recorded test; and it does not time the request against the handler's
cleanup, because the marker write happens in the shell before the handler's `rm -f` line is ever
reached.

## 9. Dynamic Verification

| Element | Value as recorded |
|---|---|
| Method | sink-level differential reproduction of the construction |
| Replicated | the `snprintf` into a 512-byte buffer, the `diff` format string, the two operands, the `system()` call |
| Injected operand | `/safe1;echo VULN2_RCE > /tmp/rce_v2_marker.txt;` |
| Control operands | `/safe1` and `/safe2` |
| Observation channel | existence of `/tmp/rce_v2_marker.txt` |
| Verdict | PASS - marker present for the injected run, absent for the control |
| Not performed | any live HTTP request against MGate hardware; no request-side packet capture; no measurement of the `sysman` process identity |

The record's transcript of the injected run is:

```
snprintf(buf, 512, "diff %s %s 1>/var/tmp/diff.result 2>&1", "/safe1;echo VULN2_RCE > /tmp/rce_v2_marker.txt;", "/safe2")
system(buf)
Built: diff /safe1;echo VULN2_RCE > /tmp/rce_v2_marker.txt; /safe2 1>/var/tmp/diff.result 2>&1
[VULN2] marker: YES
```

and of the control run:

```
snprintf(buf, 512, "diff %s %s 1>/var/tmp/diff.result 2>&1", "/safe1", "/safe2")
system(buf)
[CTRL2] marker: NO
```

The control is the load-bearing half. A marker appearing after an injected semicolon proves that
something executed; a marker not appearing after two benign operands proves that the execution is
attributable to the injected text and not to the construction, the environment or the harness. Both
runs use the same format string, the same buffer size and the same `system()` call, so the only
variable between them is the operand content. That is the minimum standard for this class of
finding, and the record meets it.

The boundary is narrower than an end-to-end test, and this advisory does not blur it. The record
does not state that a request was sent to a device, and nothing here should be read as a device
observation. What is established at static level is the handler, the format string, the companion
strings, the `system()` import and the call sites. What is established at dynamic level is that the
construction, given a semicolon, executes the text after it. What connects the two is the recorded
client: it names the endpoint and the JSON member, so the request side is documented rather than
measured. A reader who wants device-level confirmation has to run the PoC against their own unit,
and the PoC is written to make that a one-command experiment.

Negatives, stated plainly: no live device request; no test of the second `system()` call site at
`0x10372`; no test of any other handler in `sysman`; no measurement of what identity `sysman` runs
as on the device; no persistence, reboot or recovery testing; no attempt to reach the gateway's
bridged protocols from a shell. The MGate 5123 merge rests on identity of binary, not on a
reproduction, and the MGate 5192 merge rests on identical strings and handlers in a different
build, not on a reproduction either. Those are weaker evidence classes than the 5121 result, and
the affected-products section labels them as such.

## 10. Reachability and Security Impact

Reachability is the finding's defining property. The action is reachable without a session, so the
only precondition is network access to the management interface, and the only step between that
access and execution is a JSON body with one member. There is no credential to obtain, no session to
fix, no token to replay and no user to convince. In CVSS terms the vector is network, low
complexity, no privileges and no interaction, which is why the score lands at 9.8; the arithmetic
is in the summary.

The impact is bounded by what the `sysman` process may do, and that is the honest way to state it.
Command execution in that context gives an attacker whatever the process can read and write, which
on a gateway includes its management configuration, and it gives them a position inside the network
segment the gateway's management interface sits on. On an industrial protocol gateway that position
matters more than it would on a general-purpose server, because the device is deliberately placed
where two networks meet and is trusted from both sides; a compromise of the gateway is a compromise
of the boundary rather than of one host.

The action also has properties that make the compromise quiet. Its whole purpose is to produce a
comparison artefact and then delete it, so the request that carries the payload produces exactly the
traffic the feature is supposed to produce. The handler truncates `/var/tmp/diff.result` as part of
its normal redirection, so even the file activity is unremarkable. An attacker who keeps their
injected command short and does not touch the log material leaves a device that looks as though the
operator asked for a log comparison.

There are limits, and they are stated rather than glossed. The advisory does not claim escape from
the gateway into the industrial protocols it bridges, because the record contains no such test.
It does not claim persistence across a factory reset or reflash, because the record contains no such
test. It does not claim a specific privilege level for the executed command, because the record
contains no measurement of the process identity; the advisory slug characterises the outcome as
root-level and this document states execution in the `sysman` context without adding a measurement
it does not have. And it does not claim a second injection point, because the record's static
evidence covers this one format string and names the other `system()` site without characterizing
it.

## 11. Fix Recommendations

1. Replace the shell invocation with a program invocation. Call `diff` through an `execve`-family
   interface with an argument vector, so the caller's path is one element of `argv` and can never
   become syntax. This removes the class on this action rather than shrinking its alphabet.
2. If `system()` must remain in the short term, do not interpolate the path into the format string.
   Build the argument list separately, single-quote each operand with literal quote escaping, and
   reject operands containing `;`, `&`, `|`, `$`, backtick, newline, `<`, `>` or a quote character
   before the command is assembled. Treat rejection as the only acceptable failure mode; silently
   stripping characters produces a command line the caller did not ask for.
3. Remove the shell redirection from the command. Open `/var/tmp/diff.result` in the handler and
   `dup2()` it onto the child's standard output and standard error. The redirect is one more piece
   of shell syntax on a command line built from request data, and it is unnecessary.
4. Validate `log_file_path` as a path. Confine it to the log directory the action is meant to read
   with an allowlist on characters, a `realpath` resolution and a prefix assertion on the resolved
   path, and reject anything that escapes. A path traversal in this value is a separate weakness
   that the same fix prevents.
5. Decide whether the action needs authentication and enforce the decision. The recorded class for
   the diff action is unauthenticated; if this is an operator feature, put a session in front of it.
   If it must stay pre-session, the input handling in items 1 to 4 is the only thing standing
   between the network and the shell.
6. Run `sysman` with the least privilege the platform allows. A dedicated identity would not stop
   the injection, but it would bound it, and it would make a finding like this one a containment
   problem rather than a full-device compromise.
7. Audit the remaining command constructions. The record names `system()` call sites at `0x34d4`
   and `0x10372`; the second site is not characterized in the material behind this advisory and must
   be reviewed for the same `snprintf`-then-`system()` pattern, as must every other handler whose
   command line contains a `%s` fed by request data.
8. Propagate the fix by code identity, not by model name. MGate 5123 carries the identical `sysman`
   binary by MD5 and BuildID, so it needs the identical patch; MGate 5192 carries the same
   construction in a different build and needs the fix verified in its own image.
9. Add a regression test at the handler level: post a `log_file_path` containing
   `/safe1;echo MARKER > /tmp/marker;`, assert that no marker appears and the request is refused,
   then post a benign path and assert that the action still compares and returns. Run the same test
   against every model the fix is built for.
10. Until a fix ships: keep the management interface of these gateways on a management network,
    do not expose it to untrusted segments, and alert on POSTs to `/sys/local_log/clear` that the
    operator did not initiate.

## 12. CWE

CWE-78, Improper Neutralization of Special Elements used in an OS Command ("OS Command
Injection"), is the primary and only classification claimed here. The mapping is direct rather than
analogical: a value under external control is placed into a command string, the string is executed
by a shell, and the shell's metacharacter grammar - here the semicolon - lets the value's author
introduce additional commands. Nothing in the mapping requires memory corruption, a specific
architecture or a particular language, and nothing about this finding is better described by a
different weakness.

The classic alternative classifications do not fit. It is not CWE-77, because the weakness is
specifically about the operating system command interface and the shell parser that sits in front of
it, not about command construction in the abstract. It is not CWE-88, because no argument-injection
subtlety is needed: the injected text is not smuggled into an argument list, it is concatenated into
a command line that a shell will split. And it is not a path traversal finding, even though the
same value is a path, because the record does not establish that the handler's path handling can be
abused on its own; the recommendation to confine the path is a hardening measure, not a second CWE.

Two related weaknesses are worth naming as contributing conditions without claiming them as
findings. The absence of any input validation on a value that reaches a shell is an input-validation
weakness, and the absence of authentication on the action is what turns a management-plane defect
into a network-reachable one. The advisory states those as context because the fix discussion
depends on them, but it does not inflate the classification with them; CWE-78 describes the defect
that the exploitation actually uses, and the score already accounts for the missing authentication
through the privileges-required metric.

---

Written by the 0day Rubbish Research Team.
