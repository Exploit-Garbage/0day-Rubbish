# Oracle Financial Services Application Studio 26.1.0.0.0 - Unauthenticated ResourceBundle customNLS eval Remote Code Execution

## 1. Overview

Oracle Financial Services Application Studio 26.1.0.0.0 exposes a resource-bundle generation route at
`POST /ofs/api/resourceBundle/generateResourceBundle` on its backend HTTP listener at TCP 8080. The
application is mounted under `/ofs`. The route is reachable without a session: the research record states
that no password, cookie, bearer token, authorization header, tenant header, or first-login credential was
used in any successful step, and that all three final independent replays reached the generator and
returned target-side `id` output. The route therefore does not defeat a login prompt; it reaches a
server-side evaluation service through an unauthenticated dispatch path.

The controller parses the request JSON and passes the caller-controlled `component.data.customNLS` value
into the resource-bundle service, which invokes `ResourceBundleGenerator.createNLS`. The generator
interpolates that value into a JavaScript source template, parses the result with `espree.parse`,
filters duplicate keys, formats and repairs the generated source with `astring.generate` and
`linter.verifyAndFix`, extracts a property with a regular expression, and evaluates the caller-influenced
result with `eval`. The execution identity observed in every final independent replay is the Node backend
account returning `uid=1000 gid=1000 groups=1000`. The chain is therefore a server-side code-generation
and `eval` defect, not a path-traversal, file-write, or deserialization issue.

Three boundary statements belong at the top of any reading of this analysis. First, the dynamic work was
performed in an authorized lab deployment of the named version and route. Second, the result is tied to
the Node backend account `uid=1000`, not to a privileged or host-level identity. Third, the record does
not establish public-host, production, cross-version, containment-escape or external reachability, and
nothing below should be read as such a claim. The written result is stated for the tested version, the
tested route and the tested deployment only.

The research record also bounds novelty. It reports that the covered public-intelligence search found no
prior disclosure with the same product identity, the same `/ofs/api/resourceBundle/generateResourceBundle`
entry, the same `customNLS` input face and the same eval-injection cause. That is a statement about the
sources that were searched; it is not an unqualified global or vendor-awareness claim. No CVE identifier
is assigned in the research record, and none is claimed here.

## 2. Vulnerability Summary

The summary table records the facts established by the research record.

| Item | Value established by the research record |
|---|---|
| Vendor | Oracle |
| Product | Oracle Financial Services Application Studio |
| Version | 26.1.0.0.0 |
| Environment | authorized lab; internal identity externalized to upstream evidence |
| Public entry | `POST /ofs/api/resourceBundle/generateResourceBundle` on TCP 8080 |
| Controlled field | `component.data.customNLS` JSON string |
| Parser | `espree.parse` applied to `const nls = ${customNLS}` |
| Sink | `eval("{\"\"+code+\"\"}")` inside the resource-bundle generator |
| Execution identity | Node backend account `uid=1000 gid=1000 groups=1000` |
| Final verification | 3/3 independent blind replays |
| Authentication boundary | unauthenticated |
| Identifier | no identifier assigned in the research record |

The restored minified bundle represents the controller and generator at `server.js:2`. The controller
parses the request JSON and passes `component.data.customNLS` into
`resourceBundleService.generateResourceBundle`; the generator then invokes
`ResourceBundleGenerator.createNLS`. The recorded evaluation sequence is the following.

```js
espree.parse(`const nls = ${customNLS}`);
const code = /(root: {[\s\S,"]*}),[\s\S]*ar:/gm
  .exec(linter.verifyAndFix(astring.generate(finalNLSBody), eslintJson).output)[1]
  .trim();
resolve(eval("{\"\"+code+\"\"}"));
```

Three details determine the causal chain. The caller-controlled object expression participates in
generated source rather than being treated as inert localization data. The accepted property must survive
the parser, duplicate-key filtering, the lint/repair pass and the extraction regular expression; those
steps are recorded as code-consistency handling and are not a security boundary. The final `eval` runs the
caller-influenced object in the backend process, and the record explicitly notes that the resulting object
is not run in a restrictive sandbox. The recorded preconditions are the mounted unauthenticated route, a
syntactically valid object expression that survives parsing and linting, the generator's expected
structure, and access to the proof-file endpoints.

## 3. Authentication Boundary

The accepted PoC accepts only a target address and an optional command and sends no password, cookie,
bearer token, authorization header, tenant header, or first-login credential. All three final independent
replays reached the generator and returned server-side `id` output without login, so the route and sink
are classified as unauthenticated. The chain does not depend on a documented factory administrator
password or on a standard first-login password-change workflow. It is not moved to an authenticated
classification merely because generated operational data and file helpers are involved.

As a contrast, an equivalent route family that requires a valid session before a service sink would
demonstrate a stronger guard. No such gate was observed on this generation path in the accepted source
and PoC evidence. The proof-file read and delete helpers are used only as anonymous evidence channels;
they do not carry an authentication prerequisite that the generation route lacks, and they do not
themselves make the injected object execute.

The authentication reading is therefore the basis for Privileges Required None in the score. The absence
of an authentication prerequisite is what the record measured, and the record repeats that the final
replays used no credential, cookie, token or session state. That is a direct statement about the verified
chain, not an inference from an HTTP response code.

## 4. Attack Surface

The backend listens on product port 8080 and is mounted under `/ofs`. The resource-bundle family and the
proof-file helpers used by the chain are recorded as follows.

```text
listener :8080
  /ofs/api/resourceBundle/generateResourceBundle
    -> resourceBundle route/controller/service family
    -> ResourceBundleGenerator.createNLS
    -> espree/ast/linter/eval execution path
  /ofs/api/files/readFile/
    -> unique proof-file read endpoint
  /ofs/api/files/deleteFiles
    -> unique proof-file delete endpoint
```

The accepted PoC sends an anonymous JSON body to the generation route, then uses the read helper to
retrieve the receipt and the delete helper to remove the proof file. No public proxy, container
orchestrator, database interface, external identity provider, administrative panel, or unrelated runtime
is inferred. No other audited API is elevated by this finding.

The runtime target is one authorized lab deployment, not a claim about every installation. The chain must
not be promoted from the authorized lab listener to arbitrary public-internet exposure; topology and
gateway position determine such reachability, and the record does not measure those factors. A deployment
that places the listener on an isolated network has a different exposure profile from one that permits a
network client to reach it.

## 5. Sink Identification

The primary sink is the `eval` inside the resource-bundle generator, represented in the restored bundle
at `server.js:2`. The evaluated string is assembled from generated JavaScript after duplicate-key
filtering, and the resulting object is not run in a restrictive sandbox. The record states that
`linter.verifyAndFix` formats and repairs static code consistency; it is not a security boundary and does
not reject all function-bearing or side-effect-bearing properties. The execution identity observed in
every final independent replay is the Node backend account returning
`uid=1000 gid=1000 groups=1000`.

The secondary sinks are the proof-file read and delete helpers. They do not make the injected object run,
but they make the generated result observable and the cleanup verifiable. They independently demonstrate
a file-access boundary that a caller-supplied path can reach. In the accepted PoC the injected object
expression triggers a function call that writes a JSON command receipt to a unique target-side path, and
the read helper returns that receipt to the anonymous caller. The receipt binds the requested command,
its exit status, stdout and stderr, so the evidence is causal and server-side rather than a status code
on an unrelated response.

The distinction matters for classification. The primary defect is the evaluation of attacker-influenced
generated JavaScript. The file helpers are an evidence channel and a related file-access surface; the
record does not present them as a second independent code-execution bug. No memory-corruption sink, no
deserialization sink, and no native execution path is asserted by the record.

## 6. Source Identification

The exploit source is the parsed JSON field `customNLS`, extracted from `component.data.customNLS` by the
accepted controller path. The JSON parser preserves a syntactically valid JavaScript object expression,
including a uniquely named property whose value can contain a function expression. The accepted payload
places that expression in the expected `component.data` object and wraps it in the peripheral fields the
controller expects, so the input reaches the generator's source template.

A usable input must satisfy several sequential conditions. It must remain a parseable object expression;
it must survive duplicate-key filtering and the generator's lint/repair pass; it must keep the accepted
property through source generation; it must reach the evaluated string; and it must write a structured
command receipt to a unique target-side path. These conditions are why the exploit shape is narrow.
Client-side validation, ordinary URL parsing and a successful HTTP response do not establish execution;
the decisive source-to-sink property is the object expression reaching server-side `eval`.

The field is a string inside JSON, and the generator inserts that string into generated source. A payload
author therefore does not supply an object to the JSON parser directly; the author supplies a string that,
once interpolated, becomes an object expression in the generated JavaScript. That double role is the
essential construction of the defect: the same value is simultaneously data in one layer and source in
another. The record's parser and extraction steps are the boundaries that the accepted object expression
must cross.

## 7. Data Flow

The recorded flow is a single generation request followed by an evidence readback and cleanup.

```text
anonymous JSON body
  -> component.data.customNLS
  -> resourceBundle controller/service
  -> espree.parse `const nls = ${customNLS}`
  -> duplicate-key filtering
  -> astring.generate + linter.verifyAndFix
  -> extraction regex preserves the accepted ObjectExpression code
  -> eval executes the caller-influenced generated object
  -> unique proof-file write
  -> anonymous readFile handler
  -> command receipt binds command, exit status, stdout, and stderr
  -> anonymous deleteFiles request removes the proof file
```

The receipt is causal, unique and server-side. Each proof file first appears as a result of the injected
property, is then read with an exact command receipt, and is deleted before the replay completes. The
result is therefore not inferred only from an HTTP status or from a frontend response. The negative
control reinforces the same reading: an anonymous product-root request returned HTTP 200 but produced no
command-receipt payload, which establishes reachability of the product but not code execution.

The generated-source stage is what distinguishes this chain from an ordinary input-validation defect. The
property value is serialized, parsed, filtered, formatted and re-extracted, and only then evaluated. A
payload that merely contains function-like text is not sufficient; the accepted property has to survive
each transformation and remain in the extraction result. The record's duplicate-key filtering and
extraction regex are the specific steps that determine whether a given object expression is usable.

## 8. Exploit Construction

The recorded PoC CLI accepts a target address and an optional command.

```text
python3 poc.py <target-address> [command]
```

The script constructs only an anonymous JSON object request, a helper operation, a proof-file read and a
cleanup delete. The command is fixed to the non-destructive `id`; the exploit does not drop persistence,
create infrastructure, exfiltrate secret data, modify application configuration, or restart the target.
The payload uses a uniquely named object-expression property that triggers a function call and writes a
JSON command receipt to a unique target-side path. The PoC does not embed a real host, user, password,
key, token, or public IP address.

A sanitized generation request has the following shape. The recorded client sends the JSON body with a
plain-text content type.

```http
POST /ofs/api/resourceBundle/generateResourceBundle HTTP/1.1
Host: <target-host>:8080
Content-Type: text/plain

{"component":{"componentName":"demo","layout":[],"data":{"customNLS":"<object expression>"}},"obj":{"componentType":"SINGLE_PAGE"},"mode":"object"}
```

The `customNLS` value is a serialized object expression whose accepted property calls `require` to write
the receipt and to run the requested command through `/bin/sh -c`. The property name is chosen so that
duplicate-key filtering keeps it, and the receipt is written as JSON so the readback helper can return a
structured result. The chain then reads the same path through the anonymous read helper and deletes it
through the anonymous delete helper; a failed read, a missing receipt field, a mismatched command or a
non-integer exit status is treated as a chain failure.

The PoC distributed with this advisory is an adaptation of the recorded exploit. It takes `--target` and
`--port`, defaults to the documentation address `192.0.2.10` on port 8080, keeps the recorded
generation-read-delete sequence and the receipt validation, and moves the proof directory into a
`--proof-dir` option that defaults to `/tmp/`. Its default command is `id`; it generates a unique proof
marker, writes only that proof file on the target, and removes it before returning. The original recorded
PoC's proof directory was a fixed lab path, which is deliberately not hardcoded in the distributed
script. The adaptation preserves the verification mechanism while keeping the default action
non-destructive.

## 9. Dynamic Verification

The dynamic record contains the following observations. Internal verification references are retained in
the research record and are not reproduced here; the table records the control, the result and the record
entry that supports it.

| Control | Result | Supporting record |
|---|---|---|
| Pre-replay health | authorized environment ready; listener and health check passed | pre-replay health entry |
| Final independent replay 1 | passed; request 201; target `id` output; cleanup 200 | final replay 1 entry |
| Final independent replay 2 | passed; request 201; target `id` output; cleanup 200 | final replay 2 entry |
| Final independent replay 3 | passed; request 201; target `id` output; cleanup 200 | final replay 3 entry |
| Post-replay health | target remained ready | post-replay health entry |
| Generator source path | `customNLS` reaches object parse and eval | generator source entries |
| Static generator identity | eval path and extraction regex confirmed | static generator entry |
| Route ownership | port 8080 listener owned by the target backend | listener ownership entry |

Positive result: 3/3 final independent blind replays returned target-side
`uid=1000 gid=1000 groups=1000`, a zero command status, and a valid structured receipt. Negative control:
the anonymous product-root request returned HTTP 200 but produced no command-receipt payload; it
establishes reachability, not code execution. Cleanup control: each replay's unique proof file was deleted
successfully. There was no credential, environment blocker, or residual-marker gap.

The recorded limitations are as follows. First, the result is bound to the authorized environment, product
version, route and target-side file path. Second, it does not establish public-host, production,
cross-version, containment-escape, or external reachability. Third, the final replays used the
non-destructive `id` command, not a full post-exploitation assessment. Fourth, the demonstration cleaned
up its unique proof file and left no residual marker. These limitations are part of the finding and are
not a reason to lower the impact of the demonstrated code execution within the measured account boundary.

## 10. Reachability and Security Impact

The route is reachable on HTTP port 8080 in the authorized deployment network. Code executes under the
Node backend account represented by `uid=1000`. Subject to that account's rights, successful exploitation
can disclose data, create or alter files, run additional commands, and disrupt the service. The PoC did
not perform lateral traversal, credential theft, persistence, or external command execution.

No production, internet-facing, multi-tenant, or cross-version deployment is inferred. The technical
reachability boundary is the authorized environment and exact product version cited by the accepted
evidence. The record is explicit that the impact is bounded to the backend account boundary and does not
assert a privileged identity or a wider blast radius.

The published base vector is:

```text
CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H = 8.1 (High)
```

Its arithmetic is ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
Exploitability = 8.22 x 0.85 x 0.44 x 0.85 x 0.85 = 2.221167; sum = 8.094286, rounded up to 8.1.
Privileges Required is None because no session is needed: all three final replays reached the generator
and its eval sink without a credential, cookie, token, header or login state. Attack Complexity is High
because the caller-supplied object expression must survive parsing, duplicate-key filtering, lint/repair
and the extraction regex before it reaches `eval`, and the accepted shape is narrow. Confidentiality,
Integrity and Availability are each High because the demonstrated execution runs inside the backend
account and can read and alter data, create files and disrupt the service at that authority.

## 11. Fix Recommendations

1. Remove `eval` from resource-bundle generation and construct result objects through a typed object
   constructor or strict JSON parser.
2. Restrict `customNLS` to plain localization values, numbers, booleans, and bounded object and array
   shapes; reject functions, computed properties, and non-localization object semantics.
3. Do not interpolate untrusted JSON into JavaScript source. Parse the data, validate it against a bounded
   grammar, and regenerate source from a fixed typed template.
4. Require authentication and explicit per-component authorization for resource-bundle generation.
5. Ensure the route returns a job descriptor rather than direct access to caller-selected filesystem
   paths.
6. Restrict output files to a fixed job namespace, map server-generated identifiers to internal paths,
   and reject traversal, absolute paths, and symlinks.
7. Add a regression rule that fails any build containing `eval`, `new Function`, or equivalent dynamic
   evaluation in a request path.
8. Add tests for function-bearing `customNLS`, duplicate-key function injection, unauthenticated access,
   path traversal in the proof-file helpers, cross-job access, and cleanup failure.

These recommendations follow the recorded defect. The primary repair is to remove the dynamic evaluation
and the source interpolation that feed it. The authorization and path controls are defense in depth for
the route family and the evidence helpers; they do not substitute for removing the eval sink. The
regression rule is intended to catch reintroduction of the same pattern in a request path.

## 12. CWE

Primary weakness: CWE-95 (Improper Neutralization of Directives in Dynamically Evaluated Code), because
the server evaluates attacker-influenced generated JavaScript. The accepted `customNLS` object expression
becomes part of generated source and is then passed to `eval` inside the backend, which is the defining
condition of the class. Secondary weakness: CWE-94 (Improper Control of Generation of Code), because the
defect includes the server-side creation of code from caller-influenced content before evaluation.
Adjacent weakness: CWE-20 (Improper Input Validation), because the product accepts syntactically valid
but semantically unsafe localization content without a restricted data schema.

The fixed classification for this finding is CWE-95 as the primary class, CWE-94 as the secondary class,
and CWE-20 as the adjacent input-validation class. The published base vector restating the score is
`CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H = 8.1 (High)`, with the arithmetic given in section 10.

---

Written by the 0day Rubbish Research Team.
