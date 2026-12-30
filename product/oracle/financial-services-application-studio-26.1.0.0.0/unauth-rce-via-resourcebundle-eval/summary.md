# Oracle Financial Services Application Studio 26.1.0.0.0 - Unauthenticated ResourceBundle customNLS eval Remote Code Execution

Advisory: https://0day-rubbish.com/blog/unauth-rce-via-resourcebundle-eval
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

Oracle Financial Services Application Studio 26.1.0.0.0 exposes an unauthenticated resource-bundle generation route at `POST /ofs/api/resourceBundle/generateResourceBundle` on the backend listener at TCP 8080, mounted under `/ofs`. The controller parses the request JSON and extracts the caller-controlled `component.data.customNLS` field. That field is not treated as data: it is interpolated into a JavaScript source template, passed through the bundle generator's parser, duplicate-key filtering, formatter and lint pass, and then evaluated server-side by `eval`. The accepted research record classifies the entry as unauthenticated because the three final independent replays reached the generator and returned target-side `id` output without any password, cookie, bearer token, authorization header, tenant header, or first-login credential.

The defect is a two-stage composition rather than a single missing check. First, the resource-bundle controller accepts a JSON body whose `customNLS` value is a syntactically valid JavaScript object expression, and the generator builds `const nls = ${customNLS}` from that string before parsing it with `espree.parse`. Second, the parsed object must survive duplicate-key filtering and the generator's lint/repair pass, keep an accepted property through source regeneration, and reach the evaluated string. `linter.verifyAndFix` is recorded as a formatting and static-consistency step, not a security boundary, and it does not reject every function-bearing or side-effect-bearing property. The generated fragment is then evaluated with `eval("{\"\"+code+\"\"}")` in the Node backend, so the caller-influenced object runs in the backend account's context instead of being restricted to plain localization data.

The primary sink is the `eval` inside the resource-bundle generator, represented in the restored minified bundle at `server.js:2`. The execution identity observed in every final independent replay is the Node backend account returning `uid=1000 gid=1000 groups=1000`. The proof-file read and delete helpers are secondary sinks: they do not cause the injected object to run, but they make the result observable and the cleanup verifiable, and they independently demonstrate a file-access boundary that a caller-supplied path can reach. The chain therefore binds the command receipt to the target process, not to the proof client.

The evidence channel is a unique target-side file. The object expression carried in `customNLS` writes a JSON receipt containing the requested command, its exit status, stdout and stderr to a unique path; the anonymous read helper returns that receipt, and the anonymous delete helper removes it. Each replay first causes a proof file to appear as a side effect of the injected property, then reads an exact command receipt from it, and then deletes it before the replay completes. An HTTP status code alone is not treated as execution evidence.

Verification was performed in an authorized lab deployment against Oracle Financial Services Application Studio 26.1.0.0.0, over the documented route on HTTP port 8080. Three final independent blind replays passed 3/3: each returned target-side `uid=1000 gid=1000 groups=1000`, a zero command status and a valid structured receipt; each cleanup returned HTTP 200. The target was healthy before the replays and remained healthy afterwards. An anonymous product-root request returned HTTP 200 but produced no command-receipt payload, which establishes reachability rather than code execution. These results are bound to the authorized environment, the named version, this route and the target-side file path; the record does not establish public-host, production, cross-version, containment-escape or external reachability, and this advisory makes no such claim.

No prior disclosure with the same product identity, entry route, input face and eval-injection cause was found in the covered public sources reviewed by the research record. That is a bounded novelty finding: the record does not establish an unqualified global or vendor-awareness claim. No CVE identifier is assigned in the research record for this finding, and none is claimed here.

- Entry point: `POST /ofs/api/resourceBundle/generateResourceBundle` on HTTP port 8080
- Authentication class: unauthenticated; no credential, cookie, token, header or session state was used at any step of the verified chain
- Controlled source: the `component.data.customNLS` JSON string
- Parser: `espree.parse` applied to the template `const nls = ${customNLS}`
- Execution sink: `eval("{\"\"+code+\"\"}")` inside `ResourceBundleGenerator.createNLS`
- Observed execution identity: Node backend account `uid=1000`
- Stability: 3/3 independent replays, with a unique proof file and successful cleanup in each
- Boundary: one authorized lab deployment running the named version; the observation is point-in-time and does not establish public-internet exposure or reachability of any other host

## CVSS Score

- Score: CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H = 8.1 (High)
- Attack Vector: Network - the resource-bundle route is exposed on the backend HTTP listener at TCP 8080 and the authorized lab reached it as a network client
- Attack Complexity: High - the caller-supplied object expression must survive `espree` parsing, duplicate-key filtering, the generator's lint/repair pass and the extraction regex before it reaches `eval`; the accepted shape is narrow and not every syntactically valid input survives the sequence
- Privileges Required: None - the three final independent replays used no password, cookie, bearer token, authorization header, tenant header or first-login credential, so no session is needed to reach the generator
- User Interaction: None - no victim action is involved; the attacker drives the requests directly
- Scope: Unchanged - the demonstrated execution runs inside the vulnerable Node backend under its own account, and the record does not assert lateral impact
- Confidentiality: High - command output and file disclosure are available from the backend account
- Integrity: High - the same authority permits file creation and modification, including the proof-file write used as the evidence channel
- Availability: High - the same authority permits service disruption within the account boundary
- CWE: CWE-95 primary; CWE-94 secondary; CWE-20 adjacent
- Published arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119; Exploitability = 8.22 x 0.85 x 0.44 x 0.85 x 0.85 = 2.221167; sum = 8.094286, rounded up to 8.1

## Affected Products

- Oracle Financial Services Application Studio 26.1.0.0.0. Vendor: Oracle. The affected component is the resource-bundle generation path mounted under `/ofs` on the backend HTTP listener at TCP 8080, specifically `POST /ofs/api/resourceBundle/generateResourceBundle` and its `ResourceBundleGenerator.createNLS` evaluation step.
- Authentication class, as recorded: Unauthenticated: the route and its eval sink were reached without login in all three final independent replays.
- The verified instance was an authorized lab deployment of the named version. No other version, product, host or deployment was tested, and the finding is not a claim about every installation.
- Not claimed: public-internet exposure; reachability of any other host; cross-instance or cross-version exploitability; containment escape or host escape; a full post-exploitation assessment; or affectedness of any component outside the confirmed route.
- The proof-file read and delete helpers `/ofs/api/files/readFile/` and `/ofs/api/files/deleteFiles` are part of the evidence channel. They are not independent vulnerabilities in this advisory and the record does not elevate any other audited API.

## Impact

- Remote unauthenticated code execution as the Node backend account `uid=1000` in the authorized lab deployment. The three final independent replays returned target-side `uid=1000 gid=1000 groups=1000` with a zero command status, tying execution to the target backend rather than to the proof client.
- Confidentiality impact: command output and file disclosure are available subject to the backend account's rights.
- Integrity impact: file creation and modification are available at the same authority, including the unique proof file the chain writes.
- Availability impact: disruption of the service is possible at the same authority.
- The chain needs only network access to the HTTP listener and reachability to the `/ofs` resource-bundle route. It does not require database access, an administrative console login, a documented factory password, a first-login password change, or an internal listener.
- The cleanup evidence is a property of the test method, not a mitigation: the vulnerability does not depend on a leftover file, so occasionally deleting a proof file does not remediate it.
- Root impact, production impact and internet-wide impact are not claimed; the record is explicit that the result is bound to the authorized environment and exact version.

## Mitigation / Fix Recommendations

1. Remove `eval` from resource-bundle generation and construct the result object through a typed object constructor or strict JSON parser.
2. Restrict `customNLS` to plain localization values, numbers, booleans and bounded object/array shapes; reject functions, computed properties and non-localization object semantics.
3. Do not interpolate untrusted JSON into JavaScript source. Parse the data, validate it against a bounded grammar, and regenerate source from a fixed typed template.
4. Require authentication and explicit per-component authorization for resource-bundle generation.
5. Ensure the route returns a job descriptor rather than direct access to caller-selected filesystem paths.
6. Restrict output files to a fixed job namespace, map server-generated identifiers to internal paths, and reject traversal, absolute paths and symlinks.
7. Add a regression rule that fails any build containing `eval`, `new Function` or equivalent dynamic evaluation in a request path.
8. Add tests for function-bearing `customNLS`, duplicate-key function injection, unauthenticated access, path traversal in the proof-file helpers, cross-job access and cleanup failure.

## References

- https://0day-rubbish.com/blog/unauth-rce-via-resourcebundle-eval
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com
- No CVE identifier is assigned in the research record for this finding.

---

Written by the 0day Rubbish Research Team.
