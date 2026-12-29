# Oracle Enterprise Manager Ops Center 12.4.0.1201 - Unauthenticated OCDoctor ECUpload JSP RCE

Advisory: https://0day-rubbish.com/blog/unauth-rce-ocdoctor-ecupload-jsp-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

Oracle Enterprise Manager Ops Center 12.4.0.1201 exposes the OCDoctor ECUpload handler at
`POST /OCDoctor/ECUpload` on the management HTTPS listener at TCP 9443. The handler is reachable without a
session: the recorded OCDoctor `web.xml` maps `/ECUpload` into the OCDoctor application context and contains
no `security-constraint` for that route, and no application-level authentication or authorization filter
specific to the upload handler is present. The context's default filter, `CacaoDefaultFilter`, is recorded
as handling recommended security headers rather than access control. The chain therefore does not defeat a
login prompt; it reaches a sensitive filesystem-write handler through the public OCDoctor dispatch without
encountering any product authentication gate.

The defect is a two-stage composition. First, `OCDoctorECUploadServlet.processRequest` reads the HTTP
`filename` header, concatenates that value to the fixed upload base `/var/tmp/opscenter/`, and opens a
`FileOutputStream` before the multipart request body is parsed. The handler performs no canonicalization and
no prefix assertion between the concatenation and the stream open. Parent-directory segments in the header
therefore escape the intended upload directory and select a destination in another filesystem tree. Second,
the multipart item bytes are copied into that destination, and because the chosen destination is inside the
runtime OCDoctor web-application root, the written content is JSP source that the application server later
compiles and executes. A subsequent GET to the uploaded `/<marker>.jsp?cmd=<command>` causes the container
to run the attacker-supplied command as the privileged application process.

The recorded line evidence identifies the primary sink precisely: `OCDoctorECUploadServlet.java` reads the
`filename` request header at line 49, concatenates the base and the header value at line 50, and opens
`new FileOutputStream(write_out)` at line 52; the multipart item stream is copied at lines 69-75. The same
record establishes that the destination is constructed before the multipart parser is invoked. The repair
recommendations in the record follow directly from that ordering: validate and canonicalize before opening
any stream, and never store uploads under a serving root.

The chain was verified in an authorized local lab against a bound Ops Center 12.4.0.1201 container, not
against a public-internet target. The research record documents three independent new-process replays, each
producing a unique target-side marker, and three `id` replays that returned
`uid=0(root) gid=0(root) groups=0(root)`. The final blind replay used the accepted PoC bytes and succeeded
3/3 with `yes_on_target`. Cleanup found zero uploaded JSP residues. Root-owned runtime files were observed
in the escaped location, and the JSP execution path was confirmed independently of the proof client. The
record classifies the chain as unauthenticated remote code execution.

A direct request to `/ECUpload` returned HTTP 404 in a control request, while the same unauthenticated
request with an upload header reached `/OCDoctor/ECUpload` and had already caused an escaped file write when
the intentionally non-multipart body was rejected. The public-facing dispatch is therefore
`/OCDoctor/ECUpload`; a caller cannot drop the context prefix. A separate negative control requested an
absent JSP under the same context, received HTTP 404, and produced no command receipt. These controls support
the reading that the command output is tied to the attacker-written JSP rather than to an ordinary product
route.

A public-record keyword query covering the product and version returned zero results in the research
record. The record explicitly notes that no public search is exhaustive, so that nil result is not treated
as proof of novelty. No CVE identifier is assigned in the research record, and none is claimed here. Static
source restoration was partial: 41 native primary code carriers and unresolved route-scanner gaps remained
outside the confirmed scope, so the finding is stated for the tested route, version, and container rather
than for every possible deployment.

- Entry point: `POST /OCDoctor/ECUpload` on HTTPS 9443
- Authentication class: unauthenticated; no credential, cookie, token, or session state was used at any
  step of the verified chain
- Path source: the HTTP `filename` request header, read at `OCDoctorECUploadServlet.java:49`
- Content source: the multipart file body
- Write sink: `new FileOutputStream(write_out)` at `OCDoctorECUploadServlet.java:52`, fed by the
  concatenation at line 50
- Execution sink: the uploaded JSP, which invokes
  `Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", command})`
- Observed execution identity: `uid=0(root) gid=0(root) groups=0(root)`
- Stability: 3/3 independent replays, 3/3 independent blind replays, zero uploaded JSP residues after
  cleanup
- Boundary: one bound lab container running the named version; the observation is point-in-time; the
  record does not establish public-internet exposure, reachability of any other host, or a full
  post-exploitation result

## CVSS Score

- Score: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8 (Critical)
- Attack Vector: Network - the handler is exposed by the HTTPS management listener on TCP 9443, and the
  authorized lab reached it as a network client
- Attack Complexity: Low - the chain is one multipart POST plus one GET trigger; three independent replays
  were reproducible, with no race, timing window, memory groom, or multi-step state machine
- Privileges Required: None - every successful upload, trigger, command execution, output decoding, and
  cleanup step used no credential, cookie, token, or session state; the recorded descriptor has no
  `security-constraint` for the route, and the default filter is a security-header filter rather than an
  access gate. The chain is unaffected by first-login or initial-administrator-password changes and does not
  depend on an installation-wizard-only route
- User Interaction: None - no victim action is involved; the attacker drives both requests directly
- Scope: Unchanged - the demonstrated execution runs inside the vulnerable application and container, and
  the record does not assert lateral impact
- Confidentiality: High - the uploaded JSP runs with root authority and returns command output from the
  target
- Integrity: High - the same authority permits filesystem and configuration modification, and the record's
  root identity was measured
- Availability: High - the same authority permits process termination or service disruption
- CWE: CWE-22 chained to CWE-434; the access-control class recorded alongside the chain is CWE-306
- Published arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.887043; sum = 9.760162, rounded up to 9.8

Rejected reading (not published): the Scope-Changed variant of the same metrics,
`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` = 10.0. Its arithmetic is ISS = 0.914816; Impact =
7.52 x (0.914816 - 0.029) - 3.25 x (0.914816 x 0.9731 - 0.02)^13 = 6.128026; Exploitability = 3.887043;
the Scope-Changed combination is 1.08 x (6.128026 + 3.887043) = 10.816275, capped at 10.0. It is rejected
because the record states Scope Unchanged on the ground that the demonstrated execution is in the vulnerable
application and container and that lateral impact is not asserted here.

Rejected reading (not published): an authenticated reading with Privileges Required High,
`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2. Its arithmetic is ISS = 0.914816; Impact = 5.873119;
Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; sum = 7.107827, rounded up to 7.2. It is
rejected because the record states that all successful upload, trigger, command execution, output decoding,
and cleanup steps used no credential, cookie, token, or session state, and that the route has no
`security-constraint` or product authentication gate.

## Affected Products

- Oracle Enterprise Manager Ops Center 12.4.0.1201. Vendor: Oracle. The affected component is the OCDoctor
  application context on the HTTPS management listener at TCP 9443, specifically the public
  `POST /OCDoctor/ECUpload` route handled by `OCDoctorECUploadServlet`.
- Authentication class, as recorded: Unauthenticated: the OCDoctor ECUpload handler on HTTPS port 9443 is reachable without a session.
- The verified instance was a bound Ops Center 12.4.0.1201 container in an authorized local lab. No other
  version, product, host, or deployment was tested, and the finding is not a claim about every installation.
- Not claimed: public-internet exposure; reachability of any other host; a full post-exploitation
  assessment; affectedness of versions other than the one tested; or any component outside the confirmed
  route, including the `/Transfer` sibling candidate and the authenticated code-execution candidates
  recorded as P-ALARM and P-DBLOG.
- Coverage boundary: static source restoration was partial, with 41 native primary code carriers and
  unresolved route-scanner gaps outside the confirmed scope. The upstream route inventory recorded 430
  deduplicated interface rows and 348 unknown authentication boundaries; those totals are coverage
  boundaries, not additional vulnerabilities.

## Impact

- Remote unauthenticated command execution with root privileges inside the target container. The three
  `id` replays returned `uid=0(root) gid=0(root) groups=0(root)`, and the blind replay markers were generated
  server-side and returned through the target's response, tying execution to the target process rather than
  to the proof client.
- Confidentiality impact: command output and file disclosure are available at root authority, including
  data readable by the privileged application process.
- Integrity impact: file and configuration modification at the same authority, including the ability to
  place executable JSP source under a runtime web-application root.
- Availability impact: process termination or service disruption at the same authority.
- Management-plane impact: the affected listener is the Ops Center management and control plane rather than
  an ordinary public listener. The record notes that the same execution also affects the product's
  management identities and downstream managed-system integration, without asserting that any specific
  customer installation is public-facing or that unrelated systems are reachable.
- The chain requires only network access to the 9443 management surface and reachability to the `/OCDoctor`
  context. It does not require database access, management-console login, remotely deployed agents, JMX,
  SOAP, or an internal listener.
- The cleanup evidence is a property of the test method, not a mitigation: the vulnerability does not
  depend on leaving an executable residue, so occasionally deleting JSP files under the web root does not
  remediate it.

## Mitigation / Fix Recommendations

1. Eliminate the path-traversal and file-writing primitive. Replace the header-controlled destination with
   a server-generated UUID filename. Do not use client-supplied header values as path components.
   Canonicalize the final `File` and require a `Path.startsWith(canonicalBase)` test before opening any
   stream, and use an explicit move or copy from a temporary directory.
2. Do not expose upload storage under a serving root. Store uploads under a non-executable data directory
   with extension-mapped content types, and ensure the final upload directory is not under the OCDoctor or
   any other executable JSP web-application resource tree.
3. Close the authentication boundary. Add an explicit `security-constraint` and
   authentication/authorization enforcement for `/ECUpload` and `/PCUpload` in the OCDoctor application,
   restrict it to the internal-management roles that require OCDoctor upload, and deny unauthenticated
   access by default. Do not rely on `CacaoDefaultFilter`'s security-header mapping as an access gate.
4. Reject executable server-side extensions including JSP, JSPX, WAR, and class files. Require multipart
   requests, enforce content and size limits, and ensure all header and body validation failures occur
   before the output stream is opened.
5. Add automated regression tests for anonymous `POST /OCDoctor/ECUpload`, direct `/ECUpload`, benign and
   traversal filenames, JSP uploads, non-multipart bodies, and canonical-path comparisons. Assert that no
   file is created when validation fails and that unauthenticated users cannot reach the handler.
6. Until a patch exists, disable the OCDoctor upload application if it is not required, restrict 9443 to a
   dedicated management network, and filter or deny public access to `/OCDoctor/ECUpload` and `/PCUpload`.
   Log and alert on traversal-like `filename` values, unexpected file writes under web roots, and new JSP
   files. These controls do not replace source-level path validation.

## References

- https://0day-rubbish.com/blog/unauth-rce-ocdoctor-ecupload-jsp-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com
- No CVE identifier is assigned in the research record for this finding.

---

Written by the 0day Rubbish Research Team.
