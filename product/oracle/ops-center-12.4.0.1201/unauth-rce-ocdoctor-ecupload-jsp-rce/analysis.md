# Oracle Enterprise Manager Ops Center 12.4.0.1201 - Unauthenticated OCDoctor ECUpload JSP RCE

## 1. Overview

Oracle Enterprise Manager Ops Center 12.4.0.1201 exposes its OCDoctor application context on the management
HTTPS listener at TCP 9443. The context's EC upload handler is mapped at `/ECUpload` and is therefore
reachable as `POST /OCDoctor/ECUpload`. The recorded descriptor contains no `security-constraint` for that
route, and the handler is reached without a session. The upload controller,
`OCDoctorECUploadServlet`, reads a client-supplied `filename` request header, builds a destination path by
string concatenation against the fixed upload base `/var/tmp/opscenter/`, and opens a `FileOutputStream`
before it parses the multipart body. Because the concatenation has no canonicalization or prefix assertion,
parent-directory segments in the header escape the intended upload directory and land in another filesystem
tree. The chosen tree is the runtime OCDoctor web-application root, so the uploaded multipart content is JSP
source that the application server subsequently compiles and executes.

The execution is triggered by a second, ordinary GET request to the uploaded JSP under the same context
with a `cmd` query parameter. The JSP invokes
`Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", command})`, captures the command's standard output
and standard error, encodes both with Base64, prints a machine-readable receipt, and deletes itself. The
recorded `id` replays returned `uid=0(root) gid=0(root) groups=0(root)`. The chain therefore needs only
network access to the 9443 management surface and reachability to the `/OCDoctor` context: no credential, no
cookie, no session token, no preexisting file, and no authenticated prior step. The record classifies the
chain as `unauth_rce`; the authentication class is unauthenticated, because the OCDoctor ECUpload handler on
HTTPS port 9443 is reachable without a session.

Two boundary statements belong at the top of any reading of this analysis. First, the dynamic work was
performed in an authorized local lab against a bound Ops Center 12.4.0.1201 container, not against a
public-internet target. The observation is point-in-time and applies to the named version and container.
Second, static source restoration was partial: the handler and its descriptor mapping were recovered, while
41 native primary code carriers and unresolved route-scanner gaps remained outside the confirmed scope. The
upstream route inventory recorded 430 deduplicated interface rows and 348 unknown authentication boundaries;
those totals describe coverage, not additional findings. Every claim below is stated within those limits.

## 2. Vulnerability Summary

The summary table records the facts the research establishes.

| Item | Value established by the research record |
|---|---|
| Vendor | Oracle |
| Product | Oracle Enterprise Manager Ops Center |
| Version | 12.4.0.1201 |
| Public entry | `POST /OCDoctor/ECUpload` on HTTPS 9443 |
| Handler mapping | `web.xml:29-36` maps `/ECUpload` inside OCDoctor |
| Upload base | `/var/tmp/opscenter/` (handler line 41) |
| Controlled path source | HTTP `filename` request header (line 49) |
| Unsafe construction | line 50 concatenates the base, `/`, and the header value |
| Write sink | `new FileOutputStream(write_out)` at line 52 |
| Multipart copy | `streamInToOut` at lines 69-75 |
| Runtime sink | the uploaded JSP, which invokes `Runtime.exec` with the attacker-controlled `cmd` |
| Observed identity | `uid=0(root) gid=0(root) groups=0(root)` |
| Stability | 3/3 independent new-process replays; 3/3 independent blind replays |
| Cleanup | zero uploaded JSP residues after the recorded cleanup checks |
| Identifier | no identifier assigned in the research record |

The vulnerable handler, restored from the product's `ocdoctor-impl.jar` carrier, contains the following
recorded sequence.

```java
41    private String FILE_UPLOAD_PATH = "/var/tmp/opscenter/";
42
43    protected void processRequest(HttpServletRequest request, HttpServletResponse response) throws IOException, ServletException {
44        PrintWriter outp = response.getWriter();
45        DiskFileItemFactory factory = null;
46        factory = new DiskFileItemFactory(0x40000000, new File(this.FILE_UPLOAD_PATH));
47        ServletFileUpload upload = new ServletFileUpload((FileItemFactory)factory);
48        FileOutputStream destStream = null;
49        String fileName = request.getHeader("filename");
50        File write_out = new File(this.FILE_UPLOAD_PATH + "/" + fileName);
51        this.logger.info("Writing to file " + this.FILE_UPLOAD_PATH + "/" + fileName);
52        destStream = new FileOutputStream(write_out);
53        try {
54            FileItemIterator iter = upload.getItemIterator(request);
```

Three details determine the causal chain. The destination is constructed from an HTTP header before the
request body is parsed and before any application-level gate is applied. No canonicalization or prefix
assertion appears between the vulnerable concatenation and `FileOutputStream`. The fixed base is under
`/var/tmp`, while path traversal reaches a separate directory tree owned by runtime applications, so this is
not merely an overwrite within one intended upload folder. The body must be readable by the servlet's
multipart parser if a successful response is desired, but the restoration and the runtime evidence both show
that the file stream is opened before multipart parsing. The chain therefore requires only network access to
the 9443 management surface and reachability to the `/OCDoctor` context; it does not require login
credentials, cookies, session tokens, a preexisting file, or an authenticated prior step.

## 3. Authentication Boundary

The restored OCDoctor `web.xml` uses `CacaoDefaultFilter` for all routes at `web.xml:16-19` and maps the EC
upload servlet to `/ECUpload` at `web.xml:29-36`. The descriptor contains no `security-constraint` for this
route and no application-level authentication or authorization filter specific to the upload handler. The
default filter is recorded as concerning recommended security headers, not access control. The chain
therefore does not bypass a login prompt; the public `/OCDoctor` dispatch reaches a sensitive
filesystem-write handler without encountering any product authentication gate.

The direct path `/ECUpload` is not the exposed ingress. A control request to that path returned HTTP 404,
while the same unauthenticated request with an upload header reached `/OCDoctor/ECUpload` and caused an
escaped write; the harmless GET/POST comparison is recorded in observation `host-observation-67471`. In that
request, `/OCDoctor/ECUpload` returned a servlet error because the body was intentionally not multipart, but
the escaped file had already been created, and `/ECUpload` returned 404. This demonstrates that a caller
cannot simply remove the OCDoctor prefix, and that the public-facing dispatch is `/OCDoctor/ECUpload`.

The adjacent unauthenticated JSP route used as a negative control returned HTTP 404 and contained no command
receipt (observation `host-observation-67780`). That is a file-existence negative control, not an
access-control bypass. The final proof of concept is classified as `unauth_rce`, not `auth_rce`, because all
successful upload, trigger, command execution, output decoding, and cleanup steps used no credential,
cookie, token, or session state. Authentication class: Unauthenticated: the OCDoctor ECUpload handler on HTTPS port 9443 is reachable without a session. The chain is therefore unaffected by first-login or initial-administrator-password changes, and
its upload access does not depend on an installation-wizard-only route. No credential is supplied anywhere
in the chain; the absence of an authentication prerequisite is what makes Privileges Required None the
correct CVSS metric.

## 4. Attack Surface

The verified attack surface is the management HTTPS listener on TCP 9443 and the public `/OCDoctor`
application context. The request layer accepts multipart data and separately consumes a custom `filename`
request header. The application dispatch maps `/ECUpload` to `OCDoctorECUploadServlet`, which processes GET,
HEAD, POST, PUT, and DELETE calls through `processRequest`. Only POST with multipart data was used in the
confirmed proof of concept.

The completed chain does not require database access, management-console login, remotely deployed agents,
JMX, SOAP, or an internal listener. Those components are outside the confirmed scope. The upstream route
inventory recorded 430 deduplicated interface rows, 348 unknown authentication boundaries, and 870 route
scanner gaps; those are coverage boundaries rather than additional vulnerabilities. The file-access sibling
candidate `/Transfer` and the authenticated code-execution candidates recorded as P-ALARM and P-DBLOG are not
part of this chain.

The runtime target is one bound container, not a claim about every deployment. The chain must not be
promoted from the authorized lab management surface to arbitrary public-internet exposure; topology and
network gateway position determine such reachability. A deployment that binds the management plane to an
isolated network has a different exposure profile from one that permits a network client to reach 9443, and
the record does not measure the former.

## 5. Sink Identification

The primary filesystem sink is the upload handler at `OCDoctorECUploadServlet.java:49-52`. It obtains the
`filename` request header, concatenates it with `/var/tmp/opscenter//`, constructs a `File`, and immediately
opens `FileOutputStream`. The program then writes each request-item byte stream at lines 69-75
(`streamInToOut`). No canonical base, extension allowlist, path prefix check, authentication check, or
symlink-safe mechanism is visible in that code. The write occurs before the multipart parser is invoked, so
even a request that is later rejected can still leave a file at the attacker-selected path.

The second sink is the JSP execution plane reached after the write. The proof-of-concept JSP executes an
attacker-supplied command with the following statement.

```java
Process process = Runtime.getRuntime().exec(new String[]{"/bin/sh", "-c", command});
```

That `Runtime.exec` call is a member of the uploaded JSP, not preexisting product business logic. The defect
is the ability to place attacker-controlled executable source inside a web-application serving directory,
not a preexisting command-execution primitive in the handler. The JSP collector captures the command
process's standard output and standard error, encodes them with Base64, and finally deletes its own file.
The recorded upload operation created a root-owned runtime file (observation `host-observation-67408`), and
the three final PoC replays returned target-derived markers.

The same handler can also create non-multipart empty files because `FileOutputStream` opens before the
multipart parser rejects the request, as shown by observation `host-observation-67471`. That is a related
physical-write property, not the final command-execution conclusion. The JSP execution is what makes the
chain a code-execution vulnerability.

## 6. Source Identification

There are two sequential attacker-controlled sources. The `filename` HTTP header on
`POST /OCDoctor/ECUpload` is the path source; it is used verbatim in the unsafe destination concatenation.
The multipart file body is the content source; it is copied into the opened `FileOutputStream`. The accepted
proof of concept additionally sets the `Content-Disposition` filename in its multipart field, but the
restored handler decides the server-side destination from the request header, not from the common file-upload
filename parameter. This detail allows a mismatch between multipart semantics and the target path, and it
explains why ordinary upload libraries cannot be relied upon to protect the chain.

The path payload must encode one or more parent-directory segments sufficient to resolve from
`/var/tmp/opscenter` to a writable web-application directory. The initial proof used
`../../opt/sun/cacao2/instances/oem-ec/configs/gf/applications/OCDoctor/<marker>.jsp` (observation
`host-observation-67408`). The filename must end with a server-executable JSP name. The body must contain
syntactically valid JSP source, and the final trigger request must encode a command in the `cmd` query
parameter. No temporary server-side setup or pre-seeded file is required.

## 7. Data Flow

The recorded flow has two phases.

```text
A. Upload
attacker command/URI
  -> filename request header
  -> OCDoctor servlet dispatch
  -> request.getHeader("filename")                    line 49
  -> "/" + fixed upload base + controlled header       line 50
  -> new FileOutputStream(path)                       line 52
  -> multipart item stream                            lines 54-58
  -> streamInToOut read/write                         lines 69-75
  -> /var/opt/sun/cacao2/instances/oem-ec/configs/gf/applications/OCDoctor/<marker>.jsp

B. Trigger
attacker target-JSP URI
  -> /OCDoctor/<marker>.jsp?cmd=<urlencoded command>
  -> application server compiles uploaded JSP
  -> Runtime.getRuntime().exec(["/bin/sh","-c",command])
  -> stdout/stderr captured
  -> Base64-encoded response body
  -> proof client decodes TARGET_POC_OUTPUT and verifies TARGET_POC_EXIT
  -> JSP finally deletes the uploaded file
```

A literal success result, rather than an HTTP status code alone, is the machine receipt. The first chain
construction produced a marker, `command_exit=0`, and `side_effect=present` (observation
`host-observation-67408`). The final dynamic run decodes `TARGET_POC_BEGIN`, `TARGET_POC_OUTPUT`,
`TARGET_POC_EXIT`, and `TARGET_POC_SELF_DELETED` from the target response. This mechanism prevents an
application error page, a client-local echo, or a generic HTTP 200 response from being mistaken for command
execution.

## 8. Exploit Construction

The upstream original proof of concept, `poc.py`, has SHA-256
`95e2c572115611cb8170446c75892d3f289c18db68383d320f5df9e79796859b` and 7737 bytes according to the research
record. It is Python 3.9+, uses only the standard library, and accepts only a target and an optional command.
The command defaults to `id`; the final review replays instead used harmless `printf` markers. The script
does not include credentials or a historical target address.

A sanitized upload request has the following shape.

```http
POST /OCDoctor/ECUpload HTTP/1.1
Host: <target-host>:9443
Content-Type: multipart/form-data; boundary=<random-boundary>
filename: ../../opt/sun/cacao2/instances/oem-ec/configs/gf/applications/OCDoctor/<marker>.jsp

--<random-boundary>
Content-Disposition: form-data; name="file"; filename="<same-relative-path>"
Content-Type: application/octet-stream

<JSP source that reads cmd and executes a non-destructive command>
--<random-boundary>--
```

A sanitized trigger request is:

```http
GET /OCDoctor/<marker>.jsp?cmd=<urlencoded-command> HTTP/1.1
Host: <target-host>:9443

```

The recorded distribution CLI is:

```text
python3 poc.py <target-ip> ["<command>"]
```

The recorded proof of concept requires only the target address on the command line. It internally
normalizes a target IP, host, host:port, or URL; constructs a unique JSP marker; uploads; triggers; verifies
the target response; decodes command output; and checks `TARGET_POC_SELF_DELETED=true`. It deliberately does
not modify accounts, databases, configurations, or product processes, and it does not attempt persistence,
lateral movement, credential theft, or external scanning. The final review executed it three times as three
new Python processes rather than reusing a single session's runtime state.

The proof of concept distributed with this advisory is an adaptation of that recorded exploit. It takes
`--target` and `--port`, defaults to the documentation address `192.0.2.10` on port 9443, and keeps the
upload and trigger sequence, the JSP self-deletion, and the machine-receipt parsing. Its default command only
writes a marker file under `/tmp`; a guard rejects destructive command fragments. The adaptation therefore
preserves the verification mechanism while keeping the default action to a marker-file write. The original
recorded PoC's hash identifies the research artifact, not the adapted script.

## 9. Dynamic Verification

The dynamic record contains the following observations.

| Observation | Result | Evidence |
|---|---|---|
| Management-plane pre-baseline | HTTP 200 and negative JSP route HTTP 404 | `host-observation-67780` |
| Unauthenticated escaped write | upload HTTP 200; root-owned file outside the intended base | `host-observation-67405`, `host-observation-67408` |
| Direct `/ECUpload` control | HTTP 404; `/OCDoctor/ECUpload` reached the handler | `host-observation-67471` |
| Final independent replay 1 | marker, exit 0, self-deleted | `host-observation-67782` |
| Final independent replay 2 | marker, exit 0, self-deleted | `host-observation-67783` |
| Final independent replay 3 | marker, exit 0, self-deleted | `host-observation-67784` |
| Cleanup | zero uploaded JSP residues | cleanup observations |
| Negative control | absent JSP returned 404 and no execution receipt | `host-observation-67743`, `host-observation-67780` |

The independent blind replay used the exact accepted PoC bytes and did not read the original author's
analysis or reproduction narrative. The input-isolation control, baseline, and executions are recorded in
`host-observation-67780` through `host-observation-67787`. The review was declared settled after 3/3
independent new-process successes. Negative and gate controls do not remove the upload, because they show
only that no absent file returns command output; they do demonstrate that the target server's ordinary
application routes do not independently print command output absent the attacker-controlled write. The
successful chain is therefore tied directly to the uploaded JSP and the decoded target-side marker.

The recorded limitations are:

1. The observation is point-in-time and applies to the named container and version.
2. The test was an authorized local lab; it does not establish public-internet exposure or the reachability
   of any other host.
3. The final replays used one harmless marker command, not a full post-exploitation assessment.
4. Static source restoration was partial, and 41 native carriers remained unresolved.
5. The public-record keyword query returned zero results, but that is not proof that no public technical
   disclosure exists.

## 10. Reachability and Security Impact

The attack surface is directly reachable from an authorized network client to the 9443 management HTTPS
interface. No authentication prerequisite was used. The three blind replay markers were generated
server-side and returned through the target's response, proving that the command executed in the target
process, not in the proof client. The positive replays using `id` observed `uid=0(root)`
(observations `host-observation-67744`, `host-observation-67745`, `host-observation-67746`).

The impact is therefore remote unauthenticated command execution with root privileges inside the target
container. In a realistic deployment, 9443 is the Enterprise Manager Ops Center management and control plane
rather than an ordinary public listener. Exposure must be inferred only from the actual network topology. If
an attacker can reach this interface and obtain the target TLS service, the chain can affect confidentiality
through file and data disclosure, integrity through file and configuration modification, and availability
through process termination or service disruption. The same execution also directly affects the product's
management identities and downstream managed-system integration. This does not assert that any specific
customer installation is public-facing or that unrelated systems are reachable.

The cleanup evidence is part of the test methodology, not a mitigation. It shows that the vulnerability
does not depend on leaving an executable residue and cannot be remediated by occasionally deleting JSP files
under the web root.

## 11. Fix Recommendations

1. Eliminate the path-traversal and file-writing primitive. Replace the header-controlled destination with a
   server-generated UUID filename. Do not use client-supplied header values as path components in
   `OCDoctorECUploadServlet`. Canonicalize the final `File` and require a `Path.startsWith(canonicalBase)`
   test before opening any stream. Use an explicit move or copy from a temporary directory to the final
   directory.
2. Do not expose upload storage under a serving root. Store uploads under a non-executable data directory and
   extension-map content types. Ensure the final upload directory is not under the OCDoctor or any other
   executable JSP web-application resource tree and is not readable as a servlet.
3. Close the authentication boundary. Add an explicit `security-constraint` and authentication and
   authorization enforcement for `/ECUpload` and `/PCUpload` in the OCDoctor application. Restrict it to the
   internal-management roles that require OCDoctor upload, and deny unauthenticated access by default. Do
   not rely on `CacaoDefaultFilter`'s security-header mapping as an access gate.
4. Reject executable server-side extensions, including JSP, JSPX, WAR, and class files. Require multipart
   requests, enforce content and size limits, and ensure all header and body validation failures occur
   before the output stream is opened.
5. Add automated regression tests for anonymous `POST /OCDoctor/ECUpload`, direct `/ECUpload`, benign and
   traversal filenames, JSP uploads, non-multipart bodies, and canonical-path comparisons. Assert that no
   file is created when validation fails and that unauthenticated users cannot reach the handler.
6. Before a patch exists, disable the OCDoctor upload application if it is not required, restrict 9443 to a
   dedicated management network, and filter or deny public access to `/OCDoctor/ECUpload` and `/PCUpload`.
   Log and alert on traversal-like `filename` values, unexpected file writes under web roots, and new JSP
   files. These controls do not replace source-level path validation.

## 12. CWE

Primary weakness: CWE-22 (Improper Limitation of a Pathname to a Restricted Directory). The `filename`
header directly controls parent-directory segments in a file path, allowing a file to escape
`/var/tmp/opscenter/`. Adjacent class: CWE-434 (Unrestricted Upload of File with Dangerous Type). The second
stage is caused by uploading a JSP file into an executable application root. Relevant access-control class:
CWE-306 (Missing Authentication for a Critical Function). The OCDoctor upload route has no explicit
`security-constraint` or product authentication gate, enabling a remote unauthenticated setup of the primary
write. The fixed classification for this finding is CWE-22 chained to CWE-434; CWE-306 is the recorded
access-control condition alongside that chain.

The published base vector is:

CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 9.8 (Critical)

Its arithmetic is ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119; Exploitability =
8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.887043; sum = 9.760162, rounded up to 9.8. Privileges Required is None
because all successful upload, trigger, command execution, output decoding, and cleanup steps used no
credential, cookie, token, or session state, and the route has no authentication gate.

Rejected reading (not published): the Scope-Changed variant,
`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` = 10.0, with ISS = 0.914816, Impact =
7.52 x (0.914816 - 0.029) - 3.25 x (0.914816 x 0.9731 - 0.02)^13 = 6.128026, Exploitability = 3.887043, and
Scope-Changed combination 1.08 x (6.128026 + 3.887043) = 10.816275, capped at 10.0. It is rejected because
the record states Scope Unchanged: the demonstrated execution is in the vulnerable application and container,
and lateral impact is not asserted here.

Rejected reading (not published): an authenticated reading with Privileges Required High,
`CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2, with ISS = 0.914816, Impact = 5.873119, Exploitability
= 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708, and sum = 7.107827, rounded up to 7.2. It is rejected because
the recorded classification is unauthenticated and the chain was run without any credential, cookie, token,
or session state.

---

Written by the 0day Rubbish Research Team.
