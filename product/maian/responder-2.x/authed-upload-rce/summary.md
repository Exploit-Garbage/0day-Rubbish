# Maian Responder 2.x - Authenticated Unrestricted File Upload via addAttachments() Leading to PHP Code Execution

Advisory: https://0day-rubbish.com/blog/authed-upload-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

Maian Responder is a self-hosted email autoresponder and email-marketing application published by Maian
Script World and built on the vendor's shared Maian Media PHP framework. It ships as readable PHP source
rather than as a compiled or obfuscated artefact, runs on PHP 8.3 behind Apache 2.4 in the configuration
examined during this research, and keeps its state in MySQL 8. Every administrative function is reached
through `/admin/index.php`, and every one of them sits behind two gates: the session flag `resp_access`,
and a per-request anti-CSRF token that the application prints into each admin page as the meta tag
`x-header-csrf` and expects back in the `X-CSRF-TOKEN` request header. The login check compares
`mswEncrypt($pass . SECRET_KEY)` against `mswEncrypt(LG_PASS . SECRET_KEY)`, a SHA-1 double application
keyed by a per-installation `SECRET_KEY`; there is no default-credential fallback and no route that
disables the check. The finding documented here is not a default-credential finding and not an
authentication bypass: it consumes a legitimate administrator session and is unaffected by any
administrator password change.

Campaigns carry attachments, and the attachment handler is where this finding lives.
`campaigns::addAttachments()` accepts a multipart POST from the campaign editor at
`/admin/index.php?p=new-file`, takes each uploaded part, and writes it into the attachment directory with
`move_uploaded_file()`. The handler performs no extension allowlisting, no `finfo` inspection of the
actual file body, and no name normalisation beyond a helper called `invalidChars()`. That helper is the
interesting part. It lowercases the name only to locate the extension, runs
`preg_replace('/[\s\W]+/', '', ...)` over the stem alone, and then re-appends the extension verbatim. A
part named `shell.php` therefore arrives at the sink as `shell.php`: the cleaning step strips characters
from the name, but never the extension that decides how the web server will treat the file.

The destination is the second half of the defect. `ATTACH_FOLDER` is defined in `control/options.php` as
a sibling of the `control` directory - `content/attachments` - which sits inside the document root, is
served by the same Apache instance, and carries no `.htaccess` directive denying PHP execution. An
uploaded `.php` file is therefore not stored as data; it is stored as a program, at a URL that any
unauthenticated visitor can request. The application is inconsistent about this on its own terms:
elsewhere in the same tree, upload locations including the `admin/import` path carry a `Deny from all`
directive, and the campaign attachment directory does not. The defence exists in the product, is applied
to some directories, and is absent from the one this handler writes to.

The consequence is a complete authenticated-to-RCE chain with no memory corruption, no deserialisation
and no second component. An administrator who can legitimately attach a file to a campaign can attach a
PHP script instead, request it over HTTP, and have the interpreter execute it with the web server's own
identity. Verification measured that identity as `www-data`, `uid=33`.

- Component: the campaign attachment handler `campaigns::addAttachments()` in
  `control/classes/class.campaigns.php`, reached from the admin panel route
  `/admin/index.php?p=new-file` on Maian Responder 2.x (PHP 8.3, Apache 2.4, MySQL 8)
- Sink: `move_uploaded_file($tmp, ATTACH_FOLDER.'/'.$file)` at
  `control/classes/class.campaigns.php:160` inside `addAttachments()`, and the same construction at
  `control/classes/class.campaigns.php:231` inside `updateAttachment()` - two call sites, one root cause,
  one remediation target
- Source: the multipart field `file[]`, posted together with the companion `add=1` and `name[]` fields by
  an authenticated administrator holding a valid `X-CSRF-TOKEN`
- Sanitisation: `invalidChars()` at `control/classes/class.campaigns.php:254` cleans only the stem of the
  filename and re-appends the untouched extension; there is no extension allowlist, no `finfo` MIME check,
  and no execution guard on the destination directory
- Authentication class: Authenticated - an administrator session in the application's admin
  panel
- Privilege obtained: command execution as `www-data` (`uid=33`, `gid=33`), the Apache worker identity

Verification was dynamic and end to end against a self-hosted instance of the application: a Docker
Compose stack running `php:8.3-apache` with `mysql:8`, the application tree mounted into `/var/www/html`,
published on loopback as `127.0.0.1:8190` with the database on `127.0.0.1:3320`. Two independent runs
were performed and both succeeded. The first fired `id` through the uploaded script and received
`uid=33(www-data) gid=33(www-data) groups=33(www-data)`. The second wrote the marker
`RESP_RCE_MARKER_1786676538` into `/tmp/resp_marker.txt` and the marker was then read back from inside
the container with `docker exec maian-responder-web cat /tmp/resp_marker.txt`, which establishes a real
file write by the web process rather than an echo of attacker-supplied request data. The boundary of that
evidence is stated rather than implied: this is a single controlled self-hosted instance on one host,
driven over loopback, with no vendor statement obtained and no third-party installation touched. No
identifier has been assigned to this finding: no identifier assigned.

## CVSS Score

- Vector and score: `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2 (High)
- Attack Vector: Network - the vulnerable interface is the application's HTTP admin panel; the research
  instance published that panel on loopback as a containment choice of the laboratory harness, and nothing
  in the application restricts the panel to the local host, so the published vector assumes the ordinary
  deployment in which administrators reach the panel over a network
- Attack Complexity: Low - one authenticated multipart POST plus one unauthenticated GET is the entire
  detonation; there is no race, no timing window, no memory groom and no multi-step state machine
- Privileges Required: High - the upload route is gated behind the administrator session plus a
  per-request CSRF token, and the product offers no lower-privilege account tier that reaches
  `campaigns::addAttachments()`. The upload is an administrator-only action, so the attacker must already
  hold administrator authority before the chain begins
- User Interaction: None - the credential holder drives both requests directly, so the CSRF token is not
  an obstacle but part of the legitimate control flow being exercised
- Scope: Unchanged - the executed command runs as the web server user inside the application instance whose
  upload interface was abused; no crossing into a different security authority is claimed
- Impact C/I/A: all High - code execution as the web server user yields the application's configuration
  (including its database credentials and its `SECRET_KEY`), full read and write access to the campaign
  and contact data the application manages, the ability to send mail as the organisation, and full control
  of the application's availability
- CWE: CWE-434 primary (unrestricted upload of a file with a dangerous type); the research record also
  labels the command execution that the uploaded script performs as CWE-78, because the script body hands
  a request parameter to `shell_exec()`

The arithmetic of the headline score, computed from the published vector: ISS = 1 - (1 - 0.56)^3 =
0.914816; Impact = 6.42 x 0.914816 = 5.873119; Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 =
1.234708; the sum is 5.873119 + 1.234708 = 7.107827, which CVSS rounds up to 7.2. The `PR:H` term is 0.27
rather than the 0.62 of a low-privilege reading because the authority the chain consumes is exactly the
administrator's: the attacker does not gain the shell from unprivileged access, the attacker converts an
authority they already hold into something the product never intended that authority to reach. That is
the definition of the High privilege requirement, and it is what separates this rating from the family of
unauthenticated upload findings that score in the nines.

A rejected reading, stated with its own vector so that the difference is auditable rather than asserted:
if the same sink were reachable by an ordinary authenticated user rather than an administrator, the vector
would be `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 High, whose Exploitability term is
8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255 and whose sum with the unchanged Impact of 5.873119 is
8.708374, rounded up to 8.8. That reading is rejected because the record establishes that the upload route
is administrator-only: the session gate and the CSRF gate both sit on the admin panel, and no
lower-privileged account class with access to the campaign editor appears in the artifacts examined. The
difference between 7.2 and 8.8 here is not a difference of impact. It is the difference between a
principal the product actually has and one it does not.

## Affected Products

- Maian Responder 2.x (vendor Maian Script World), PHP 8.3 on Apache 2.4 with MySQL 8; affected component:
  the campaign attachment handler `campaigns::addAttachments()` and the sibling `updateAttachment()` in
  `control/classes/class.campaigns.php`, reached through the administrator route
  `/admin/index.php?p=new-file`
- The defect is present in the shipped PHP source of the 2.x line; the version granularity reported here is
  the major.minor line, because the record establishes the handler's behaviour for 2.x rather than for a
  single build number
- Not claimed: other products built on the same framework, whose own upload handlers were not analysed for
  this advisory; versions of Maian Responder outside the 2.x line; and any deployment in which an operator
  has already applied an extension allowlist, a MIME check or a `Deny from all` rule on
  `content/attachments`
- Verification method and its boundary: a single self-hosted instance assembled from the application's own
  source and served by `php:8.3-apache`, with `mysql:8` behind it, both containers bound to loopback
  (`127.0.0.1:8190` for the application, `127.0.0.1:3320` for the database) under Docker Compose. The
  first run executed `id` and returned `uid=33(www-data) gid=33(www-data) groups=33(www-data)`; the second
  run wrote `RESP_RCE_MARKER_1786676538` to `/tmp/resp_marker.txt` and the file was read back from inside
  the container with `docker exec maian-responder-web cat /tmp/resp_marker.txt`. The upload response in the
  recorded run was HTTP 200 with a body of 16288 bytes, and the trigger request was HTTP 200. No vendor
  hardware or vendor-hosted service was involved, and the deployment is a reproduction of the documented
  default install shape, in which `content/attachments` is web-reachable after installation rather than
  only in the laboratory
- Identifier status: none assigned. No CVE identifier exists for this finding in the record, and this
  advisory does not invent one
- Privilege ceiling: command execution as the Apache worker identity, measured as `www-data` (`uid=33`).
  Not reached and not claimed: privilege escalation to root, escape from the container to its host,
  persistence across a rebuild of the stack, and any memory-corruption primitive

## Impact

- Full application compromise by a credential holder who was never meant to hold a shell: the campaign
  attachment interface becomes an arbitrary-code channel running as the web server user, giving the
  attacker everything the application itself can do
- Disclosure of the application's own secrets: the code base carries the database credentials and the
  per-installation `SECRET_KEY` that keys the administrator password comparison, so code execution as the
  web user reads the material the login gate depends on
- Control of the managed data: campaigns, contacts and their attachments are readable and writable, which
  means the attacker can read the marketing list, alter campaign content, or plant attachments that the
  application will deliver on the operator's behalf
- Mail-plane abuse: the application is an email responder, so an attacker with code execution can use its
  configured mail path to send mail as the organisation, with the deliverability and reputational
  consequences that follow
- Persistence consistent with code execution inside a web document root: the uploaded script remains on
  disk and remains reachable at a stable URL until an operator removes it, so the access outlives the
  session that created it; whether it survives a container rebuild is a property of the deployment's
  volume configuration and was not tested
- Availability impact at will: the same primitive can stop the application, corrupt its stored data or
  exhaust the host, at the attacker's discretion
- The chain is quiet in product terms: one authenticated POST inside a legitimate administrative action
  plus one ordinary GET, with no traffic pattern that distinguishes it from normal campaign work
- The defect is a reusable pattern rather than a single bad line: the `invalidChars()` helper is shared
  cleaning logic, and the second `move_uploaded_file()` call site in the same class carries the same
  absence of an allowlist, so a fix applied only to the verified entry point would leave the sibling
  handler open

## Mitigation / Fix Recommendations

1. Enforce an extension allowlist at the sink: permit only the types a campaign attachment needs (for
   example images and PDF), and reject `.php`, `.phtml`, `.phar` and the rest of the executable set by
   comparing the final normalised extension before `move_uploaded_file()` is called. The allowlist must
   live in the handler, not in the form
2. Validate the file body, not only the name: run `finfo` over the uploaded temporary file and reject parts
   whose detected type disagrees with the allowed set. A name-based check alone is defeated by the same
   rename the attacker already controls
3. Deny execution in the destination directory: add an `.htaccess` to `content/attachments` that either
   denies access outright or disables the PHP engine there, matching the protection the product already
   applies to other upload paths. This is the single cheapest change and it is defence in depth rather
   than a fix
4. Move the storage out of the document root: keep attachments outside the web root and serve them through
   a download script that authenticates the requester and sets a `Content-Disposition` header, so the
   stored bytes are never interpreted by the server
5. Repair `invalidChars()`: the cleaning routine must either cover the extension or be replaced by a
   server-generated random filename with a whitelisted extension taken from the validated type. Cleaning
   the stem and re-appending an attacker-chosen extension is the concrete coding error at the centre of
   this finding
6. Fix both call sites: `addAttachments()` and `updateAttachment()` share the pattern, and the
   `updateAttachment()` path was identified statically in the record rather than exercised dynamically, so
   a patch that touches only the verified route is incomplete
7. Add a regression test that uploads a file named with a `.php` extension as an administrator and asserts
   either a rejection or a stored name that cannot execute; run the same test against every handler in the
   product that reaches a filesystem write
8. Until a patch exists: restrict the admin panel to trusted networks, avoid reusing administrator
   credentials elsewhere, and treat `content/attachments` as a directory that must be inspected for
   unexpected `.php` files. Because the vulnerable action is legitimate administration, an intrusion
   detection rule keyed on "suspicious" uploads will not fire; only a filename-and-extension rule on that
   directory will

## References

- https://0day-rubbish.com/blog/authed-upload-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---

Written by the 0day Rubbish Research Team.
