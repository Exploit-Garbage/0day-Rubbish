# Maian Support 5.0 - API Ticket-Create Unrestricted File Upload Leading to Remote Code Execution

Advisory: https://0day-rubbish.com/blog/api-unrestricted-upload-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

Maian Support is a self-hosted PHP help desk and ticket-tracking application published by Maian Script
World. Version 5.0 exposes three request entry points: a customer-facing Portal guarded by a customer
session, an administrative console guarded by an administrator session and a CSRF token, and an
integration API guarded by a per-installation apiKey. The API is reached at `/?p=api` and is handled by
`control/system/api.php`; a ticket-creation operation is dispatched to
`control/system/api/create-tickets.php`, and attachment handling reaches `uploadEmailAttachment()` in
`control/system/api/classes/class.api.php`. The apiKey is stored in `help_settings.apiKey` and is
generated randomly by the installer (`install.bak/control/data.php:48`), so it is not a default value
and is not shared across installations.

On the API path, the ticket object accepts `attachments.file.name`, `attachments.file.ext` and
`attachments.file.data`. The recorded source extraction at `control/system/api/create-tickets.php:157`
assigns the client-supplied `$attachments['name']` to `$fnme`; no `type()` call and no `mswCleanFile()`
transform appear on that path. `uploadEmailAttachment()` then builds
`$U = attachpath.'/'.$Y.'/'.$M.'/'.$file` and writes the decoded attachment with
`mswFPC($U, base64_decode($attachment))`. The original filename therefore selects the extension of the
file that lands on disk. The web UI's ticket attachment handler is recorded as calling `type()` at
`class.tickets.php:78`, where a hard extension allow-list rejects `.php`; the upstream record calls
this an inconsistent control on the same feature. The destination `content/attachments/` is recorded as
world-writable (`drwxrwxrwx`), carries no `.htaccess`, and the recorded Apache configuration applies
`<FilesMatch \.php$>` to all directories, so a `.php` file written there is executed by the interpreter
on a plain GET. The finding is CWE-434, and the source record names no CVE identifier; no identifier
assigned.

The recorded chain posts a URL-encoded JSON body to `/?p=api` with `op=ticket`. The handler applies
`urldecode()` to `php://input` at `control/system/api.php:33`, performs the key check against the stored
`help_settings.apiKey` at `control/system/api.php:40`, and dispatches the ticket operation at
`control/system/api.php:48`. The attachment name is taken from the ticket object, the base64 payload is
decoded, and the result is written beneath the attachment year/month directory. A subsequent GET of
`content/attachments/<year>/<month>/shell.php` runs the attacker's PHP. The record's webshell is
`<?php system($_GET['c']); ?>`, and the verification commands were `id` and `uname`. The execution
identity was `uid=33(www-data)`.

The apiKey is the intended authentication boundary for integrators, not a default and not an accidental
token. The record states that it is generated at installation and does not appear in unauthenticated
HTTP responses. It also states that the candidate unauthenticated routes were examined and did not
yield the key: a voting SQL injection is neutralized by `htmlspecialchars`, a `$_POST` SQL injection is
escaped by `mswSQL`, the installer PRNG was assessed at roughly 2^84 of entropy, and the logs directory
returns 403 through `.htaccess`. The record therefore classifies the issue as authenticated, apiKey-gated
remote code execution and declines to claim an unauthenticated route. This advisory keeps that boundary
exactly. The API key is a shared integrator credential rather than an administrator session, which is
why the CVSS privileges-required value is Low: the attacker needs a valid credential, but that
credential is not administrative and the API is a separate, lower-privileged surface. No claim is made
that the key can be obtained, guessed or bypassed without authorization.

The only version analysed in the source record is Maian Support 5.0. Dynamic verification ran against a
local Docker deployment: `maian-web` on `php:8.2-apache-bookworm` and `maian-db` on `mysql:8.0`,
reached at `127.0.0.1:8089`. It was not a vendor-operated production instance, and the researcher held
the apiKey. The ticket-creation POST returned HTTP 200 with
`{"status":"OK","ticketID":"...","message":"Ticket has been created..."}`; the follow-up GET returned
`uid=33(www-data) gid=33(www-data) groups=33(www-data)`; a marker value written through the webshell and
read back inside the container demonstrated arbitrary command execution rather than fixed output; and a
container-side listing confirmed the PHP file on disk. The package PoC is adapted from that recorded
exploit and is limited to a marker file: it uploads a PHP file that writes and echoes a marker, defaults
`--target` to 192.0.2.10, accepts `--port` and `--api-key`, and performs no destructive action.

## CVSS Score

- CVSS: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H = 8.8 (High)
- Attack Vector: Network - the API is an HTTP endpoint on the application server.
- Attack Complexity: Low - one authenticated POST carrying a well-formed JSON document and one GET to
  the landed path are the whole detonation; there is no race, no timing window and no memory-corruption
  grooming.
- Privileges Required: Low - the caller must hold the integrator apiKey stored in `help_settings.apiKey`.
  It is a required, non-default credential, but it authenticates an integration client rather than an
  administrator, and it reaches the ticket API rather than the administrative console.
- User Interaction: None - the credential holder drives both requests directly.
- Scope: Unchanged - the written file executes within the same application and under the same
  web-server identity whose input handling was abused; no crossing into a separate security authority
  is claimed.
- Confidentiality, Integrity and Availability: all High - arbitrary command execution as the web
  server user gives control of the application's files, data and availability, and the upload field is
  a direct write primitive into a web-executable directory.
- Published arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255; sum 8.708374, rounded up to 8.8.

Rejected reading - unauthenticated: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8 High. Its
arithmetic is ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119; Exploitability =
8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.887043; total 9.760161, rounded up to 9.8. This reading is rejected
because the record establishes that a valid apiKey is required, that the key is not a default value, and
that it is not exposed in unauthenticated responses; the record's own review of the unauthorised
candidates found no route to the key.

Rejected reading - administrator-only: `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2 High. Its
arithmetic is ISS = 0.914816; Impact = 5.873119; Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 =
1.234708; total 7.107827, rounded up to 7.2. This reading is rejected because the apiKey is not an
administrator session and the affected API is a separate surface from the administrative console; the
record classifies the caller as an integration client holding the expected key.

## Affected Products

- Maian Support 5.0 (vendor: Maian Script World), affected component: the API ticket-creation attachment
  upload path reached through `/?p=api`, `control/system/api.php`,
  `control/system/api/create-tickets.php` and `uploadEmailAttachment()` in
  `control/system/api/classes/class.api.php`.
- Deployment shape recorded for verification: Apache with PHP (`php:8.2-apache-bookworm`), MySQL 8.0,
  application web root `/var/www/maian/public`, attachment directory `content/attachments/` recorded as
  world-writable and without an `.htaccess` denial; Apache `<FilesMatch \.php$>` applies to the directory.
- Required precondition: a valid integrator apiKey stored in `help_settings.apiKey`. The key is generated
  at installation, is not a default, and the record does not establish an unauthenticated way to obtain
  it.
- Not claimed: other Maian Support versions, other web-server stacks, or an unauthenticated variant.
  Only 5.0 was analysed, and the dynamic evidence is from a local Docker deployment.
- Verification boundary: the recorded run used a local container (`127.0.0.1:8089`) and a researcher-held
  apiKey; it was not a vendor-operated production instance, and the requests did not traverse the
  internet.

## Impact

- Remote code execution as the web-server user (`www-data`, `uid=33`) on the host running Maian Support.
  The recorded `uid=33(www-data) gid=33(www-data) groups=33(www-data)` result and the marker round-trip
  establish arbitrary command execution rather than a fixed response.
- Read and write access to the application tree under the web root, including the uploaded file and the
  surrounding application code, at the privileges of that web-server user.
- Exposure of the help-desk data the application serves, including ticket content and the secrets the
  application can reach through its own configuration and database connection.
- Persistence at the web-server identity for as long as the uploaded file remains, together with the
  usual ability to write further files, adjust application code or stage additional content in the web
  root.
- A privilege transition from an integration credential to server-side code execution: the apiKey is
  not an administrator session, but the API's attachment field reaches a write primitive that the web
  UI's `type()` check is recorded as blocking.
- Availability impact at the discretion of the code the attacker uploads; the finding itself does not
  require a destructive action, and the recorded verification used `id`, `uname` and a marker.
- No unauthenticated impact is claimed. The attacker must already hold an apiKey, and the record's
  review of unauthorised candidates did not find a way to obtain or bypass it.

## Mitigation / Fix Recommendations

1. Apply the same extension validation to the API path that the web UI uses: call `type()` before
   `uploadEmailAttachment()` in the `create-tickets.php` flow, so that the API no longer bypasses the
   allow-list recorded at `class.tickets.php:78`.
2. In addition, run the attachment name through `mswCleanFile()` (the record describes at least a
   `.php` to `.phps` conversion) as defence in depth, and reject names that carry no safe extension.
3. Stop trusting the client filename for the landed name. Generate a server-side name and derive the
   extension from a validated type rather than from `attachments.file.name`.
4. Move uploaded attachments outside the web root, or serve them only through an application download
   endpoint that sets a non-executable content type and a `Content-Disposition` header.
5. Deny execution in `content/attachments/`: add an `.htaccess` with `php_flag engine off` or
   `Require all denied`, and provide the documented equivalent for other web servers. Repeatedly check
   that the directory does not become executable again.
6. Unify upload validation across the Portal, Admin and API entry points behind one shared validator, so
   the three surfaces cannot drift apart.
7. Restrict the attachment capability on the API where integrations do not need it, minimise the number
   of holders of `help_settings.apiKey`, and rotate the key after any suspected exposure. Treat the key
   as a low-privilege credential whose compromise is still a path to server code execution.
8. Add a regression test that submits a `.php` attachment through the API ticket path and asserts that it
   is rejected or neutralised, and repeat it for the other dangerous extensions the web UI allow-list
   excludes. Test the API path separately from the web UI path.
9. Monitor for files appearing under `content/attachments/` with executable extensions, and for API
   ticket-creation requests that carry attachment names with server-side extensions.

## References

- https://0day-rubbish.com/blog/api-unrestricted-upload-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---
Written by the 0day Rubbish Research Team.
