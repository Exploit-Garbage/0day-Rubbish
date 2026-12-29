# Maian Support 5.0 - Authenticated Unrestricted FAQ Attachment Upload via addAttachments() Leading to PHP Code Execution

Advisory: https://0day-rubbish.com/blog/faq-upload-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

Maian Support is a self-hosted helpdesk application published by Maian Script World. It is written in PHP,
keeps its state in MySQL, and routes its administrative work through one front controller at
`/admin/index.php`: the parameter `p` selects a page and the parameter `ajax` selects an AJAX operation.
The research deployment ran the application under PHP 8.2 with the Apache module, backed by MySQL 8.0,
as two containers built on `php:8.2-apache-bookworm` and `mysql:8.0`. The FAQ feature accepts attachments,
and the handler that stores them is `addAttachments()` in `admin/control/classes/class.faq.php`, reached
from the administrator AJAX route `/admin/index.php?ajax=faqattach`.

The defect is the absence of an extension allowlist on that path. The record contrasts the FAQ handler
with the ticket attachment handler, which validates the uploaded extension through a `type()` helper
(recorded at `class.tickets.php:78`); `addAttachments()` applies no equivalent check. Its only handling of
the filename is the `renamefaq` branch: when that setting is `no` it passes the uploaded name through
`mswCleanFile()`, and when it is `yes` it builds the stored name from the record identifier plus the
original extension. In the deployment examined, the `help_settings` row was read back with
`renamefaq=no`.

`mswCleanFile()`, recorded in `control/functions.php`, is not an allowlist. It rewrites the substring
`.php` to `.phps` and replaces the characters `&`, `'` and `#` with `_`. It leaves `.phtml` alone, and it
leaves `.htaccess` alone because that name contains none of the characters the helper replaces, so both
survive unchanged. The upload destination is `content/attachments-faq/`, a directory under the web root.
The record reports that directory as mode `drwxrwxrwx`, carrying no `.htaccess` of its own, under an
Apache configuration with `AllowOverride All`. Under those conditions an attacker-supplied `.htaccess`
placed in the directory can change how the directory's files are handled by the server.

The chain built on those three properties is short. An administrator logs in, and the FAQ attachment
handler accepts two uploaded files. The first is `.htaccess` containing `AddType application/x-httpd-php
.phtml`, which makes the server treat `.phtml` files in that directory as PHP. The second is
`shell.phtml` containing `<?php system($_GET['c']); ?>`. The attacker then requests
`/content/attachments-faq/shell.phtml?c=<command>` and the command runs with the web server's identity,
which the recorded run measured as `www-data` (`uid=33`). The `.php`-to-`.phps` rewrite that the vendor's
helper performs never applies to either payload file, so the protection the product does implement is not
on this path.

- Component: the FAQ attachment handler `addAttachments()` in `admin/control/classes/class.faq.php`,
  reached from the administrator AJAX route `/admin/index.php?ajax=faqattach` on Maian Support 5.0
  (PHP 8.2, Apache, MySQL 8.0 in the recorded deployment)
- Sink: the file-write path inside `addAttachments()`, recorded at
  `admin/control/classes/class.faq.php:226`, which stores the uploaded part under
  `content/attachments-faq/` after passing the client-supplied name through `mswCleanFile()` (or, in the
  other branch, after appending the original extension)
- Source: the multipart field `file[]` posted together with `process=1` by an authenticated administrator
  holding a valid `X-CSRF-TOKEN`
- Sanitisation: `mswCleanFile()` in `control/functions.php` performs only a `.php`-to-`.phps` string
  replacement and a three-character replacement; there is no extension allowlist, no content inspection,
  and no execution guard on the destination directory
- Authentication class: Authenticated: an administrator session on the application's admin panel
- Privilege obtained: command execution as `www-data` (`uid=33`, `gid=33`), the Apache worker identity
- Identifier status: no identifier assigned to this 5.0 variant. The record describes it as a variant of
  the FAQ attachment issue in the v4.3 line recorded under CVE-2020-37091; that identifier belongs to the
  earlier issue and is not asserted here for 5.0

Verification was dynamic and end to end against a self-hosted instance of the product. The record
describes a Docker deployment with a web container (`php:8.2-apache-bookworm`) and a database container
(`mysql:8.0`), the web service published on loopback at `127.0.0.1:8089` and the application mapped into
the container at `/var/www/maian/public`. The administrator credential used for the run was set by the
researcher during that deployment; it is not a product default. Six steps were recorded: a GET to
`/admin/index.php?p=login` that seeded the session and returned the CSRF token from the
`x-header-csrf` meta tag; a POST to `/admin/index.php?ajax=login` with `user` and `pass` that returned
`{"msg":"ok"}`; a GET to `/admin/index.php` that refreshed the token; a POST to
`/admin/index.php?ajax=faqattach` that uploaded `.htaccess` and returned `{"msg":"ok"}`; a second POST to
the same route that uploaded `shell.phtml` and returned `{"msg":"ok"}`; and a GET to
`/content/attachments-faq/shell.phtml?c=id` that returned
`uid=33(www-data) gid=33(www-data) groups=33(www-data)`. A separate marker write and read-back, the
latter performed with `docker exec` inside the web container, confirmed a real file write by the web
process rather than a reflection of request data, and a `uname -a` request returned a Linux container
kernel string. The container-side listing of `/var/www/maian/public/content/attachments-faq/` showed both
uploaded files present and owned by `www-data`.

The boundary of that evidence is stated rather than implied: a single self-hosted Docker deployment on one
host, driven over loopback, with a credential chosen by the researcher, against a single recorded run. No
vendor statement was obtained, no vendor-hosted service was involved, and no third-party installation or
customer deployment was touched. The Apache directive and directory permissions that make the `.htaccess`
overlay effective were recorded for that deployment; they are part of the conditions under which the chain
was verified and are stated as such in the analysis. The command ceiling measured in the record is
`www-data` (`uid=33`); escalation to root, container escape and persistence beyond the web-root directory
were not tested and are not claimed.

## CVSS Score

- Vector and score: `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2 (High)
- Attack Vector: Network - the vulnerable interface is the application's HTTP admin panel, and the
  attachment URL is served by the same web server. The research instance published the panel on loopback
  at `127.0.0.1:8089` as a containment choice of the laboratory harness; the record does not describe any
  product-level restriction of the panel to the local host, so the published vector assumes the ordinary
  deployment in which administrators reach the panel over a network
- Attack Complexity: Low - the whole detonation is an authenticated login, two multipart POSTs and one GET;
  there is no race, no timing window, no memory groom and no multi-step state machine
- Privileges Required: High - both the upload route and the FAQ attachment action sit behind the
  administrator session plus a per-request CSRF token, and the product is recorded as having no default
  administrator account and no lower-privilege account tier that reaches the FAQ attachment action. The
  attacker must already hold administrator authority before the chain begins
- User Interaction: None - the credential holder drives every request directly, so the CSRF token is not
  an obstacle but part of the legitimate control flow being exercised
- Scope: Unchanged - the executed command runs as the web server user inside the application instance
  whose upload interface was abused; no crossing into a different security authority is claimed
- Impact C/I/A: all High - code execution as the web server user exposes the application's files and its
  database configuration, gives read and write access to the support data the application manages, and
  places the application's availability under the attacker's control
- CWE: CWE-434 primary (unrestricted upload of a file with a dangerous type)

The arithmetic of the headline score, computed from the published vector: ISS = 1 - (1 - 0.56)^3 =
0.914816; Impact = 6.42 x 0.914816 = 5.873119; Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 =
1.234708; the sum is 5.873119 + 1.234708 = 7.107827, which CVSS rounds up to 7.2. The `PR:H` weight of
0.27 rather than the 0.62 of a low-privilege reading is correct because the authority the chain consumes
is exactly the administrator's: the attacker does not reach the shell from unprivileged access, the
attacker converts an authority they already hold into a capability the product never intended that
authority to reach. The record contains no unauthenticated path to the FAQ attachment handler, and its
description of the login path records no bypass, no default credential and no fallback, so no principal
with lower privilege can justify a different metric.

A rejected reading, stated with its own vector so that the difference is auditable rather than asserted:
if the same FAQ attachment route were reachable by an ordinary authenticated account rather than an
administrator, the vector would be `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 High. Its
Exploitability term is 8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255, and with the unchanged Impact of
5.873119 the sum is 8.708374, rounded up to 8.8. That reading is rejected on the same principal grounds:
the FAQ attachment action is administrator-only in the artifacts examined, the login path is gated by
`mswSQL` parameterised queries, `bcrypt` password hashing and the CSRF token, and no secondary account
class with access to the FAQ editor appears in the record.

## Affected Products

- Maian Support 5.0 (vendor Maian Script World); affected component: the FAQ attachment handler
  `addAttachments()` in `admin/control/classes/class.faq.php`, reached through the administrator AJAX
  route `/admin/index.php?ajax=faqattach` on a PHP/MySQL deployment. The record's instance ran PHP 8.2
  with the Apache module and MySQL 8.0
- The defect is present in the shipped server-side handler; the version reported here is the 5.0 line
  named by the record. The record describes the finding as a variant of the v4.3 FAQ attachment issue
  recorded under CVE-2020-37091, which is the earlier line's identifier and is not claimed for 5.0
- Conditions under which the chain was verified: an administrator credential set for the installation
  (no product default), a valid CSRF token, the destination directory `content/attachments-faq/` under the
  web root as recorded (`drwxrwxrwx`, no `.htaccess` of its own), and an Apache configuration with
  `AllowOverride All` as recorded. The `.phtml` payload depends on the uploaded `.htaccess` being honoured
  by the server; the record also notes that the other `renamefaq` branch preserves the original extension,
  which the record states remains exploitable
- Not claimed: versions of Maian Support other than 5.0; other products from the same vendor, whose own
  upload handlers were not analysed for this advisory; and any deployment in which an extension allowlist,
  a content check, a `Require all denied` rule, a disabled PHP engine or `AllowOverride None` is already in
  place on the attachment directory
- Verification method and its boundary: dynamic, end to end, against a single self-hosted Docker
  deployment - web container `php:8.2-apache-bookworm`, database container `mysql:8.0`, both on one host,
  with the web service published on loopback at `127.0.0.1:8089` and the application installed at
  `/var/www/maian/public`. Six HTTP steps and a marker round-trip were recorded; the marker was read back
  from inside the web container with `docker exec`. The boundary is one instance, one recorded run, a
  credential chosen by the researcher, no vendor statement and no third-party installation
- Identifier status: no identifier assigned to this 5.0 variant; the only identifier named in the record
  is CVE-2020-37091 for the v4.3 issue
- Privilege ceiling: command execution as the Apache worker identity, measured as `www-data` (`uid=33`).
  Not reached and not claimed: escalation to root, escape from the container to its host, and persistence
  beyond the web-root directory

## Impact

- Full application compromise by a credential holder who was never meant to hold a shell: the FAQ
  attachment interface becomes an arbitrary-code channel running as the web server user, giving the
  attacker everything the application itself can do
- Disclosure of the application's own secrets: the code base and deployment hold the database credentials
  the application uses, so code execution as the web user reads the material the application depends on
- Control of the support data: the application manages FAQ content and support records, and the same
  privilege permits reading, altering or deleting that data, including the files stored under the web root
- Persistent access inside the document root: both the uploaded `.htaccess` and the uploaded script remain
  on disk and remain reachable at stable URLs until an operator removes them, so the access outlives the
  session that created it; whether that survives a container rebuild is a property of the deployment's
  volume configuration and was not tested
- Availability impact at will: the same primitive can stop the application, corrupt its stored data or
  exhaust the host, at the attacker's discretion
- The chain is small in request terms: one authenticated login, two authenticated multipart POSTs and one
  GET to a file under the web root. The record does not describe a log signature or a monitoring control
  that this pattern defeats, and none is claimed here

## Mitigation / Fix Recommendations

1. Apply an extension allowlist in the FAQ handler. The record's first recommendation is to call the
   existing `type()` validation from `addAttachments()`, matching the ticket attachment path recorded at
   `class.tickets.php:78`, so that a part whose final extension is not on the allowlist is refused before
   the write
2. Strengthen `mswCleanFile()`. A `.php`-to-`.phps` replacement that ignores `.phtml`, `.htaccess`,
   `.phar` and the other executable variants is not a control; the helper should reject dangerous
   extensions outright rather than rewrite one of them
3. Deny execution in the destination directory. The record recommends adding an `.htaccess` to
   `content/attachments-faq/` carrying both `php_flag engine off` and `Require all denied`, which removes
   the ability to execute anything uploaded there regardless of its name
4. Stop `.htaccess` overriding for the attachment directories: set `AllowOverride None` for them in the
   virtual host, so a file dropped by an upload cannot redefine the server's handling of the directory
5. Move the storage out of the document root. Keep FAQ attachments outside the web root and serve them
   through a script that authenticates the requester and sends an appropriate `Content-Disposition`
   header, so stored bytes are never handed to an interpreter
6. Fix the `renamefaq=yes` branch as well. The record notes that it preserves the original extension and
   remains exploitable; a patch that covers only the `mswCleanFile()` branch leaves that setting open
7. Add a regression test at the handler level: upload a part with a `.phtml` extension as an
   administrator and assert either a rejection or a stored file that cannot execute, and repeat with
   `.php` and `.htaccess`; run the same test against every handler in the product that reaches a
   filesystem write
8. Until a patch exists, operators should restrict the admin panel to trusted networks, avoid reusing
   administrator credentials elsewhere, and audit `content/attachments-faq/` for unexpected `.htaccess`,
   `.phtml` and `.php` files. Because the vulnerable action is ordinary administration, a policy that
   only alerts on "suspicious" uploads will not fire; a filename-and-extension rule on that directory will

## References

- https://0day-rubbish.com/blog/faq-upload-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---

Written by the 0day Rubbish Research Team.
