# AstroPrint AstroBox v0.21.3 - Unauthenticated Plugin Install Remote Code Execution

Advisory: https://0day-rubbish.com/blog/unauth-plugin-install-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

AstroPrint's AstroBox is a wireless control box for 3D printers, distributed as an OctoPrint fork for
Raspberry Pi hardware. The analyzed image is AstroBox v0.21.3: Raspbian Buster 10 on ARM armhf,
Python 2.7.16, Flask 0.12.2 with werkzeug 0.9.6, and an haproxy front end on port 80 with TLS disabled
(`ssl:false`) that forwards cleartext HTTP to the Flask application on 127.0.0.1:5000. The application
process runs as root. That deployment detail is what turns a plugin-management defect into root code
execution, and the design of the web API's authentication is what removes every credential requirement
from the path to it.

The finding is a four-step chain in unauthenticated plugin installation. The index page at `GET /` is
served without an authentication decorator and embeds the per-instance UI_API_KEY in the rendered HTML.
An attacker who can reach the HTTP port obtains that key with one unauthenticated request. The key is
accepted by `@restricted_access` as a direct-access credential: when the presented API key equals
`octoprint.server.UI_API_KEY`, the decorator calls the protected view without a permission check. The
plugin-upload endpoint `POST /api/settings/software/plugins` accepts an attacker-built archive; its
validator checks the file name extension and the manifest fields in `plugin.yaml`, and performs no review
of the Python code inside. The install endpoint `POST /api/settings/software/plugins/install` extracts the
archive into the user plugins directory and calls `importlib.import_module()` on the plugin module. Python
executes the module-level code of the attacker's `__init__.py` at import time, so the payload runs in the
application process, which is running as root. The install request returns HTTP 500 "Unable to Install"
because the plugin does not define `__plugin_instance__`, but that failure happens after the import has
already executed the payload. The failure status is therefore not an indicator that the attack did not
work.

Authentication class: Unauthenticated - the plugin-install endpoint accepts requests without a session.
The only key material on the request is the UI_API_KEY that `GET /` discloses to an unauthenticated
client, and the recorded instance checks show a missing or wrong key returning 401 while the disclosed key
reaches the protected settings endpoint with 200. The chain uses no device login, no operator account and
no man-in-the-middle position.

Verification was performed against AstroBox v0.21.3 running under `qemu-arm-static` in a chroot of the
device root filesystem on a cloud-hosted server, with the application reachable at 127.0.0.1:5000 and with
`server.firstRun: false` and `api.enabled: true` configured to simulate a device that has completed setup.
The record documents three independent executions that each produced a marker containing
`uid=0(root) gid=0(root) groups=0(root)`; the recorded run's marker file was owned by `root:root`. A
control request without the API key returned HTTP 401 and created no marker. The record's evidence is
emulated ARM execution of the product code, not a request against a physical AstroBox or a Raspberry Pi.

- Component: the plugin upload and install endpoints `POST /api/settings/software/plugins` and
  `POST /api/settings/software/plugins/install` in AstroBox v0.21.3, protected by `@restricted_access`
  in `octoprint/server/util.py`, reached through the unauthenticated index page `GET /` and its UI_API_KEY
  disclosure
- Source: the attacker-supplied plugin archive (`plugin.yaml` plus an `__init__.py` that executes on
  import), plus the server-side archive path that the upload response returns to the install request
- Sink: `importlib.import_module()` in `_loadPlugin` (`astroprint/plugin/__init__.py`), which executes
  module-level code of the extracted `__init__.py`
- Validation gap: `checkFile` requires a `.zip` file name, validates the manifest keys `id`, `name`,
  `version`, `min_api_version` and `providers`, requires `min_api_version <= PLUGIN_API_VERSION` (1), and
  checks that the plugin is not already installed; it does not inspect the code
- Observed execution identity: `uid=0(root) gid=0(root) groups=0(root)` in the marker, matching the
  recorded application process running as root
- Identifier: no identifier assigned

## CVSS Score

- Vector and score: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = 9.8 (Critical)
- Attack Vector: Network - the chain is a sequence of HTTP requests to the device's HTTP service. The
  recorded verification drove 127.0.0.1:5000 locally, while the product deployment described in the record
  exposes the same application through haproxy on port 80; reaching the HTTP port is the only network
  condition.
- Attack Complexity: Low - one unauthenticated GET, one multipart POST and one JSON POST complete the
  attack. There is no race condition, no memory-corruption step, no timing dependency and no brute force.
- Privileges Required: None - the attacker needs no account, session or password. The UI_API_KEY is
  disclosed by the unauthenticated `GET /` and is the only credential material in the request; the
  record's checks show that the same key then opens the settings API. Because the key is obtainable
  without authenticating first, it does not represent a privilege the attacker must already hold.
- User Interaction: None - the attacker sends all requests directly and no other user or browser is
  involved.
- Scope: Unchanged - code execution runs inside the AstroBox application process and the device it
  controls, within the security authority of the vulnerable component. No crossing into a separate
  security authority is claimed.
- Impact C/I/A: all High - the payload runs as the root application process, which gives the attacker the
  device's file system, configuration and service control, with arbitrary changes and denial of service
  available.
- CWE: CWE-434 - unrestricted upload of a file with a dangerous type, the plugin archive carrying Python
  code that the product extracts and imports.
- Published arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.85 x 0.85 = 3.887043; the sum is
  5.873119 + 3.887043 = 9.760162, rounded up to 9.8.

A rejected reading is reported separately so that the difference is auditable. Treating the leaked
UI_API_KEY as a low-privilege credential - that is, scoring the same impact as requiring a user-level API
key - gives `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` = 8.8 (High). Its Impact is unchanged at
5.873119, its Exploitability is 8.22 x 0.85 x 0.77 x 0.62 x 0.85 = 2.835255, and the sum is 8.708374,
rounded up to 8.8. That reading is rejected because the record establishes that the key is disclosed by an
unauthenticated request to the index page and that sessions are not involved; the attacker does not
require an existing account or role. Scoring the key as a credential would imply a principal the product
does not require the attacker to be.

## Affected Products

- AstroPrint AstroBox v0.21.3, the OctoPrint fork for 3D-printer wireless control, on Raspberry Pi
  hardware; the analyzed image is Raspbian Buster 10, ARM armhf, Python 2.7.16, Flask 0.12.2 with
  werkzeug 0.9.6, haproxy on port 80 with HTTP cleartext (`ssl:false`) and the Flask application on
  127.0.0.1:5000 running as root. Affected component: the plugin upload and install endpoints
  `/api/settings/software/plugins` and `/api/settings/software/plugins/install`.
- Precondition: the deployment must have completed setup so that `server.firstRun` is false and the API
  is enabled; the recorded verification used `firstRun: false` and `api.enabled: true`. The record uses an
  already-initialized device state as the deployment being modeled.
- Not claimed: other AstroBox versions, other AstroPrint products, the upstream OctoPrint project, and any
  non-default deployment. The record analyzed v0.21.3 only, and no other version was tested.
- Verification method and its boundary: the recorded run executed AstroBox v0.21.3 under `qemu-arm-static`
  in a chroot of the device root filesystem on a cloud-hosted server, with the application bound to
  127.0.0.1:5000; the exploit sent its HTTP requests to that address. The record does not describe a live
  physical AstroBox or Raspberry Pi being driven, and does not describe a request through the haproxy
  listener. The source recovery came from Python 2.7 bytecode restored with uncompyle6 3.9.3.
- Privilege ceiling: code execution as the application process, recorded as root, demonstrated by a marker
  containing `uid=0(root) gid=0(root) groups=0(root)` and owned by `root:root`. No privilege escalation
  beyond that process identity, no physical-hardware behavior and no persistence mechanism were tested.

## Impact

- Arbitrary code execution as root on the AstroBox: the attacker's `__init__.py` is imported by the
  application, and the payload command runs in the application process. The root marker and the
  root-owned marker file are the measured evidence.
- The full device is in scope: the file system, configuration, running services and availability are all
  under the attacker's process authority. The record does not enumerate a narrower sandbox.
- The path is unauthenticated: an attacker who can reach the HTTP port obtains the key and completes the
  upload and install without a device credential, so the boundary of exposure is the network reach of the
  HTTP service, not the possession of an account.
- The result is silent with respect to the HTTP response: install returns HTTP 500 "Unable to Install"
  even though the payload executed, so a failure response is not a reliable signal that the exploit did
  not work.
- The record's control run supports the causal reading: without the API key, upload and install returned
  HTTP 401 and no marker was created, showing that the disclosure and reuse of the key is the gate that
  the chain opens.
- Identifier: no identifier assigned.

## Mitigation / Fix Recommendations

1. Do not disclose UI_API_KEY to unauthenticated clients on the index page. The record's first
   recommendation is to stop leaking the key in `/` or to restrict any UI-only credential to read-only
   operations rather than high-risk write actions.
2. Require a genuinely separate administrator credential for plugin installation. The install path should
   not accept the UI_API_KEY as sufficient authorization; the record calls for an independent
   administrator credential for plugin installation rather than the general UI key.
3. Add plugin package signing and reject unsigned plugins. The current `checkFile` only validates the zip
   extension and the `plugin.yaml` manifest, so integrity must be established by a signature.
4. Enable HTTPS by default. The recorded deployment uses haproxy on port 80 with HTTP cleartext
   (`ssl:false`), so the key and all requests cross the network in the clear.
5. Until a fix ships, keep the device HTTP service off untrusted networks and restrict which hosts can
   reach it; the chain requires only that port.
6. Treat an unexpected plugin upload or install request as a compromise indicator and investigate for
   imported plugin files even when the install response is HTTP 500.
7. As defense in depth beyond the record's four listed fixes, run the application under a dedicated
   low-privilege account rather than root; the record identifies root as the current application identity
   and the marker confirms it.

## References

- https://0day-rubbish.com/blog/unauth-plugin-install-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com
- Identifier: no identifier assigned

---
Written by the 0day Rubbish Research Team.
