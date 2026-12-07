# 2N Access Commander 3.7.0.619 - Backup Storage Username Single-Quote Breakout into a root bash -c Helper

Advisory: https://0day-rubbish.com/blog/backup-storage-username-command-injection-root-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## Summary

2N Access Commander is the virtual appliance 2N TELEKOMUNIKACE ships to administer physical access
control. Its own role model separates AccessManager, UserManager, VisitorManager, DoorManager,
AttendanceManager and CompanyAdmin duties, which is a fair summary of the scope of the system: users,
visitors, doors and attendance records are the objects it manages, and the appliance is the plane from
which they are managed. It is distributed as a VirtualBox/VMware OVA, x86-64, with an ext3 root
filesystem and systemd running as PID 1. On boot it starts two ASP.NET Core services that matter for
this finding. AccessCommander.dll runs as www-data and listens on 127.0.0.1:5000, serving the product's
public API. OsServices.dll runs as root and listens on 127.0.0.1:5100, performing the privileged
system operations that the web tier is not trusted to perform itself. Every inbound request arrives at
apache2 on 80 and 443, and the vhost at /etc/apache2/sites-available/2nAC.conf contains no Require and
no AuthType directive at all: it exempts /errors/, routes /nodered to a separate listener, and proxies
the entire remaining path prefix with ProxyPass / http://127.0.0.1:5000/. Authorisation is therefore
decided wholly by the ASP.NET Core tier, and every action this advisory touches is one that tier guards
with an administrator role.

The defect sits on the backup-storage configuration path. An administrator-authenticated
PUT to /api/v3/system/backup/storage reaches BackupAndRestoreController, whose class carries
[Roles(new Role[] { Role.Admin })] and [Route("api/v3/system")] and which exposes the action behind a
further [HttpPut("backup/storage")]. The controller forwards the posted settings object to OsServices
over loopback, and the client library adds the X-Security-Token header automatically. OsServices
accepts it on PUT /api/backup/storage, and StorageSettingService.cs:61 evaluates the pair
(await mountService.TestMount(changedSettings)) ?? (await mountService.SaveAndMount(changedSettings)).
SaveAndMount is WriteFstabConfig followed by Remount, and the function at
LinuxMountService.cs:225-238 builds a shell script as a C# interpolated string in which three
request-supplied values, Host, Username and Password, are each inserted inside a single-quoted shell
context with no escaping, and then executes that string through ProcessHelpers.CreateBashProcess,
which is CreateProcess("bash", ..., "-c", script). A Username of the shape smbgr'; <command>; echo '
closes the
quote, runs the command as a separate statement, and reopens a quote so that the enclosing printf
remains syntactically valid. The bash child inherits the identity of OsServices.dll, so the injected
command runs as uid 0.

The chain is authenticated and post-login. The action it ends at carries
[Roles(new Role[] { Role.Admin })], so the caller holds an administrator session in the appliance UI
before the first request of this advisory is sent; no lower role reaches the same action, and the
record's role inventory is explicit about that. Where the account is still flagged for a mandatory
password change, the product walks the administrator through its own password-reset step inside that
session, which is the product's standard post-login reset rather than a separate entry point; once the
flag is cleared and the appliance's own EULA notice is accepted, the Admin-tagged endpoints answer.
Authentication class: Authenticated: the chain requires an administrator session in the
appliance UI; the reset-password flow it uses is the product's standard post-login reset, not an
anonymous path.

- Component: 2N Access Commander 3.7.0.619 VM appliance; the backup-storage settings action of
  AccessCommander.dll (www-data, 127.0.0.1:5000, md5 aadf64e20fc28c82c2132e27866d4eef) reached through
  apache2 on 443, forwarded over loopback to OsServices.dll (root, 127.0.0.1:5100, md5
  19407164510d590ca84e9501c421c24b) through the client library OsServicesClient.dll (md5
  c654cdf1cd3313434bf0f4e9436b6f5b)
- Sink: LinuxMountService.cs:225-238 WriteFstabConfig, which assembles
  printf 'username=%s\npassword=%s' '{Username}' '{Password}' > /root/creds and
  echo '{fstab line}' >> /etc/fstab inside one script string and hands it to bash -c, so the Username
  and Password fields are parsed as shell text rather than as data
- Source: the Username field of the BackupStorageSettings document accepted by
  PUT /api/v3/system/backup/storage; the sibling fields Host and Password are interpolated into the
  same script with the same absence of escaping, which is what the control and gate runs establish
- Sanitization: none on this path. The only shell escaper in the product, EscapeBashArgument, is a
  local function inside SetTimeFromNtpServer and is therefore unreachable by language scope, and the
  settings type carries no validation attribute at all, in contrast with the product's proxy and
  date-time settings, which do
- Observed result: command execution as uid=0(root) on the appliance, with the marker file written by
  the root-owned service and read back out of band through the product's own diagnostics archive
- Identifier: no identifier assigned

Verification boundary, stated where a reader will meet it first: the dynamic half of this research was
performed against the vendor's own appliance stack running as a container imported from the official
OVA root filesystem with systemd as PID 1, not on a physical appliance and not under a hypervisor. The
container received three supplements only - the host cifs kernel module, --cap-add ALL together with
unconfined seccomp and apparmor so that mount(2) behaves as it does for a root PID 1, and an
attacker-controlled Samba endpoint that the appliance mounts as a legitimate backup target. No
authentication rule, route or sink was altered. The positive run wrote a root-owned marker whose
content is uid=0(root) gid=0(root) groups=0(root); a benign control run through the identical path left
zero markers while the product wrote a well-formed fstab line; and a gate run that sent the same
metacharacter payload with Location set to Local, selecting the constant branch of the same function,
also left zero markers. Three metacharacter carriers produced three mutually distinct artifacts. One
carrier, the Password field with backtick and semicolon content, is recorded as unproven, because the
lab Samba server rejected the deliberately malformed password before the sink was reached and the run
returned HTTP 400 with Code 498.

## CVSS Score

- Score: `CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = 7.2 (High) - an administrator-authenticated
  network request that turns the backup-storage configuration action into arbitrary command execution as
  root on the appliance
- Attack Vector: Network - the whole chain is HTTPS on the appliance's inbound 443 vhost, which proxies
  the full path prefix to the application tier; the record confirms that no other inbound port carries
  this path, and the internal 5100 listener is not proxied at all, so the attack is a plain remote
  request to the management interface, made from the authenticated session
- Attack Complexity: Low - a fixed request sequence with no race, no timing window, no memory groom and
  no per-deployment guesswork; the action is a documented settings call and the value that closes the
  quote is three characters long
- Privileges Required: High - the attacker must already hold an administrator session on the appliance.
  The action is guarded by [Roles(Role.Admin)], and the product's own role inventory gives the
  AccessManager, UserManager, VisitorManager, DoorManager, AttendanceManager and CompanyAdmin roles no
  access to it, so no lower role substitutes (authentication class: Authenticated: the chain
  requires an administrator session in the appliance UI; the reset-password flow it uses is the product's
  standard post-login reset, not an anonymous path)
- User Interaction: None - no second party is involved: the administrator session the chain uses is the
  attacker's own, and no other operator or browser action is required once that session exists
- Scope: Unchanged - the command executes inside the appliance, within the security authority of the
  component whose configuration interface was abused; no crossing into another authority is claimed
- Impact C/I/A: all High - root on the appliance is full read and write of the access-control
  platform's configuration and database, full control of the privileged service that maintains
  /etc/fstab and /root/creds, and the ability to stop or corrupt the service at will
- CWE: CWE-78 (OS command injection through shell-interpreted configuration values); no secondary class
  is claimed for this finding
- Published arithmetic: ISS = 1 - (1 - 0.56)^3 = 0.914816; Impact = 6.42 x 0.914816 = 5.873119;
  Exploitability = 8.22 x 0.85 x 0.77 x 0.27 x 0.85 = 1.234708; sum 7.107827, rounded up to 7.2

## Affected Products

- 2N Access Commander 3.7.0.619, VM appliance (VirtualBox/VMware OVA), x86-64, ext3 root filesystem,
  systemd PID 1: the version analyzed end to end and the version every claim in this advisory refers to.
  Affected component: the backup-storage settings path from BackupAndRestoreController through
  StorageSettingService to LinuxMountService.WriteFstabConfig in OsServices.dll (md5
  19407164510d590ca84e9501c421c24b), with AccessCommander.dll at md5
  aadf64e20fc28c82c2132e27866d4eef and OsServicesClient.dll at md5 c654cdf1cd3313434bf0f4e9436b6f5b
- Not claimed by inference: no other 2N Access Commander build was extracted, booted or tested during
  this research, and no statement is made about earlier or later releases of the appliance or about the
  hardware variants of the same product family. The version string 3.7.0.619 is read from
  /var/2n-ac/source/acom.version on the analyzed image; the boundary of this advisory is that image
- Deployment precondition, stated because it shapes the affected population: the appliance must be able
  to reach an SMB share that the attacker controls, because the product performs a real mount test
  before it reaches the sink. On a management LAN that is ordinary connectivity, and the attacker is
  mounted as a legitimate backup target rather than intercepting anything; no man-in-the-middle position
  and no transport-layer defect is involved or required
- Exposure condition: the management plane must be reachable. The analyzed vhost answers on 80 and 443,
  and the appliance's firewall rules open 80, 443, 389, 123/udp, 22 and 8002/sport. Deployments that
  publish the management interface to a wider network enlarge the population but are not a requirement
  of the chain
- Verification class: end-to-end HTTP chain against the vendor's appliance stack, with the appliance
  running as a container imported from the official OVA root filesystem under systemd PID 1, and with
  the three harness supplements listed in the summary. The sink, the marker and its ownership are
  measured; the appliance form factor is reproduced, not purchased hardware

## Impact

- Root on the appliance is root on the plane that governs physical access. The platform's own role
  model administers users, visitors, doors and attendance; an attacker at uid 0 can read and modify the
  configuration those roles exist to manage, and can do so without leaving the administrator interface
  as the audit surface it is meant to be
- Complete disclosure of the secrets the appliance holds for its own operation, within root's readable
  scope: the PostgreSQL 17 data directory that stores the platform database, the loopback service token
  at /var/2n-ac/osservices_token, the SMB credentials the product writes to /root/creds, the
  application settings files under /var/2n-ac/source, and the product's own logs
- Reuse value in the material root can read: the SMB credentials the product writes to /root/creds, the
  loopback service token and the application settings files are all usable elsewhere in the deployment;
  how far that reuse reaches was not tested and is not claimed
- Persistence consistent with root on a systemd appliance: the product itself runs root cron entries
  from /var/spool/cron/crontabs/root, including a per-minute log collector and a per-minute update
  script, and an attacker with root can use the same mechanism; what survives a reset to defaults or a
  reinstall was not tested and is not claimed
- Integrity loss in the audit trail: the marker used for verification was written into
  /var/2n-ac/logs, a directory the record measures as world-writable, and the product's own root cron
  collects that directory into the diagnostics archive. An attacker at root can both write into and
  read from the same channel the operator uses to inspect the appliance
- Availability impact at will: the sink itself rewrites /etc/fstab and /root/creds, and root can stop
  apache2, the application services, PostgreSQL or the platform's door-management functions; a failed
  backup configuration is also an ordinary outcome of the injection, which is why the HTTP status code
  is not a reliable indicator of whether the command ran
- Escalation beyond the intended administrative boundary: the product's own advisory history records
  administrator-to-root as a privilege crossing (CVE-2024-47254 and CVE-2024-47255), so the difference
  between "can change backup settings" and "can run commands as root" is a boundary the vendor itself
  treats as real

## Mitigation / Fix Recommendations

1. Remove the shell from WriteFstabConfig: perform the fstab rewrite with file APIs and the credential
   write with File.WriteAllText plus FileRights.ChangeMode, and if a helper process is unavoidable, call
   it through the existing argument-vector CreateProcess with separate arguments. Run that helper under
   the least privilege the mount operation needs rather than under the root service. This closes the
   class instead of filtering it
2. If the shell must stay for one release, promote EscapeBashArgument out of its local scope into a
   shared helper and make CreateBashProcess refuse, or require explicit escaping for, any interpolated
   value; then add a construction-time assertion that the script contains no unescaped quote from the
   settings object
3. Validate the settings object at the field level: restrict Host to a host-and-share shape, restrict
   Username and Password to the CIFS-permitted character set, and reject quotes, semicolons, backticks,
   dollar signs, parentheses and newlines before the object reaches OsServices. Field validation is the
   layer that would have contained this defect even with the shell in place
4. Protect the loopback service token: /var/2n-ac/osservices_token is recorded as 0644 root:root, so any
   local process that can read a file can speak to the privileged service. Move it to 0600 and consider
   peer-credential or per-request authentication instead of a static bearer value
5. Tighten the log directory: /var/2n-ac/logs is recorded as world-writable and is collected by root
   cron into an archive the web tier can then download. Make it root-owned and not writable by the web
   user, and make the collector refuse symbolic links along the whole path rather than only in its
   temporary directory
6. Until a patch ships, operators should keep the management interface off untrusted networks, keep the
   administrator role limited to the operators who need it, watch for backup-storage changes that were
   not scheduled, and treat unexpected files under /var/2n-ac/logs as an indicator of command execution
   rather than as log noise

## References

- https://0day-rubbish.com/blog/backup-storage-username-command-injection-root-rce
- https://github.com/Exploit-Garbage/0day-Rubbish
- disclosure@0day-rubbish.com

---

Written by the 0day Rubbish Research Team.
