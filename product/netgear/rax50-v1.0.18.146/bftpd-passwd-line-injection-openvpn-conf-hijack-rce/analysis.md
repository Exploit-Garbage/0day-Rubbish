# NETGEAR RAX50 (Nighthawk AX6) V1.0.18.146 - ReadyShare passwd-line injection to OpenVPN configuration hijack and root command execution

Advisory: https://0day-rubbish.com/blog/bftpd-passwd-line-injection-openvpn-conf-hijack-rce
Repository: https://github.com/Exploit-Garbage/0day-Rubbish
Contact: disclosure@0day-rubbish.com

## 1. Overview

### Overview of the device and the artifact

The NETGEAR RAX50 (Nighthawk AX6) is a consumer WiFi 6 router. The firmware analyzed for this advisory is
V1.0.18.146, shipped as the update container `RAX50-V1.0.18.146_2.0.102.chk`. The device platform is a
Broadcom BCM963178 HND part (ARM Cortex-A9) with a Buildroot 2017.11-generation userland, so the image is
float-free 32-bit ARM little-endian throughout: the web server, the FTP daemon and OpenVPN are all
plain ARM executables.

The container itself is a small header followed by a UBI volume. The analysis started the root filesystem
at offset `0x3A` of the container, treating the remainder as UBI with a physical erase block of `0x20000`.
Every volume identifier record in the extracted image reported a `data_size` of zero, which makes the usual
volume-oriented extractor present an empty volume; the filesystem was therefore reconstructed by
concatenating erase blocks in logical-number order per block, which produced a 76 MB squashfs for volume 0.
That extraction detail matters for reproducibility, not for the finding: every offset and every function
reference in this document is relative to the extracted rootfs and to the executables inside it, and a
reader who extracts the image differently will land on the same functions under different addresses only if
they re-base the binaries, not if they re-read them.

Three binaries carry the chain between them. `/usr/sbin/bftpd` is the ReadyShare file-sharing FTP daemon and is
shipped unstripped with DWARF information, which is why the write-path functions below can be named from
their symbol table rather than guessed from call graphs. `/bin/openvpn` is OpenVPN 2.4.6, a 547 KB ARM build
whose own banner string identifies it as `OpenVPN 2.4.6 arm-buildroot-linux-gnueabi`. The web plane is the
vendor's own httpd, which is stripped and is therefore referenced here by function address and by the exact
strings it executes.

### Overview of the finding - three defects, one chain

This is not a single-bug finding. Three independent weaknesses sit in three different components and only
compose into remote code execution because the firmware places them in the same filesystem namespace:

1. The ReadyShare account form accepts an administrator-supplied password and stores it in NVRAM with no
   character filtering at all. A reconstruction routine later formats that raw value into a line of
   `/etc/passwd`, so a password containing a colon and a newline injects an additional account entry into
   the system account database.
2. The FTP daemon confines uploads to the `/shares/` subtree, but its rename command validates only the
   *source* path of the rename against that prefix. The destination is unchecked, so an uploaded file can
   be moved to any absolute path inside the FTP root.
3. The web plane starts OpenVPN by passing a configuration file that lives inside that same FTP root to a
   shell command executed as root. Anything that can write that file decides what a root-privileged process
   will execute.

Each layer is defensible in isolation as "hardening debt". The composition is a root shell: an administrator
converts their own management credential into a system account with user identifier zero, uses the FTP
service to deliver and then relocate an OpenVPN configuration, and lets the product's own supervisor start
OpenVPN against it.

### Overview of what this document claims

The claim boundary is fixed by the research record and is reproduced here rather than softened:

- Static analysis was performed on the real firmware image: the account writer, the FTP write and rename
  paths, and the OpenVPN launch sequence are all read out of the shipped binaries at the addresses quoted
  below.
- Dynamic evidence comes from a firmware-root mirror: the analyzed rootfs, with its own bftpd, its own
  OpenVPN and its own busybox, executed under user-mode ARM emulation on an isolated cloud-hosted sandbox.
  The FTP session, the rename, the configuration overwrite and the root-privileged OpenVPN start were all
  observed inside that mirror.
- No physical RAX50 was driven during verification, and no management request was fired at device hardware.
  The HTTP half of the chain - the parameter names and the handler addresses - is established at
  disassembly level, and the record states that the exact request URI may differ between firmware builds.
- Root execution was observed inside the mirror. The identity recorded in the proof marker is
  `uid=0(RAX50C13) gid=0 groups=0`, where `RAX50C13` is the forged account name used in the deterministic
  run.

The chain, at the granularity the record fixes, is:

```
[1] POST user_setup_tmp_user + user_setup_tmp_pwd = "x\nROOT2:<sha256('y')>:0:0:g:/tmp:/bin/sh"
    -> NVRAM -> ReadyShare apply -> /etc/passwd (symlink to ../tmp/samba/private/passwd)
    -> a forged uid 0 account entry ROOT2
[2] FTP :21 login as ROOT2 -> chroot(/tmp), uid=gid=0
[3] CWD /shares; STOR p (up-hook script); STOR c.conf (OpenVPN server configuration)
[4] RNFR /shares/c.conf; RNTO /server_tap.conf   -> escape: destination unchecked
    -> the real /tmp/server_tap.conf is now attacker-controlled
[5] management action that starts the OpenVPN service (or any apply/reboot that reaches it)
    -> httpd as root: system("/bin/openvpn /tmp/server_tap.conf &")
    -> OpenVPN reads the attacker configuration -> up hook executes /bin/sh /tmp/shares/p as uid 0
[6] the commands in /tmp/shares/p run with device-root authority
```

## 2. Vulnerability Summary

### Vulnerability Summary table

| Layer | Component | Location in the analyzed image | Defect | Consequence in the chain |
|---|---|---|---|---|
| Writer | httpd `user_setup_tmp_pwd` setter | fcn `0x110188` -> fcn `0xfdd90` | password stored raw via `acosNvramConfig_set("user_setup_pwd%d", value)`; no filtering of `:` or `\n` | arbitrary text reaches the account rebuild |
| Rebuilder | httpd passwd reconstruction | fcn `0x102e20`, format string at `0x1817a7`, use at `0x1031cc` | `snprintf(buf,0x200,"%s:%s:0:0:%s:/:/bin/sh\n", user, RAW_PW, user)` formats unvalidated data into an account line | a complete seven-field entry with uid 0 is written into `/etc/passwd` |
| Identity | bftpd login path | `command_pass` at `0x12fbc`, `bftpd_login` at `0x18164`, `checkpass` at `0x17e9c` | the daemon compares the supplied password against the stored sha256 and then applies `setgid(0)`, `chroot("/tmp")`, `bftpd_setuid(0)` | the forged entry logs in as root inside the FTP root |
| Write prefix | bftpd `do_stor` | `commands.c:721`, function at `0x15438`, check at `0x15460` | `strncmp(mapped_path,"/shares/",8)` restricts uploads to one subtree (a correct control) | uploads land in `/tmp/shares/` only |
| Rename escape | bftpd `command_rnto` | `commands.c:1863`, function at `0x16018` | the `/shares/` prefix check is applied to the *old* path only; the new path is passed to `rename()` unchecked | any file inside the FTP root can be created or overwritten |
| Trigger | httpd OpenVPN supervisor | launch block `0x976xx`-`0x9788x` | `system("/bin/openvpn /tmp/server_tap.conf &")` at `0x17412a` runs a root shell command on a configuration file writable through the FTP layer | attacker configuration is executed by a root process |

### Vulnerability Summary mechanics

The decisive property of the writer is that nothing between the form and the account database treats the
password as data. The username field on the same form is length- and content-checked through the vendor's
`input_vali_getstrtosys(...)` helper with a 31-character limit, which is exactly the shape of a field the
developers thought about. The password field is copied into NVRAM unchanged, and the reconstruction routine
later treats NVRAM as trusted input. The trust boundary is therefore drawn in the wrong place: data that
arrived over HTTP is re-used as a component of a system file without ever being re-validated at the point
where its meaning changes.

The decisive property of the rename is asymmetry. Upload writes are correctly confined: the daemon maps the
requested name through `bftpd_cwd_mappath()`, normalizes it, and requires the result to begin with
`/shares/`, returning `550 Error: Access Denied.` otherwise. The rename handler maps the new name the same
way - and then checks only the recorded old name against that same prefix before calling `rename(old, new)`.
One check guards the source of the move and no check guards the destination, so the confinement that makes
uploads safe is exactly the confinement that the move defeats.

The decisive property of the trigger is location. The supervisor does not generate the OpenVPN configuration
it consumes; it checks for certificate material under `/tmp/openvpn/`, creates the tunnel device, and then
executes the configuration file that happens to be at `/tmp/server_tap.conf`. That path is inside the
chroot that the FTP daemon establishes, which is what connects layer two to layer three. Because the file
being replaced is a configuration file rather than an executable, the fact that `rename()` preserves mode
0644 and that the FTP daemon has no working `SITE CHMOD` is not an obstacle: no execute bit is required to
be *read* by a root process.

### Vulnerability Summary preconditions

- An administrator session on the router's management plane. Every other step follows from it.
- The ReadyShare file-sharing service enabled and reachable on port 21, which is the service that supplies
  the authenticated transport for steps three and four.
- The OpenVPN service present in the firmware and startable from the management plane. The record notes that
  once the configuration has been replaced, any later start of that service - including one caused by a
  reboot - executes the attacker's configuration.
- No memory-safety precondition, no race, no timing window and no user interaction on the victim side.

## 3. Authentication Boundary

### Authentication Boundary - what the gate is

The chain is an authenticated finding in the strict sense used by this series: the principal that starts it
holds an administrator session on the router's management plane, which the research record classes as
Authenticated (Target B). The web setter that carries the injected value is part of the ReadyShare
administration UI; the FTP account the chain logs in with is an entry in the account database that the same
administration UI maintains; and the OpenVPN service controls are also administrator surfaces. There is no
step in the chain that a principal without administrative authority can perform.

That is a real boundary and it is stated before the impact, not after it. Nothing in this advisory claims a
pre-authentication path, a bypass of the login, a default credential, or an unauthenticated write.

### Authentication Boundary - what the gate does not buy

Four properties make the boundary much weaker than "administrator only" suggests at first reading.

First, the finding is not a privilege escalation *from* the administrator in the ordinary sense, and it is
not remediated by credential hygiene. An administrator who changes their password still walks the same path;
the injection is in the *shape* of the value the form accepts, not in its secrecy. Any administrator password
policy that admits a colon and a newline admits the payload.

Second, the account that the chain creates is root-equivalent by construction with no lower tier involved.
The rebuild routine writes every entry with uid and gid `0`, and the FTP daemon then applies `setgid(0)`,
`chroot("/tmp")` and `bftpd_setuid(0)` after a successful login. The forged identity is therefore not a
restricted file-sharing account that happens to be misused; it is a root identity inside a chroot whose
contents include the configuration file that a root process later consumes.

Third, the authority the chain converts is *file-writing* authority over a namespace the attacker was not
supposed to write. The two operational steps that follow - upload and rename - are ordinary FTP commands,
available to the forged account as soon as it logs in, and the record confirms that the prefix check blocks
uploads elsewhere (a write to `/media` was refused with `550 Error: Access Denied.`) while the rename
destination check does not exist.

Fourth, the persistence property is not tied to the session. The record notes that the supervisor's start
path does not regenerate the configuration file, so a stop and start of the VPN service, or a reboot that
reaches the same launch block, does not undo the replacement. The attacker's configuration survives the
administrative action that would look like remediation.

### Authentication Boundary - why the metric is High

Under CVSS 3.1 the Privileges Required metric describes the privileges an attacker must hold *before*
exploiting. Here that is the device administrator, which is the highest tier the product offers, and the
record documents no secondary account class with reach to either the ReadyShare form or the VPN service
controls. The vector therefore carries `PR:H`. The alternative readings - a pre-authentication reading and a
low-privilege reading - are printed with their own arithmetic in the CVSS section of the summary, and both
are rejected for the same reason: no principal at those tiers reaches the surfaces the chain uses.

## 4. Attack Surface

### Attack Surface - three service surfaces and one state transition

The audit narrowed to four touch points, in the order the chain reaches them: three listening surfaces plus the
internal state transition that turns the first of them into a system account.

The ReadyShare account form is reached by an HTTP POST carrying `user_setup_tmp_user` and
`user_setup_tmp_pwd`. On the analyzed build the setter path is fcn `0x110188` calling into fcn `0xfdd90`,
which ends in `acosNvramConfig_set("user_setup_pwd%d", ...)` with the password value passed through
verbatim. The username on the same request is routed through `input_vali_getstrtosys(..., 31)`. This
asymmetry - one field validated, the neighbouring field not - is the entire source of the first layer.

The ReadyShare apply path is the second surface, and it is a *state transition* rather than a request. When
the share configuration is applied, fcn `0x102e20` rebuilds the account database line by line from NVRAM and
synchronises the SMB password file. `/etc/passwd` on this image is a symbolic link to
`../tmp/samba/private/passwd`, so the rebuild writes into the ReadyShare private directory - the same
directory the file-sharing service uses for its own credentials.

The FTP service on port 21 is the third surface and the transport for the second and third layers. It is the
device's own bftpd, running with `-D` against a configuration generated in `/tmp`; the login path computes a
sha256 of the supplied password and compares it against the stored field, then changes identity to root and
chroots to `/tmp`.

The OpenVPN supervision path in httpd is the fourth surface and the sink. It is reached by the management
action that starts (or restarts) the VPN service.

### Attack Surface - why the surface audit stopped here

The record is explicit that the reachable surface was enumerated with a specific question: which
root-privileged execution paths in this firmware consume data that the FTP write primitive can reach? Two
candidate families were examined and eliminated, and that elimination is part of the evidence rather than
noise, because it shows the surviving path was selected on reachability grounds and not on convenience.

### Attack Surface - components that narrowed out

- The FTP daemon's own `PRE_WRITE_SCRIPT` / `POST_WRITE_SCRIPT` hooks. `run_script` at `0x15308` is a
  fork plus `execv(script, [script, path])`, which would be a direct injection point if the configuration
  were attacker-controlled. It is not: httpd kills the daemon and rebuilds `/tmp/bftpd.conf` from a template
  on every LAN or WAN (re)start - the LAN path runs `system("killall -9 bftpd")` at `0x1093b4`, then the
  template writer at `0x1074e0`, then `system("/usr/sbin/bftpd -D -c /tmp/bftpd.conf &")` at `0x1093e8`;
  the WAN path reaches its own template writer through `0x108608` and starts at `0x1095c0`. The daemon
  re-reads the configuration only on `SIGHUP` through `handler_sighup` at `0x1904c` calling
  `Reread_Config_File` at `0x1a28c`, and nothing in the rootfs sends that signal. The hook is therefore
  unreachable and is not part of the chain.
- The router-analytics launcher. Three launch sites plus the check routine execute
  `system("cd /tmp/media/nand/router-analytics/; export PATH=.:$PATH; ./aws_json")`, and the rename escape can
  reach that directory. It dies on two independent facts: the uploaded file keeps mode 0644 with no execute
  bit, and `SITE CHMOD` is disabled because the daemon configuration sets `ENABLE_SITE="no"`. Without a
  change of mode the launcher cannot execute an uploaded file, so this path is closed.
- `/tmp/curl_result`. The image executes it in one place, but the file is in fact the redirect target of ping
  output and its content is only read with line-oriented reads to be parsed. There is no evaluation step, so
  controlling the file yields nothing.

The surviving sink is the OpenVPN supervisor, and it survives precisely because it *reads* a configuration
rather than *executing* a file, so the missing execute bit and the disabled `SITE CHMOD` are irrelevant to it.

## 5. Sink Identification

### Sink Identification - the launch sequence

The supervisor block that starts the VPN service is a straight-line sequence of shell-outs. Reconstructed
from the disassembly, it reads:

```c
/* certificate material is expected under /tmp/openvpn/ */
access("/tmp/openvpn/ca.crt", ...);
/* ... server.crt, server.key, dh1024.pem ... each missing file is reported with
   a printf of the form "%s:%d ... is not exist" (format strings at 0x17400e-0x1740a5) */

system("mkdir /dev/net");                       /* 0x1740c4 */
system("mknod -m0600 /dev/net/tun c 10 200");   /* 0x1740d3 */
system("abFifo /tmp/openvpn_log_tap ... &");    /* 0x1740f6 */
system("/bin/openvpn /tmp/server_tap.conf &");  /* 0x17412a  <- the sink */
system("/bin/openvpn /tmp/server_tun.conf &");  /* 0x17414e */
system("brctl addif br0 tap0");                 /* 0x174172 */
system("ifconfig tap0 ...");                    /* 0x174187 */
```

The stop path is at `0x173f4b` and consists of a pipeline that finds the running OpenVPN processes and kills
them with `xargs kill -9`, which is worth naming because it establishes that start and stop are separate
control paths and that stopping the service is not a mitigation.

### Sink Identification - why this sink is reachable

Three properties, each independently verified against the image, make the configuration file reachable
rather than hypothetical.

The file lives inside the FTP root. The daemon's `ROOTDIR` is `/tmp`, so `/tmp/server_tap.conf` is the path
`/server_tap.conf` from inside the chroot, and the rename destination is interpreted in exactly that space.

The start function does not regenerate the file. The record examined the supervisor for any write of an
OpenVPN template and found none: there is no `dev tap` or `server 10.` template string in the httpd binary,
and the configuration is produced by the VPN-configuration apply path instead, which the attacker's action
does not need to touch. Consequently a service stop and start, or a reboot that re-enters the launch block,
runs the attacker's file rather than restoring a vendor one.

The file does not need an execute bit. `rename()` preserves the 0644 mode of the uploaded file, which would
block every execution-based sink; a configuration file is read, not executed, so the missing bit is not a
control. This is the single most important reason the chain lands where it does.

### Sink Identification - the second-stage sink

The configuration file is not the execution itself; it is the input to a program that performs the
execution. `/bin/openvpn` 2.4.6 honours `script-security 3` together with an `up` directive, and the `up`
command line is executed through a shell when the tunnel comes up. The recorded configuration is 53 bytes
and consists of three directives:

```
dev tun
script-security 3
up "/bin/sh /tmp/shares/p"
```

The `up` value names a script that the attacker uploaded in the same FTP session. Because OpenVPN is started
by the httpd supervisor, the `up` child inherits device-root authority, and the record's marker confirms that
the child reported `uid=0(RAX50C13) gid=0 groups=0`. Note what this means for classification: the attacker
never injects into a command line built by the vendor. The attacker supplies the *entire* configuration, and
the product's own feature - the ability to run a hook on tunnel establishment - performs the execution. The
missing control is provenance, not quoting: nothing checks who wrote the file, or whether it is the file the
configuration UI produced.

## 6. Source Identification

### Source Identification - the field and its storage

The source is the `user_setup_tmp_pwd` value of the ReadyShare account form, submitted by an authenticated
administrator. It is stored in NVRAM under the key `user_setup_pwd%d` with the raw value, and the record
notes the absence of any filtering of `:` or `\n` at that point. The neighbouring username field is
constrained by `input_vali_getstrtosys(..., 31)`, so the form is not uniformly unvalidated - a detail that
explains why the defect survived review: the field a reviewer would test first is defended.

### Source Identification - the reconstruction template

The value becomes part of a system file in the ReadyShare apply chain, in fcn `0x102e20`, whose format
string sits at `0x1817a7` and is used at `0x1031cc`. Expressed in C, the writer is:

```c
snprintf(buf, 0x200, "%s:%s:0:0:%s:/:/bin/sh\n", user, RAW_PW, user);
```

Every part of that line is a decision. The user name and the raw password are concatenated rather than
written as independent fields, so a delimiter inside the password is indistinguishable from a delimiter the
template intended. The uid and gid are hard-coded to `0`, so any entry the routine emits is a root entry by
construction - including an injected one. The home directory is `/` and the shell is `/bin/sh`, so an
injected entry is immediately usable. And the routine rewrites the file line by line from NVRAM, so the
injected text is not a transient in-memory artefact: it is persisted into the account database that the FTP
daemon reads at login.

### Source Identification - what the injected value must respect

The record notes that glibc's files-backed account parser is strict about the field count, requiring exactly
seven fields per entry. The payload therefore has to be *field-complete*, and the record's own description
of the emitted file is that the injected line exports exactly seven fields while the writer's trailing
template text - `:0:0:<user>:/:/bin/sh` - falls onto the following line as a non-account line. The payload
shape that follows from that is a one-character dummy password, a newline, and then a complete entry:

```
"x" "\n" "ROOT2" ":" "<sha256('y')>" ":0:0:g:/tmp:/bin/sh"
```

so that the emitted file contains, in order, the truncated template line `shareuser0:x`, the complete
injected entry `ROOT2:<sha256('y')>:0:0:g:/tmp:/bin/sh`, and the writer's remainder as a third, ignored line.
The colon supplies the field separator the template would otherwise have supplied, the newline ends the
previous partial line, and the trailing newline of the injected value keeps the writer's remainder off the
entry. The password field of the forged entry carries the sha256 of the password the attacker will present
at the FTP login, because `checkpass` at `0x17e9c` compares the stored field against `sha256hex(input)`.

### Source Identification - the login path that consumes it

`command_pass` at `0x12fbc` hands the credentials to `bftpd_login` at `0x18164`, which reaches `checkpass` at
`0x17e9c`; a match is followed by `setgid(0)`, `chroot(ROOTDIR)` with `ROOTDIR` set to `/tmp` in the httpd
template configuration (the strings appear at `0x182a1c` and `0x182b03`), and `bftpd_setuid(0)`. The
record's dynamic run confirms the result textually: the forged account logged in with
`230 User logged in.` and then operated with `uid=gid=0` inside the chroot. That is the point at which a
line of text in a password field becomes an authenticated root session on a network service.

## 7. Data Flow

### Data Flow - end to end

```
[ADMINISTRATOR SIDE]                            [RAX50, V1.0.18.146]
admin session on the management plane
      |
      |  HTTP POST user_setup_tmp_user / user_setup_tmp_pwd
      |  user_setup_tmp_pwd = x \n ROOT2:<sha256('y')>:0:0:g:/tmp:/bin/sh
      v
httpd fcn 0x110188 -> fcn 0xfdd90
      acosNvramConfig_set("user_setup_pwd%d", RAW)        [no ':' or newline filter]
      |
      |  ReadyShare apply
      v
httpd fcn 0x102e20
      snprintf(buf, 0x200, "%s:%s:0:0:%s:/:/bin/sh\n", user, RAW, user)
      -> /etc/passwd  ==  ../tmp/samba/private/passwd
      -> smbpasswd synchronised
      |
      |  FTP :21, PASS = sha256 input compared by checkpass 0x17e9c
      v
bftpd: setgid(0) + chroot("/tmp") + setuid(0)      -> "230 User logged in."
      |
      |  CWD /shares; STOR p; STOR c.conf
      |  do_stor 0x15438: strncmp(path, "/shares/", 8) must match
      v
/tmp/shares/p          (up-hook script)
/tmp/shares/c.conf     (OpenVPN configuration, 53 bytes)
      |
      |  RNFR /shares/c.conf ; RNTO /server_tap.conf
      |  command_rnto 0x16018: prefix checked on the OLD path only
      v
rename("/shares/c.conf", "/server_tap.conf")  ==  /tmp/server_tap.conf
      |
      |  management action: start / restart the OpenVPN service
      v
httpd as root: system("/bin/openvpn /tmp/server_tap.conf &")   [0x17412a]
      |
      v
OpenVPN 2.4.6: dev tun opened, script-security 3, up "/bin/sh /tmp/shares/p"
      |
      v
/bin/sh /tmp/shares/p  ->  uid=0(RAX50C13) gid=0 groups=0
```

### Data Flow - properties worth naming

- The taint is never a memory-safety defect. No buffer in this chain is overflowed: the value is copied into
  a 0x200-byte buffer that comfortably holds it, and the defect is that the copy preserves meaning that the
  consumer interprets structurally. There is no corruption primitive here and none is claimed.
- The re-interpretation happens three times, each time in a different consumer: the account parser
  re-interprets the password as a record separator and field delimiter, the rename handler re-interprets a
  relative name as an absolute destination, and OpenVPN re-interprets a configuration file as a program
  recipe. Defending any one of them would break the chain; defending only the first would still leave two.
- The transport for the middle steps is an unusual choice for an attacker and it is worth being explicit
  about: no custom tooling is needed, because the forged account has the ordinary authority of the FTP
  service and the record's session used only standard commands.
- Nothing in the chain requires the attacker's traffic to be distinguishable from normal administration: the
  account form is a normal form, the FTP session is a normal session, and the VPN start is a normal
  administrative action.

## 8. Exploit Construction

The PoC shipped with this advisory is `exploit/netgear_rax50_bftpd_passwd_poc.py`. It is a standard-library
client with two halves, mirroring the two halves of the chain: an authenticated HTTPS POST that seeds the
account value, and an FTP session that logs in as the forged account and performs the upload and the rename.
It takes `--target` and `--port`, defaults the target to the documentation range address `192.0.2.10`, and
does exactly one thing after the rename: the uploaded hook script writes the output of `id` to a marker file
under `/tmp`. It deletes nothing, changes no account password, starts no listener and installs no
persistence.

### Exploit Construction - the request half

The seeding request is a form-encoded POST to the ReadyShare account endpoint on the management plane, with
the administrator credential supplied through the session or through HTTP basic authentication exactly as
the analyzed interface expects, and with the password field carrying the value described in section 6. The
record is explicit that the exact request URI varies between firmware builds, and the PoC exposes the path
as a parameter for that reason; the parameter names, the NVRAM key semantics and the reconstruction routine
are established at binary level, but a reader should not treat the URI string as a stable interface
contract. A pre-flight check refuses to proceed unless the constructed value parses as a seven-field account line,
and refuses the documentation-range default target unless it is explicitly forced, which keeps accidental
firing against an unintended host from being the failure mode.

### Exploit Construction - the FTP half

The FTP half is the mechanically interesting one, because it exercises the asymmetry. After login, the
session changes to `/shares`, uploads two files, and then performs a rename whose source satisfies the
prefix check while its destination does not need to: `RNFR /shares/c.conf` followed by
`RNTO /server_tap.conf`. The record's transcript shows exactly this sequence succeeding - `350 File exists,
ready for destination name` followed by `250 OK` and the note that the destination is now under attacker
control - and it also shows the control case that establishes the prefix check is real: an upload attempted
elsewhere, under `/media`, is refused with `550 Error: Access Denied.`

### Exploit Construction - what the payload must get right

- The forged entry must be field-complete: seven fields, uid and gid `0`, a valid shell, and a home
  directory the account can use. The recorded entry uses `/tmp` as the home directory and `/bin/sh` as the
  shell.
- The stored password field must be the sha256 hex digest of the password the FTP client will present, since
  the daemon compares digests rather than cleartext.
- The uploaded script must be reachable at the path the `up` directive names, inside the chroot: the recorded
  configuration points at `/tmp/shares/p`, which is where a `STOR p` in `/shares` lands.
- The uploaded configuration must enable the hook. `script-security 3` plus `up` is the recorded form; the
  control run in the record used the same file with the `up` directive removed and `script-security 2`, and
  produced no marker, which is the cleanest available proof that the execution came from the injected
  configuration rather than from the supervisor.
- The trigger is an administrative action, not an exploit step: the PoC prints the action to take and does
  not attempt to drive the management UI beyond the seeding request.

### Exploit Construction - stated limits

The PoC cannot be exercised against a device from this advisory. It was adapted from the recorded exploit,
whose deterministic mode runs against a firmware-root mirror and whose device mode requires a live
administrator session; the record notes that the URI, the session cookie format and the exact form field
names beyond the two documented ones may differ per build. Any operator using it is expected to be on
equipment they own or are explicitly authorized to test, and the marker-only payload is deliberately
non-destructive so that a mistaken run leaves an identity record rather than damage.

## 9. Dynamic Verification

### Dynamic Verification - environment and method, stated exactly

| Element | Value |
|---|---|
| Environment | firmware-root mirror of the analyzed image on an isolated cloud-hosted sandbox: the device's own bftpd, OpenVPN and busybox, executed under user-mode ARM emulation |
| Emulation | qemu-arm user mode, with ARM binfmt registered using the `F` (fix-binary) flag and the interpreter placed at the mirror root, so a direct `exec` of the ARM OpenVPN binary works inside a chroot |
| Account state | the mirror's `/tmp/samba/private/passwd` carries the forged entry, with `/etc/passwd` symlinked to it, reproducing the state the injection produces |
| FTP daemon | started as `chroot <mirror> /qemu-arm -L / /usr/sbin/bftpd -D -c /tmp/bftpd.conf` |
| Sink execution | the exact supervisor command, run as root in an isolated network and mount namespace: `unshare -n -m` then `chroot <mirror> /bin/openvpn /tmp/server_tap.conf` |
| Observation | a marker file written by the uploaded hook, read from the mirror filesystem |
| Controls | a run with the `up` directive removed from the configuration, and an earlier run in which the hijack file was absent |

### Dynamic Verification - the primitives, step by step

The six-step transcript is reproduced as recorded:

```
[+] banner   : 220
[+] login    : 230 User logged in.          <- forged account RAX50C13 logs in
[+] cwd      : 250 OK                       <- chroot(/tmp), AUTO_CHDIR=/shares
[+] STOR p (root payload script, 0644) ok   <- /tmp/shares/p
[+] STOR c.conf (attacker openvpn server conf) ok
[+] rnfr     : 350 File exists, ready for destination name
[+] rnto     : 250 OK                       <- destination unchecked -> /tmp/server_tap.conf
[+] /tmp/server_tap.conf now attacker controlled (rename escape)
```

Two of those lines carry more weight than the rest. The login line is the end-to-end proof of the first two
layers: the account the injection created is accepted by the daemon, which means the entry was parsed as a
valid account with a matching digest field. The rename line is the proof of the third: the daemon returned a
success code for a destination outside the prefix it enforces on writes. The prefix check itself is proven
in the negative, by the `550 Error: Access Denied.` refusal recorded for writes outside `/shares`.

### Dynamic Verification - the root sink

The sink was then executed with the supervisor's own command string, in a namespace-isolated chroot, with
the real ARM OpenVPN binary:

```
[+] running root sink: /bin/openvpn /tmp/server_tap.conf (unshare -n -m chroot)
[+] marker present: yes
uid=0(RAX50C13) gid=0 groups=0
```

The captured evidence is a 59-byte marker file at `/tmp/RAX50_C13_EXEC_TRIGGER` inside the mirror, whose
second line is the identity string quoted above. The startup log for the same run records the real OpenVPN
banner and the tunnel device transition `TUN/TAP device tun0 opened`, which establishes that the privileged
process consumed the attacker's configuration and reached the hook rather than failing before it. The
attacker configuration in that run was the 53-byte three-directive file described in section 5, and the
uploaded hook was a 141-byte script whose commands write the marker and then the identity output.

### Dynamic Verification - the negatives

Three negatives are recorded, and they are what make the positives attributable.

The control configuration - identical but with the `up` directive removed and `script-security 2` - produced
no marker at all. The only difference between the two runs was the directive the attacker supplies, so the
execution is attributable to the injected configuration and not to the supervisor's own behaviour.

An earlier run in the same environment reached step four with the hijack file absent and reported no marker,
which localises the causal step at the configuration replacement rather than at any earlier primitive.

A write attempted outside `/shares` was refused with `550 Error: Access Denied.`, which confirms the prefix
control is live in the mirrored daemon and therefore that the successful rename is an escape and not a
misunderstanding of the daemon's confinement.

### Dynamic Verification - engineering facts and the boundary

The record lists four facts that a reproducer must reproduce or the run will mislead, and they are reproduced
here because they are the difference between a false negative and a result: a network filesystem cannot host
the mirror because the tunnel device node must be created with `mknod`, so the image has to be copied to
local storage; the ARM OpenVPN binary needs `liblzo2.so.2`, which must be copied from the firmware rootfs
together with its versioned symlink; the direct execution of the ARM binary needs the binfmt entry described
above, and stale entries must be cleared first; and a stale bftpd still attached to a transient mount
namespace will silently swallow uploads by writing them into an invisible layer, so the daemon must be
cleared by exact process identifier before a rerun.

The boundary is stated plainly: root was observed inside the firmware-root mirror on an isolated sandbox,
using the device's own binaries, with the device's own configuration semantics. No physical router was
driven, no live management request was sent to hardware, and no root execution was observed on a device. The
HTTP half of the chain is established at disassembly level plus the record's statement of the injected
parameter, and the record itself flags the request URI as build-dependent. Downstream material must not
widen that boundary.

## 10. Reachability and Security Impact

Reachability is a deployment question with a fixed answer in the firmware and a variable answer in the
field. In the firmware, all four surfaces are present and enabled by the same management plane the
administrator already uses: the ReadyShare form, the share apply path, the FTP service on port 21, and the
OpenVPN supervisor. Nothing needs to be introduced by the attacker. In the field, whether those services
answer on the LAN only, on a guest network, or on a wide-area interface depends on the owner's configuration,
and the research record does not measure that policy, so no claim is made about an unmodified device
answering on the WAN side. What the record does establish is that the chain consumes only ordinary
administrative authority and ordinary FTP commands, so any deployment in which an administrator session is
usable and the file-sharing service is enabled is a deployment in which the chain is reachable.

The impact is device-root code execution, and the record's marker is the direct evidence of the identity:
`uid=0(RAX50C13) gid=0 groups=0`. What that identity means on this class of device is worth spelling out
rather than leaving as an abstraction.

- Confidentiality: the device's complete configuration store is readable at root, including the VPN key
  material the supervisor itself checks for, the account database the rebuild routine writes, and any
  credential the firmware retains for its own operation. On a home or small-office router that typically
  includes wireless credentials and any stored provider or service secrets.
- Integrity: root on the router means control of every semantic the device implements - interface and
  routing configuration, name resolution handed to clients, firewall and port-forwarding state, and the
  account and service definitions that the writable filesystem retains. The replacement of the OpenVPN
  configuration is itself an integrity loss that outlives the session, because the supervisor does not
  regenerate it.
- Availability: total. A root process can stop services, rewrite the configuration store, or render the
  device unbootable, and the same authority that installs the hook can install persistence.
- Position: a router is an interior network position. An attacker with root on it can observe and redirect
  the traffic of everything behind it according to the platform's own capabilities, which is a materially
  different exposure from a compromise of a leaf host.
- Stealth: every step is a legitimate-looking administrative action. There is no exploit request, no crash,
  no distinctive payload in the management plane, and the FTP session uses standard commands.

Two limits are stated so the impact is not read wider than the evidence. The recorded payload writes a
marker; persistence across a factory reset or a reflash, escape from the router to attached hosts, and any
memory-corruption primitive were not demonstrated and are not claimed. And the finding does not depend on
the administrator being malicious: it depends on the administrator's *credential and session* being usable,
which is precisely why the finding matters in a world where management credentials are phished, reused, or
retained by a previous owner.

## 11. Fix Recommendations

1. Filter the password field at the point of entry with an allowlist, not a blocklist: accept printable
   characters that cannot act as a field separator or record separator, and reject `:`, newline, carriage
   return and NUL explicitly. Apply the same policy to every field of the account form, including the ones
   that already pass a length check.
2. Stop formatting account records from strings. The rebuild routine should write each field with a
   structure-aware writer - `putpwent()` or a direct field-by-field emission - and never derive a record by
   concatenating a stored value into a template. The template at `0x1817a7` is the defect in one line: it
   makes the delimiter and the data indistinguishable.
3. Make the FTP rename honour the same confinement as the upload. `command_rnto` must apply the `/shares/`
   prefix check to the destination path as well as the source, which restores the symmetry the upload path
   already implements. Independent of the vendor fix, a deployment that does not need the file-sharing
   service should disable it, and one that needs it should not expose port 21 beyond the LAN.
4. Do not create root accounts for file sharing. The rebuild routine hard-codes `0:0` for every entry, which
   makes every share account root-equivalent inside the chroot. A dedicated unprivileged identifier, plus a
   chroot whose contents do not include configuration files consumed by root processes, removes the
   consequence even when the injection is present.
5. Move the OpenVPN configuration out of the writable FTP namespace and validate its provenance. The file
   should live in a root-owned directory outside the chroot used by the FTP service, be created by the
   configuration UI with restrictive permissions, and be checked (owner, mode, and ideally a signature or a
   generation counter) before the supervisor passes it to `/bin/openvpn`. The supervisor should also
   regenerate the file from the configuration store on every start, so that a stale or replaced file cannot
   survive a service restart.
6. Constrain the hook, not just the file. `script-security 3` with an arbitrary `up` command is the mechanism
   that turns configuration control into code execution; a build that pins the hook to a fixed path owned by
   root, or drops `script-security` to a level that forbids external programs, loses the RCE consequence even
   if the configuration is replaced.
7. Treat the management plane and the file-sharing service as one security domain. They share `/tmp` as a
   filesystem namespace in this firmware, and that sharing is what composes three medium defects into root.
   Separating the namespaces is the structural fix; the four patches above are the local ones.

## 12. CWE

CWE-78, Improper Neutralization of Special Elements used in an OS Command, is the primary classification, and
the mapping is direct rather than analogical: a value that arrives over the management plane ends up deciding
what a root-privileged process executes. The chain reaches that outcome through a configuration file rather
than through a command line, but the final step is the product's own feature for running a hook when a tunnel
comes up - `/bin/sh /tmp/shares/p` - executed with root authority, and the attacker fully determines that
command line. The neutralization that is missing is the one that would have kept the configuration file out
of attacker hands, and the standard's OS-command category covers execution reached through a controlled
configuration consumed by a supervisor exactly as it covers a quote-escaping bug in a `system()` call.

CWE-78 is also the right primary because it names the *outcome* the advisory is about, which is code
execution, and this series classifies by outcome. The record's judgment line additionally files the
path-handling layer under CWE-47 (path equivalence) alongside CWE-78, because the rename's unchecked
destination is a defect about how a path is interpreted rather than about a shell. This advisory keeps
CWE-78 as the single published class and describes the path layer in sections 4 and 5 instead of stacking a
second identifier; the injection of an account line is described in section 6 as the input-validation
failure it is. No CVE identifier is attached to this finding: none has been requested or assigned, so the
identifier field reads "no identifier assigned".

---
Written by the 0day Rubbish Research Team.
