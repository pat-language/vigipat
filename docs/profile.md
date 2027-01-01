# The exposure profile

`vigipat collect` prints one JSON object: the machine's profile. This
page describes it field by field. Absent values are `null`; lists are
empty when nothing was found. A section is present when its probe ran
(every probe by default).

| Field | Type | Meaning |
|---|---|---|
| `schema` | int | The layout's version: 1. |
| `collected_at` | string | When the collection started, UTC, `2026-12-18T11:38:41Z`. |
| `identity` | object | Who the machine is. |
| `kernel` | object | The kernel's state. |
| `packages` | object | The installed packages. |
| `network` | object | Listening sockets, interfaces, firewall. |
| `ssh` | object | The ssh server and the authorized keys. |
| `accounts` | object | Accounts, administrators, sudo, logins. |
| `containers` | object | Docker and Podman. |
| `errors` | array | Each step that failed. |

## identity

| Field | Type | Meaning |
|---|---|---|
| `hostname` | string | The kernel's host name. |
| `fqdn` | string | `hostname -f`. |
| `machine_id` | string | /etc/machine-id: a stable id across renames. |
| `os_id` | string | os-release's `ID`: `ubuntu`, `debian`, `almalinux`. |
| `os_like` | string | `ID_LIKE`: `debian`, `rhel centos fedora`. |
| `os_family` | string | `debian` (dpkg) or `rhel` (rpm). |
| `os_version` | string | `VERSION_ID`: `24.04`, `12`, `9.5`. |
| `os_codename` | string | `VERSION_CODENAME`: `noble`, `bookworm`. |
| `os_name` | string | `PRETTY_NAME`. |
| `arch` | string | `uname -m`: `x86_64`. |
| `uptime_seconds` | int | Seconds since boot. |
| `agent_version` | string | The agent's version. |
| `agent_root` | bool | Whether the agent ran as root. Without root, the sections marked *root* below are partial. |

## kernel

| Field | Type | Meaning |
|---|---|---|
| `running` | string | The running release, `uname -r`: `6.8.0-45-generic`. |
| `build` | string | The running build, `uname -v`. On Debian it holds the package version (`Debian 6.1.119-1`), on Ubuntu the upload (`#52-Ubuntu`). |
| `installed` | array | The installed kernels, oldest first: `release`, `package`, `version`. From the packages: `linux-image-<release>` (dpkg), `kernel-core` and `kernel` (rpm). |
| `reboot_pending` | bool | Whether the running kernel differs from what is installed. |
| `reboot_reasons` | array of strings | Why: /var/run/reboot-required (with the packages of reboot-required.pkgs), a newer kernel installed, the running release rebuilt (Debian build, Ubuntu upload), or the running kernel removed. |
| `modules_loaded` | array of strings | /proc/modules, sorted. |
| `modules_disabled` | bool | `kernel.modules_disabled`: true when no module can be loaded any more. |
| `modules_blocked` | array | The modprobe.d rules that keep a module from loading: `module`, `how`, `command`, `file`. `how` is `install` (any load runs `command`, such as `/bin/false`: the module never loads through modprobe) or `blacklist` (no load by alias; an explicit `modprobe` still loads it). Read from /etc, /run, /usr/local/lib, /lib and /usr/lib `modprobe.d/*.conf`. |
| `sysctl` | object | Name to value, as /proc/sys gives it: `kernel.unprivileged_userns_clone`, `user.max_user_namespaces`, `kernel.apparmor_restrict_unprivileged_userns`, `kernel.unprivileged_bpf_disabled`, `net.core.bpf_jit_harden`, `kernel.yama.ptrace_scope`, `kernel.kptr_restrict`, `kernel.dmesg_restrict`, `kernel.perf_event_paranoid`, `kernel.kexec_load_disabled`, `fs.suid_dumpable`, and every `fs.protected_*`. A sysctl the kernel lacks is absent. |

## packages

| Field | Type | Meaning |
|---|---|---|
| `manager` | string | `dpkg` or `rpm`. |
| `count` | int | The number of packages. |
| `list` | array | One object per installed package. |
| `list[].name` | string | The binary package. |
| `list[].version` | string | Its full version: dpkg's `[epoch:]upstream-revision`, rpm's `[epoch:]version-release`. |
| `list[].arch` | string | `amd64`, `all`, `x86_64`, `noarch`. |
| `list[].source` | string | The source package (dpkg's `source:Package`, the name of rpm's `SOURCERPM`). OSV's Debian and Ubuntu advisories name source packages. |
| `list[].source_version` | string | The source package's version. |

dpkg lists the packages whose files are on disk (status `ii`, `hi`, and
the half-installed states); `rc` and `un` entries are left out. rpm's
`gpg-pubkey` entries are left out.

## network

| Field | Type | Meaning |
|---|---|---|
| `listening_source` | string | `ss` (`ss -tulpnH`) or `proc` (/proc/net and /proc/\*/fd, where ss is missing). |
| `listening` | array | TCP sockets in LISTEN and bound UDP sockets. |
| `listening[].proto` | string | `tcp` or `udp`. |
| `listening[].address` | string | The local address: `0.0.0.0`, `::`, `*` (every address of both families), or one address. |
| `listening[].port` | int | The local port. |
| `listening[].scope` | string | `any` (every address), `loopback`, or `address` (one address of the machine). |
| `listening[].interface` | string | The device it is bound to (`lo` in `127.0.0.53%lo`). |
| `listening[].processes` | array | `name` and `pid` of each process holding it. *root*: other users' processes are seen by root only. |
| `interfaces` | array | `name`, `state` (`UP`, `DOWN`, `UNKNOWN`), `mac`, and `addresses` (`family` `inet`/`inet6`, `address`, `prefixlen`, `scope` `global`/`link`/`host`). From `ip -j addr`, else `ip -o addr` (no state or mac then). |
| `firewall` | object | The ruleset in summary. *root*. |
| `firewall.source` | string | `nftables` (`nft -j list ruleset`) or `iptables` (`iptables-save` and `ip6tables-save`); null when neither could be read. |
| `firewall.readable` | bool | Whether a ruleset was read. |
| `firewall.reason` | string | Why not, when unreadable: each tool's failure. |
| `firewall.tables` | array of strings | `family table`: `inet filter`. The agent's own bans are left out of the firewall section, as they change with every ban (docs/logs.md): the table `inet vigipat`, the chain `VIGIPAT` with the rules that jump to it, and a `raw` table that held nothing else. |
| `firewall.rule_count` | int | The rules over every chain. |
| `firewall.chains` | array | `family`, `table`, `name`, `hook` (`input`, `forward`, ...; null for a chain reached by jump), `policy` (`accept`, `drop`; null likewise), `rules` (its count). iptables' built-in chains have their name in lower case as hook. |
| `firewall.port_accepts` | array | The rules that accept traffic to destination ports: `family`, `table`, `chain`, `proto`, `ports` (`22`, `80,443`, `6000-6010`), `source` (the source addresses it is limited to), `iface` (the input interface it is limited to). Where the nftables ruleset holds rules made by iptables-nft with extensions (ufw's multiport and comment rules, opaque `xt` statements in nft's JSON), their accepts come from iptables-save, family `ip` or `ip6`. |

## ssh

| Field | Type | Meaning |
|---|---|---|
| `installed` | bool | Whether sshd is on the machine. |
| `config_source` | string | `sshd -T` (the effective configuration, *root*) or `sshd_config` (the files read as sshd reads them outside `Match` blocks, includes expanded; settings left at their default are absent). |
| `config` | object | Setting (lower case) to its values, a list: `port`, `listenaddress`, `passwordauthentication`, `kbdinteractiveauthentication`, `challengeresponseauthentication`, `permitrootlogin`, `pubkeyauthentication`, `permitemptypasswords`, `usepam`, `authenticationmethods`, `allowusers`, `allowgroups`, `denyusers`, `denygroups`, `authorizedkeysfile`, `authorizedkeyscommand`, `x11forwarding`, `allowtcpforwarding`, `gatewayports`, `maxauthtries`. Port and listen address carry one value per line of sshd; the user, group and file lists one value per word. |
| `authorized_keys` | array | Every key of every account's authorized keys files (the `authorizedkeysfile` patterns, each file once). *root*. |
| `authorized_keys[].user` | string | The account. |
| `authorized_keys[].file` | string | The file. |
| `authorized_keys[].type` | string | `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`, ... |
| `authorized_keys[].bits` | int | The key size: the RSA modulus, the curve otherwise. |
| `authorized_keys[].fingerprint` | string | `SHA256:...`, as `ssh-keygen -lf` prints it. The key itself is never in the profile. |
| `authorized_keys[].comment` | string | The comment after the key. |
| `authorized_keys[].options` | array of strings | The options before the key, as written: `from="10.200.0.0/24"`, `no-pty`, `command="..."`. |

## accounts

| Field | Type | Meaning |
|---|---|---|
| `users_source` | string | Where the accounts come from: `getent` (the files and the directory, SSSD or LDAP) or `/etc/passwd` when getent fails. |
| `login_users` | array | The accounts whose shell allows a login (all but nologin, false, sync, shutdown, halt): `name`, `uid`, `home`, `shell`, `password`. |
| `login_users[].password` | string | From /etc/shadow: `set` (a usable password), `locked` (`!` or `*`), `empty` (none needed), `absent` (no shadow line), `unknown` (shadow unreadable, *root*). The hash is never in the profile. |
| `passwords_read` | bool | Whether /etc/shadow was read. |
| `admin_groups` | object | Group (`sudo`, `wheel`, `admin`, `root`, those that exist) to its members, listed or by primary group. |
| `sudoers_readable` | bool | Whether /etc/sudoers was read. *root*. |
| `sudo_rules` | array | Each user specification of /etc/sudoers and its includes (`@includedir`, `#includedir`, `@include`): `who` (users, `%groups`, aliases), `nopasswd`, `commands` (as written, tags removed), `file`. |
| `sudo_user_aliases` | object | `User_Alias` name to its members. |
| `logins_since` | string | The first day of the login period, UTC: 30 days back. |
| `logins` | array | Per user who logged in over the period, from `last` (wtmp): `user`, `count` (sessions), `last` (the latest start, as `last` wrote it), `sources` (addresses; `0.0.0.0` is a local console). |

## containers

| Field | Type | Meaning |
|---|---|---|
| `docker_installed` | bool | Whether the `docker` command is on the machine. |
| `docker_running` | bool | Whether `dockerd` runs. |
| `docker_group` | array of strings | The members of the `docker` group: they control the daemon, which is root. |
| `podman_installed` | bool | Whether `podman` is on the machine. |
| `containerd_running` | bool | Whether `containerd` runs. |
| `rootless_users` | array of strings | The users of /etc/subuid: they may run rootless containers. |
| `running` | array | The running containers (*root* for Docker unless in the docker group; Podman shows the user's own). |
| `running[].engine` | string | `docker` or `podman`. |
| `running[].id` | string | The id, 12 characters. |
| `running[].name` | string | The name. |
| `running[].image` | string | The image. |
| `running[].ports` | array of strings | The published ports, `0.0.0.0:8080->80/tcp`. |
| `running[].status` | string | `Up 2 weeks`. |
| `running[].privileged` | bool | Runs privileged. |
| `running[].network_mode` | string | `host` shares the host's network. |
| `running[].pid_mode` | string | `host` shares the host's processes. |
| `running[].cap_add` | array of strings | The capabilities added. |
| `running[].sensitive_mounts` | array of strings | The bound host paths that hand the host over: `/`, the Docker, Podman or containerd socket, /etc, /root, /run, /var/run, /proc, /sys, /dev, /boot, /home, /var/lib/docker. |

## errors

Each step that failed, in order: `probe`, `step` (the command or the
file), `reason` (`dpkg-query is not installed`, `exit 1: <the command's
first error line>`, `read /etc/shadow: Permission denied (os error 13)
(not root)`, `no such file`, `run /usr/bin/docker: timed out after 60.0
s`). A failed step leaves its fields null or empty
and the collection goes on.
