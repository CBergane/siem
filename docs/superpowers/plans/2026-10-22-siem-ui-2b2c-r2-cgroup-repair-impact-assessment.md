# SIEM UI-2b.2c-R2: Rootless cgroup repair impact assessment

Date: 2026-10-22. Repository: `CBergane/siem`.
Branch: `refactor/siem-modernization`.
Approved baseline HEAD: `4686ea9cad62d4c45cce28920dbce29e1cca047a`.

**Decision:** Local repair is plausible and sufficiently bounded to consider in
an approved maintenance window, but is **not established safe without disruption**.
There are no existing containers to migrate in the inspected rootless store.
There are live user sockets and retained Podman/D-Bus processes that a user-manager
restart can interrupt. Prefer a separate disposable Linux VM/test host for the
visual harness when preserving this development session is the priority.

Assessment only. No repair, package acquisition, installation, bus activation,
container execution, VM creation or Playwright provisioning was performed.
Resource enforcement and Chromium remain **UNVERIFIED**. **STOP for independent review.**

## 1. Preflight, scope and evidence

Mandatory preflight passed before investigation or repository writes:

```text
git branch --show-current
refactor/siem-modernization
git rev-parse HEAD
4686ea9cad62d4c45cce28920dbce29e1cca047a
git status --porcelain=v1 --untracked-files=all
<empty>
```

These first checks ran before reading the RTK instruction; subsequent shell
commands used `rtk`. No baseline exception, reset, clean, restore or stash occurred.
Read completely: the [rootless diagnosis](2026-10-22-siem-ui-2b2c-r-rootless-cgroup-diagnosis.md),
the [visual infrastructure report](2026-10-21-siem-ui-2b2c-visual-baseline-infrastructure.md),
root `AGENTS.md`, `docs/AGENTS.md` and `/home/chris/.codex/RTK.md`.
The documentation agreement describes agent authentication; no agent action or
authentication change follows from reading it. Scope reaches only this report;
no callers, fixtures, application tests, exports or configuration require edits.

Host observations were captured at **14:31–14:33 UTC**. The outer sandbox reports
PID 1 as `codex-linux-san`; its user systemctl query failed with `Operation not
permitted`. Those are sandbox observations, not host health evidence. Authorized
read-only collectors ran outside that sandbox as **UID 1000**, without sudo or
installation privileges. They wrote evidence only under `/tmp`.

Raw command arguments, stdout, stderr and exit codes are in
[host.json](/tmp/siem-ui2b2c-r2-evidence/host.json) and
[followup.json](/tmp/siem-ui2b2c-r2-evidence/followup.json).
The collectors are [collect.py](/tmp/siem-ui2b2c-r2-collect.py) and
[followup.py](/tmp/siem-ui2b2c-r2-followup.py). These temporary files may disappear;
the observations necessary for review are retained below.

No process arguments or environments, application secrets, database contents,
volume contents, application endpoints or remote services were inspected.
Process inspection used only identity, parent/session/terminal and cgroup metadata.
The inventory covers UID 1000 and its local native rootless store; it does not
establish absence of rootful, remote-engine, other-user or other-WSL workloads.

## 2. Relevant diagnosed state remains unchanged

All commands below were read-only; the collector used `rtk proxy` to preserve
unfiltered output. Successful queries exited 0 unless a limitation is specified.

| Executed query / file read | Observation |
| --- | --- |
| `ps -p 1 -o pid=,comm=`; `uname -r`; `/etc/os-release` | Host PID 1 is systemd; WSL2 kernel `6.18.54.1-microsoft-standard-WSL2`; Ubuntu 22.04.5. |
| `systemctl is-system-running`; `systemctl --user is-system-running` | Both `running`. |
| `loginctl show-user chris -p State -p Linger -p RuntimePath -p Sessions`; `loginctl list-sessions --no-pager` | `State=active`, `Linger=no`, `/run/user/1000`, session `1`, terminal `pts/1`. |
| Stat `/run/user/1000/bus` and `/run/user/1000/systemd/private` | Public socket absent; private socket exists, owned by UID/GID 1000. No connection to a new bus was attempted. |
| `systemctl --user show dbus.socket dbus.service -p LoadState -p ActiveState -p SubState -p UnitFileState` | Both `not-found`, `inactive`, `dead`. |
| `systemctl show -p Delegate -p DelegateControllers -p ControlGroup -p MainPID -p KillMode -p TimeoutStopUSec -- user@1000.service` | `Delegate=yes`, `memory pids`, PID 701, `/user.slice/user-1000.slice/user@1000.service`, `KillMode=mixed`, stop timeout **5s**. |
| `systemctl cat -- user@1000.service user-1000.slice user.slice` | Vendor service has `Delegate=pids memory`; only service drop-in is vendor `timeout.conf`. User slice has vendor `TasksMax=33%`. |
| `/usr/bin/podman --version`; `/usr/bin/podman --remote=false info --format '{{json .Host}}'` | Podman 3.4.4, rootless/local, cgroup v2, cgroupfs, controllers `memory,pids`, crun 0.17, seccomp enabled. Same warning/fallback from systemd as the diagnosis. |
| `/proc/self/cgroup`; selected UID-1000 `/proc/PID/cgroup` | Collector/Codex remain in `/non-systemd`; user manager remains in its delegated `init.scope`. |

The first targeted Podman info template used an unsupported Go field and exited
125; the corrected JSON-Host query above succeeded. Four initial systemctl `show`
queries placed properties after `--`, so systemctl interpreted property names as
unit names. They were read-only and started nothing. The corrected queries put
all `-p` options **before** `--`; use their results in `followup.json`. No conclusions
depend on the malformed output. Earlier memory/PID observations still lack a
mapping to the historical container's real host leaf; this assessment does not
retroactively establish non-enforcement or a runtime defect.

## 3. Active workload and lifecycle inventory

Executed: `systemctl --user list-units --all --no-pager --plain`,
`list-unit-files --no-pager`, `list-sockets --all --no-pager`, and
`list-timers --all --no-pager` (each with `--user`).

**No loaded user service was active/running at the snapshot.** Loaded inactive
services were `dirmngr`, `gpg-agent`, `pk-debconf-helper`, `podman`,
`snapd.session-agent` and `wslg-session`. This does not imply an empty service
cgroup: two retained processes exist under `podman.service`.

| Live user socket | Associated service / effect of restart |
| --- | --- |
| `dirmngr.socket` | Certificate/key infrastructure; listener interruption. |
| `gpg-agent.socket` | GPG agent activation; listener interruption. |
| `gpg-agent-browser.socket` | Browser-facing GPG activation; listener interruption. |
| `gpg-agent-extra.socket` | Restricted GPG activation; listener interruption. |
| `gpg-agent-ssh.socket` | SSH-agent emulation; listener interruption. |
| `pk-debconf-helper.socket` | Package/debconf helper activation; listener interruption. |
| `podman.socket` | `/run/user/1000/podman/podman.sock`; API clients can disconnect. |
| `snapd.session-agent.socket` | Snap session integration; listener interruption. |

There are **0 loaded timers**, including inactive timers. On disk,
`systemd-tmpfiles-clean.timer` exists but is disabled. Unit-file inventory has
41 entries. In addition to the loaded services above it includes inactive/static
AT-SPI D-Bus, dconf, GLib PAC runner, SSH agent, systemd exit/tmpfiles services,
enabled `session-migration.service`, generated Snap autostart and WSLg units.
The five GPG/dirmngr sockets, debconf socket and Podman socket are enabled;
Snap's session socket is disabled on disk despite currently listening.
`podman.service` is enabled but currently inactive. A restart/relogin may therefore
produce a different active set; blindly restarting every observed unit is wrong.
No socket was connected to test its service.

| Process snapshot | Host cgroup / significance |
| --- | --- |
| PID 701 `systemd`, 702 `(sd-pam)` | `.../user@1000.service/init.scope`; directly involved in a manager restart. |
| PID 842 `podman pause`, 1515 `dbus-daemon` | `.../user@1000.service/app.slice/podman.service`; retained live infrastructure. Service reports `MainPID=0`, inactive, `KillMode=process`, explaining why service state alone is insufficient. Exact daemon clients and pause namespace consumers were not queried. |
| PID 782 `bash`, `pts/1` | `.../user-1000.slice/session-1.scope`; sibling of the manager, not within its subtree. |
| Codex PIDs 1986, 2089, 42414; helper 2336; terminal-side PID 42407 `MainThread`, `pts/0`; bash 650 | `/non-systemd`; outside the manager's direct kill subtree. Parent/session metadata establish placement, not immunity from dependencies or terminal loss. |
| Nineteen additional `dbus-daemon` processes | `/non-systemd`; their client relationships are unknown. Existing per-session buses need not disappear just because the public user socket is missing. |

No UID-1000 Django/Celery/Redis/PostgreSQL/browser process was identified by
process name in this snapshot. Names alone cannot classify arbitrary development
processes or prove that an IDE/terminal has no indirect dependency on user sockets.
No important application service was identified inside the manager subtree;
the identified live dependencies are the socket infrastructure and retained
Podman/D-Bus processes. Preserve work in all Codex/terminal sessions before maintenance.

Rootless store queries:

```text
/usr/bin/podman --remote=false ps --all --no-trunc --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}'
<empty>
/usr/bin/podman --remote=false ps --all --no-trunc --quiet
<empty>
/usr/bin/podman --remote=false pod ps --no-trunc
POD ID      NAME        STATUS      CREATED     INFRA ID    # OF CONTAINERS
/usr/bin/podman --remote=false volume ls
<empty>
```

Thus **0 running containers, 0 stopped containers, 0 pods, 0 named volumes** in
this store at this time. No existing container's creation manager can be queried:
there are no container IDs. Existing images are cached artifacts, not live
workloads. The previously inventoried Python image ID
`632276396f33eb1b2936f698860a9abe0f10a4826c9699a883f305aefb4e464e`
still resolves locally via `image inspect --format '{{.Id}}'`; it was not run.
No fresh broad image discovery was needed.

Restoring a bus can change automatic manager selection for subsequent Podman
commands. The installed Podman manual warns of incompatibility when commands
target containers created with another manager. Current container migration
exposure is zero in this store, but must be rechecked immediately before any
repair. Future systemd-managed container scopes would reside under the user
manager and can be killed by its restart/last-session logout. Existing storage
is not scheduled for migration, deletion or recreation. A killed pause process
can leave transient namespace/runtime state requiring investigation; no automatic
`system migrate`, reset, prune or recreation is proposed.

## 4. Local APT analysis and simulation

Read existing local metadata only, with both APT binary-cache paths disabled:

```bash
rtk proxy apt-cache -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= policy dbus-user-session
rtk proxy apt-cache -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= show dbus-user-session
rtk proxy dpkg-query -W '-f=${binary:Package}\t${db:Status-Status}\t${Version}\n' dbus dbus-user-session libpam-systemd systemd dbus-x11
rtk proxy apt-get -s --no-install-recommends -o Debug::NoLocking=1 -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= install dbus-user-session=1.12.20-2ubuntu4.1
```

The final simulation exited **0**, as unprivileged UID 1000. `-s` performs no
download, install, maintainer scripts or package-database writes; no index refresh
or network command occurred. Locking was explicitly disabled. Relevant output:

```text
The following NEW packages will be installed:
  dbus-user-session
0 upgraded, 1 newly installed, 0 to remove and 50 not upgraded.
Inst dbus-user-session (1.12.20-2ubuntu4.1 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
Conf dbus-user-session (1.12.20-2ubuntu4.1 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])
```

APT mentions unused `htop`, `libnl-3-200`, `libnl-genl-3-200`; **none is removed**.
Ignore its autoremove/update/fix-missing suggestions. No unrelated upgrade is
required by this resolver result; the 50 upgrades remain untouched.

| Package / requirement | Verified local result |
| --- | --- |
| `dbus-user-session` | Not installed; candidate and exact pin `1.12.20-2ubuntu4.1` exist in local indexes. |
| `dbus` / `dbus-x11` | Both installed at `1.12.20-2ubuntu4.1`. The simulation retains dbus-x11. |
| `systemd` / `libpam-systemd:amd64` | Both installed at `249.11-0ubuntu3.23`; satisfy dependencies. |
| Dependencies | `dbus (>= 1.12.20-2ubuntu4.1), libpam-systemd, systemd`. |
| Recommends | `systemd-sysv`; not newly installed with `--no-install-recommends`. |
| Breaks | Only old dbus-x11/policykit-1/udisks2 versions; no replacement/removal proposed here. |
| Artifact metadata | amd64, 9,442 bytes, installed size 130 KiB; SHA-256 `fcd6b45ba6577f4ffb395a08fc73aedc0e530f8d72d7b24575e44e4b7fd55d3b`. |

An initial simulation additionally used `--no-download`; it exited **100** with
`Unable to fetch some archives`. No `dbus-user-session*.deb` exists in
`/var/cache/apt/archives`. The follow-up simulation above omitted that extra cache
availability restriction; `-s` still prevents acquisition. Distinguish **dependency
resolution succeeds** from **an offline install is possible now**: it is not.
The exact pin is indexed locally, not present as an installable local archive.
Remote availability, archive authentication against current signed indexes,
payload and maintainer scripts were not verified. They require a separate
approved acquisition/audit step before installation can be approved concretely.

The package description explicitly selects one shared per-user D-Bus session
across parallel logins. That changes service discovery/activation and session
lifetime semantics; it is more than creating a missing socket. Existing
session-local daemons and already running clients may retain their old buses.
Installation may install/enable user bus units and run integration/triggers;
simulation does not prove whether scripts reload or start anything. Do not claim
that installing first and scheduling activation later is guaranteed safe.

## 5. Actual CPU delegation boundary

Read `/sys/fs/cgroup` and the five relevant descendants, without writes or
permission changes. Each row records actual kernel files, not Podman settings.
Mountinfo shows cgroup2 mounted at `/sys/fs/cgroup`, mount root `/`, `nsdelegate`.
This is the WSL-visible host hierarchy; external namespace ancestors are not proved.

| Cgroup relative to `/sys/fs/cgroup` | `cgroup.controllers` | `cgroup.subtree_control` | `cpu.max` | `memory.max` / `pids.max` |
| --- | --- | --- | --- | --- |
| `/` | `cpuset cpu io memory hugetlb pids rdma` | `memory pids` | `max 100000` | `max` / `max` |
| `/non-systemd` | `memory pids` | empty | absent | `max` / `max` |
| `/user.slice` | `memory pids` | `memory pids` | absent | `max` / `max` |
| `/user.slice/user-1000.slice` | `memory pids` | `memory pids` | absent | `max` / `84331` |
| `.../user@1000.service` | `memory pids` | `memory pids` | absent | `max` / `max` |
| `.../user@1000.service/init.scope` | `memory pids` | empty | absent | `max` / `max` |

Root and ancestor slices are root-owned and not writable by the caller.
`user@1000.service` and its `init.scope` are owned/writable by UID 1000.
All sampled `cgroup.type` values are `domain`. Root effective cpuset is `0-31`;
cpuset interfaces are absent lower down because that controller is not enabled.
No access test attempted a write.

**CPU first stops at root-to-child propagation:** root does not include `cpu`
in `cgroup.subtree_control`. It is already unavailable in `user.slice`, before
reaching `user-1000.slice` or `user@1000.service`. Adding a child declaration
without actual ancestor propagation cannot provide `cpu.max` at a container leaf.

Corrected systemd property reads for `-.slice`, `user.slice`, `user-1000.slice`
and `user@1000.service` all show `CPUAccounting=yes`, unlimited CPU quota, and
empty `DisableControllers`. There is **no observed ancestor unit prohibition**.
Accounting is not quota delegation; on cgroup v2 CPU usage accounting can exist
without the bandwidth controller enabled. Systemd's `DelegateControllers=memory
pids` agrees with actual user-subtree availability. Its accounting flags do not
prove CPU propagation and must not be accepted as enforcement evidence.

Necessary changes: make the public bus usable for systemd-managed rootless Podman;
request CPU along with memory/PIDs at the delegated user service; have systemd
actually enable CPU through root, user.slice, user-1000.slice and the delegated
subtree leading to the new scope. The user manager must keep its processes in
`init.scope` while managing sibling child cgroups, respecting the no-internal-
process rule. Never write controller files or move processes manually.

The installed systemd resource-control manual describes a controller-list
`Delegate=` as enabling those controllers for a service. Therefore a **single
instance service drop-in is the minimal proposed configuration change**, letting
systemd arrange its owned ancestors. It is not proven sufficient on this live
WSL/systemd combination. No additional ancestor configuration edit is currently
justified: `CPUAccounting=yes` already exists and `DisableControllers` is empty.
Ancestor **kernel state** must change; an ancestor **unit-file edit** is not yet
shown necessary. If a reload/approved session restart does not propagate CPU,
stop for a new diagnosis of the systemd/WSL boundary. Do not add speculative
slice overrides, `Delegate=` to slices, or direct cgroup writes.

The current caller in root-owned `/non-systemd` cannot manage a cgroupfs child
there. A working systemd manager/bus can instead create the new container scope
under its owned user subtree; do not assume the caller's own placement proves
the resulting container placement. Acceptance requires the payload's host PID
and real constrained leaf, with readable controller files and ancestors.

Local primary references used: installed
`/usr/share/man/man7/cgroups.7.gz`, `cgroup_namespaces(7)`,
`/usr/share/man/man5/systemd.resource-control.5.gz`, `systemd.kill(5)`,
`logind.conf(5)`, `/usr/share/man/man1/podman.1.gz`, `podman-run(1)` and
`/usr/share/doc/podman/rootless.md.gz`. No online documentation was requested.

## 6. Session/restart risk comparison

| Proposed operation | Impact and limit of evidence |
| --- | --- |
| Install pinned dbus-user-session | Only one package in simulation; nevertheless changes user-session integration. Unknown maintainer-script/trigger behavior is a pre-install gate. May affect WSLg/Snap, per-login buses and clients. No system dbus upgrade/restart is needed by the resolver. |
| Activate public user bus | New socket/daemon and shared per-user discovery; clients may stay on existing session buses. New Podman invocations may automatically choose systemd. Activating the socket can allow later client-triggered services. |
| Change service delegation | Increases rootless access to CPU controller within this user's subtree. Propagating CPU also changes ancestor controller state and can affect hierarchical scheduling/accounting of siblings, even without setting new sibling quotas. No storage change is inherent. |
| System `daemon-reload` | Rereads unit configuration/generators; does not itself request a service restart. Resource-controller state can be reconciled, so treat it as a host mutation. Do not assume either full live application or zero runtime effect. |
| User `daemon-reload` | Makes newly installed user units visible; can rerun generators and reconcile dependencies. Does not itself guarantee the public socket is listening. |
| Restart `user@1000.service` | Stops/recreates the manager and its unit infrastructure. `KillMode=mixed` allows final killing throughout its cgroup; vendor 5s timeout increases abrupt-termination risk. Retained pause/D-Bus processes are exposed even though podman.service is inactive. User sockets and future systemd container scopes are exposed. |
| Last logout and login | `Linger=no`; default `UserStopDelaySec=10s` applies (cat-config has only an unrelated vendor inhibit-delay override). Ending all logins can terminate the user manager. A quick logout/login or opening another WSL terminal need not replace it. `KillUserProcesses` default is no, but user-manager teardown and runtime-directory/session effects remain. |
| Automatic Podman manager change | New CLI/API activity may create systemd scopes. Old cgroupfs containers could become hard to manage; none currently exist. Reinventory at maintenance time, including socket clients. No global containers.conf edit is proposed. |

A targeted, operator-controlled manager restart has a smaller direct kill scope
than shutting down WSL. Current Codex processes in `/non-systemd` and the `pts/1`
shell in `session-1.scope` are outside that scope, so direct cgroup killing does
not predict their termination. It also **does not guarantee continuity**: bus,
agent, socket, WSLg or terminal dependencies can break. Do not run the maintenance
from the only session that must survive it. Save work and arrange a separate
administrator recovery channel outside this user's manager and terminal.

A complete Windows-side WSL shutdown terminates all running distributions and
the shared WSL VM; all Linux Codex sessions, terminals, containers and development
services are interrupted. It provides a fresh boot but has a much larger blast
radius and may expose unrelated startup problems. A distribution termination is
also disruptive to that entire distribution. Neither is a fallback step here.
No WSL boot/linger/logind configuration change is needed by the verified findings.
Rootful/other-distribution services were not inventoried, so their WSL-shutdown
impact cannot be certified. Restarting systemd's system manager is not proposed.

## 7. Separately approvable local maintenance proposal

**Every mutating operation in sections 7–9 is NOT AUTHORIZED – DO NOT EXECUTE.**
Read-only verification commands are identified as such. Administrator commands
below mean a separately arranged privileged maintenance console, not this Codex
session; no command was executed as administrator. Approvals must name package
acquisition/audit, installation including its reviewed script effects, the exact
drop-in, reloads, bus activation and any conditional manager restart separately
from the later resource probe. No blanket repair approval is inferred.

### Preconditions and preservation

1. Select local repair explicitly after reviewing the VM alternative. Save all
   development work and this report/patch outside volatile sessions. Reserve a
   maintenance window accepting user-socket loss and possible session reconnection;
   budget at least 30 minutes plus recovery time, not an uptime guarantee.
2. Recheck branch/HEAD and workload inventory. Abort on any newly running/stopped
   container, pod, important manager-dependent process, active package transaction,
   changed delegation/configuration, or unidentified socket client that must survive.
   Do not stop such workloads under this plan; obtain owner-approved handling.
3. Obtain the exact pinned amd64 archive through a separately approved acquisition
   path. Verify its hash against authenticated package metadata and the recorded
   SHA-256 above. Offline inspect `dpkg-deb --info`, `--contents` and extracted
   control scripts/triggers; review relevant APT hooks. Extraction writes only a
   new audit directory and is **NOT AUTHORIZED – DO NOT EXECUTE** here. No script
   execution during audit. If scripts activate/restart anything outside the
   explicitly approved maintenance scope, stop for revised approval.
4. Repeat the offline simulation; require exactly one install, zero removal and
   zero upgrade. This report does not authorize index refresh, new dependencies
   or downloads. For an install without downloads, the approved archive must
   already have been placed into APT's cache by the approved acquisition step.
5. Preserve current selected unit/drop-ins, package versions/mark state, unit
   enablement/active-state lists and the empty-container inventory. Capture any
   subsequently discovered local override before editing. Do not copy environments,
   homes, credentials, application databases or mounted data. These are config
   receipts, not a Podman data backup. If valuable container data appears, stop
   and review an appropriate backup; do not inspect/export it here.

Proposed configuration backup location is currently absent, as is the proposed
new drop-in. Recheck absence and absence of symlinks before use. Example exact
backup operations for the currently observed files, as administrator:

```bash
# NOT AUTHORIZED – DO NOT EXECUTE: create protected maintenance receipts.
rtk mkdir -m 700 /var/tmp/siem-ui2b2c-r2-maintenance
# NOT AUTHORIZED – DO NOT EXECUTE: preserve the current vendor service and timeout.
rtk cp -a /lib/systemd/system/user@.service /usr/lib/systemd/system/user@.service.d/timeout.conf /var/tmp/siem-ui2b2c-r2-maintenance/
# NOT AUTHORIZED – DO NOT EXECUTE: preserve the current ancestor slice policy.
rtk cp -a /lib/systemd/system/user.slice /usr/lib/systemd/system/user-.slice.d/10-defaults.conf /var/tmp/siem-ui2b2c-r2-maintenance/
```

Verify copies byte-for-byte, retain hashes plus read-only `systemctl cat/show`
and `dpkg-query` receipts there. Creating receipt files is also **NOT AUTHORIZED –
DO NOT EXECUTE** in this phase. Keep the recorded prior absence of the instance
drop-in. Do not edit vendor files or pre-existing drop-ins.

### Ordered changes and verification gates

1. **Install only the approved pinned package**, as administrator, after the
   archive/script gates. Read-only dry-run again immediately beforehand. Proposed
   real transaction uses cached archives, prohibits removals and all upgrades:

   ```bash
   # NOT AUTHORIZED – DO NOT EXECUTE: administrator; reviewed cached archive required.
   rtk apt-get --no-download --no-remove --no-upgrade --no-install-recommends install dbus-user-session=1.12.20-2ubuntu4.1
   ```

   Verify with `dpkg-query -W` that only this package became installed at the
   exact pin and dbus/dbus-x11/systemd/libpam-systemd versions are unchanged.
   Use `dpkg-query -L dbus-user-session` to compare the actual payload with the
   reviewed archive; exact package-owned paths are gated on that audit. Intended
   new unit identities are **user `dbus.socket` and `dbus.service`**, not system
   `dbus.service`. Query their state without connecting to activate them. If the
   package transaction, script effects or unit changes differ, stop.

2. **Make the public bus available**, as chris, only within the approved window:

   ```bash
   # NOT AUTHORIZED – DO NOT EXECUTE: chris; recognize the installed user units.
   rtk systemctl --user daemon-reload
   # NOT AUTHORIZED – DO NOT EXECUTE: chris; activate the public user socket if inactive.
   rtk systemctl --user start dbus.socket
   ```

   First verify `systemctl --user show dbus.socket dbus.service` selected states
   and stat `/run/user/1000/bus`. A separately approved `busctl --user status`
   connection can start the bus daemon and therefore belongs to this activation
   step, **NOT AUTHORIZED – DO NOT EXECUTE**, not a read-only pre-install test.
   Then read native Podman Host metadata. Require systemd selected without the
   fallback warning; do not run a container yet. Stop on failure or unexpected
   service activation. Do not enable lingering or alter global Podman defaults.

3. **Add one instance-specific delegation file**, as administrator:
   `/etc/systemd/system/user@1000.service.d/90-rootless-cpu.conf`.
   Do not replace the template for all users. Proposed content:

   ```ini
   # NOT AUTHORIZED – DO NOT EXECUTE: proposed file content only.
   [Service]
   Delegate=
   Delegate=cpu memory pids
   ```

   Creating the directory and writing this file are each **NOT AUTHORIZED – DO
   NOT EXECUTE**. Use an exclusive creation method after verifying that neither
   path is an unexpected symlink; stop if the file already exists. Record the
   created bytes/hash and original directory existence in the maintenance receipt.
   No ancestor file is currently proposed for modification. No ownership/cgroup
   write or quota change to another unit is proposed.

4. **Reload system configuration**, as administrator:

   ```bash
   # NOT AUTHORIZED – DO NOT EXECUTE: administrator; reconcile approved unit configuration.
   rtk systemctl daemon-reload
   ```

   Read-only verification: inspect `systemctl cat user@1000.service` and selected
   `systemctl show` properties (put properties before `--`), and repeat the exact
   hierarchy reads in section 5. Require effective `DelegateControllers` to include
   `cpu memory pids`; CPU must be available and enabled for the next child at
   every ancestor, including visible root, through the delegated manager.
   Check ownership/access of the delegated boundary, unit states and sockets.
   If all state has reconciled, do not restart merely out of habit. Metadata
   success only opens the separate resource-probe gate; it is not acceptance.

5. **Conditional user-manager restart**, only if the approved live reload did not
   apply delegation and the separately approved restart conditions still hold:

   ```bash
   # NOT AUTHORIZED – DO NOT EXECUTE: administrator; disruptive conditional step.
   rtk systemctl restart user@1000.service
   ```

   Verify old/new MainPID, user-manager health, every required socket/service,
   public bus, unchanged login/linger policy, Podman metadata and actual controller
   chain. Do not start unrelated services to imitate the snapshot. Expect loss of
   the pause process/retained daemon; if Podman has stale runtime/namespace errors,
   stop for a specific proposal. No `system migrate` or storage cleanup follows.
   If CPU is still absent at any ancestor, stop: do not try WSL shutdown, slice
   overrides or additional runtime changes. A fully coordinated logout of all
   logins followed by a fresh login is an alternative disruptive activation route,
   not an extra step; approve it instead of, not in addition to, this restart.

6. Recheck containers/pods and preservation receipts without application access.
   Request **separate resource-probe approval** for section 9. Only its passing
   evidence may reopen an independently reviewed provisioning gate. No image
   pull, harness, browser or application service starts as part of this maintenance.

Stop at the first failed gate. Do not proceed while relying on a future rollback
to make an unreviewed change safe. Configuration and package changes need not be
bundled: a reviewer may approve only archive acquisition/audit first.

## 8. Proposed rollback and limits

Rollback is itself maintenance, with the same session-loss and administrator
requirements. No rollback command is authorized now. Record which steps actually
ran; undo only this maintenance's changes, in reverse dependency order.

1. If the probe later creates a disposable container, finish/stop and remove
   only its recorded ID under that probe's approval before reducing delegation.
   If other workloads now exist, stop rollback for owner review. Never prune.
2. If the new delegation file exists with the recorded maintenance hash, remove
   only that file. If changed by someone else, stop; do not overwrite their work.

   ```bash
   # NOT AUTHORIZED – DO NOT EXECUTE: administrator; only after identity/hash check.
   rtk rm -- /etc/systemd/system/user@1000.service.d/90-rootless-cpu.conf
   # NOT AUTHORIZED – DO NOT EXECUTE: administrator; reconcile restored policy.
   rtk systemctl daemon-reload
   ```

   Leave the directory if it existed before or contains anything else. If needed,
   use the same explicitly approved manager restart/relogin route to restore the
   old effective `DelegateControllers=memory pids`; any restart is **NOT AUTHORIZED –
   DO NOT EXECUTE** here. Check actual hierarchy afterwards. Systemd may leave CPU
   enabled due to other consumers; do not force-remove controllers. Restoring
   a configuration does not guarantee byte-identical live kernel state.
3. Reassess whether to retain the now working bus or roll it back; do not remove
   a package already adopted by another client without review. Read-only simulate
   `apt-get -s remove dbus-user-session` with no-cache/no-locking options. Require
   only that package removed and dbus/dbus-x11/systemd/libpam-systemd retained.
   Review the cached archive's removal scripts and current bus consumers first.
   If package removal is explicitly approved, quiesce the new user bus as chris
   and remove only the added package as administrator:

   ```bash
   # NOT AUTHORIZED – DO NOT EXECUTE: chris; disconnects new bus clients.
   rtk systemctl --user stop dbus.socket dbus.service
   # NOT AUTHORIZED – DO NOT EXECUTE: administrator; after reviewed removal simulation.
   rtk apt-get --no-download remove dbus-user-session
   # NOT AUTHORIZED – DO NOT EXECUTE: chris; reread restored user unit set.
   rtk systemctl --user daemon-reload
   ```

   Reject transaction expansion at the prompt; no auto-confirm, autoremove, purge,
   dbus-x11 substitution, downgrade or rollback of unrelated security updates.
   Restore only package-created enablement changes identified by the before/after
   receipts, using a separately reviewed exact action if scripts leave anything
   behind. User `dbus.socket/service` should return to not-found and the public
   socket should disappear after clients/daemon exit. Do not kill unknown D-Bus
   processes or delete runtime paths manually. A further coordinated session
   cycle may be necessary and must be approved as disruptive.
4. Verify versions/configuration, unit enablement/state, expected Podman fallback,
   image IDs and container/pod inventory against receipts. Investigate discrepancies
   without starting applications or opening stored data. Preserve all receipts.

Rollback cannot restore lost in-memory service/terminal state, resurrect killed
pause/agent processes with their old sessions, undo elapsed downtime or prove
absence of data loss after abrupt application termination. Disk storage is not
intentionally modified by the repair, but that does not make session teardown
transactional. No storage reset/migration, snapshot reversion or data restoration
is authorized or required by this empty-container inventory.

## 9. Independent post-repair resource probe design — NOT EXECUTED

Approve this separately from maintenance. Use the already available immutable
local image `632276396f33eb1b2936f698860a9abe0f10a4826c9699a883f305aefb4e464e`.
Its previously observed Python 3.11 is sufficient for a standard-library probe;
it is not the planned Playwright runtime. Reconfirm its ID locally first and
abort if missing. No pull or substitute image. Reserve up to 2 GiB memory and
256 tasks for the bounded enforcement tests, plus runtime/host observer overhead.

The future runner must be reviewed before execution. The launch contract is:

```text
NOT AUTHORIZED – DO NOT EXECUTE: proposed new disposable container operation.
rtk /usr/bin/podman --remote=false --cgroup-manager=systemd run
  --interactive --pull=never --network=none --cgroups=enabled --cgroupns=private
  --read-only --image-volume=ignore --no-healthcheck --cap-drop=all
  --userns=keep-id --user=1000:1000 --security-opt=no-new-privileges
  --memory=2147483648 --pids-limit=256 --cpu-period=100000 --cpu-quota=200000
  --tmpfs=/tmp:rw,nosuid,nodev,size=64m
  --entrypoint=/usr/bin/env
  632276396f33eb1b2936f698860a9abe0f10a4826c9699a883f305aefb4e464e
  -i PATH=/usr/local/bin:/usr/bin:/bin PYTHONDONTWRITEBYTECODE=1
  python3 -I -u -c <separately-reviewed-standard-library-probe-program>
```

This is a command contract, not an executable runner or acceptance result. The
program/observer must implement the following protocol; no script is added here.
The quota/period ratio is exactly two CPUs, not a cpuset request. Network `none`
creates a private network namespace without external connectivity. No host ports,
host namespaces, host-data bind mounts, engine sockets, credentials, application
entry point or volumes are permitted. OCI virtual filesystems and Podman's
generated runtime files are not mounts of project/home/database data. Compare
actual mounts/namespaces with the launch contract; fail on any extra host-data
mount or injected secret. No application environment is read or printed.

1. Start in the foreground under a host observer that retains the exact new
   container ID. Payload prints synthetic readiness metadata (UID/GID, selected
   status restrictions, cgroup path, cgroup2 mountinfo, namespace inode identities)
   and blocks on stdin for at most 60 seconds. EOF/timeout exits nonzero. No stress
   or application code runs before a host-side validation acknowledgement.
2. Get the **payload host PID** using filtered `container inspect` `.State.Pid`,
   not conmon, the pause PID, namespace PID 1 or the CLI PID. Check container ID,
   process start time before/after and `/proc/PID/cgroup` from the host observer.
   Resolve that path using the observer's cgroup2 mount root/mountpoint, reject
   traversal and require membership in the expected delegated user subtree.
   Confirm the live host PID in the corresponding `cgroup.procs`. Do not assume
   a scope naming pattern; a scope and nested payload leaf can be distinct.
3. Compare host and payload cgroup/network namespace identities and cgroup2
   mountinfo. A payload `0::/` can mean its private namespace root at the constrained
   host leaf. Record both views and their mapping. Do not substitute the payload's
   visible `/sys/fs/cgroup` root or Podman's configured limits for host kernel files.
   If `/proc` access or namespace mapping is denied, fail; no privileged container
   or namespace/permission bypass. Any required privileged read-only host verifier
   needs its own approval, while container execution stays non-root/restricted.
4. Read the real payload leaf **and every ancestor** through the authoritative
   host-visible root. Require leaf `memory.max=2147483648`, `pids.max=256` and
   `cpu.max=200000 100000` (or, if the runtime normalizes it, an exactly equivalent
   finite quota/period ratio 2 with that normalization documented). Record each
   ancestor's limits/controller availability and the effective cpuset/affinity.
   In a nested payload layout require the requested caps on the actual payload
   leaf; recording a constrained scope alone is insufficient for this gate.
   Require CPU propagation to every relevant child boundary. Missing/unreadable
   controller files or a different leaf cap fail, even when inspect metadata matches.
5. Calculate inherited ceilings: minimum finite memory/PID maxima over the full
   chain and each ancestor CPU quota/period plus effective CPU availability.
   Report tighter ancestors, PID headroom including sibling usage, and shared
   contention. A parent `max` does not erase the leaf cap; a leaf `max` does not
   erase a parent cap. Accept exactly the requested ceilings only with no tighter
   inherited cap or CPU affinity below two CPUs. They are ceilings, not reserved
   capacity. Different CPU periods/burst settings and shared siblings can reduce
   available throughput. Recheck limits and PID identity during/following tests.
   If the observer cannot establish the authoritative hierarchy or rule out
   hidden tighter namespace ancestors, effective limits remain UNVERIFIED and
   acceptance fails; the WSL-visible mount root alone is not proof.
6. In the payload require all real/effective/saved UIDs nonzero, expected GIDs,
   `NoNewPrivs: 1`, `Seccomp: 2`, and zero inheritable/permitted/effective/bounding/
   ambient capability sets. Record host UID mapping as well. Confirm the default
   seccomp profile is retained, private net/cgroup namespaces, root filesystem
   read-only and no unexpected mounts; no unconfined or added-capability fallback.
7. Only after steps 2–6 pass, send the one-time acknowledgement to permit bounded
   behavioral checks **inside the already validated cgroup**. A separately reviewed
   program must retain a supervisor, timeouts and cleanup, and check every worker
   remains in that leaf. For CPU, run four busy workers for a bounded interval
   (e.g. 5 seconds), sample host `cpu.stat` before/after, require throttle counters
   to increase and usage to stay within the two-CPU allowance plus a documented
   scheduling/period tolerance. Low usage without throttling is inconclusive.
   For PIDs, hold short-lived children up to the limit, require fork to fail with
   EAGAIN and host `pids.events` max events to increase, then reap all children.
   Require sufficient ancestor PID headroom so an ancestor is not the source.
   For memory, use a disposable child touching anonymous pages beyond 2 GiB,
   with a bounded attempted allocation (2 GiB + 64 MiB) and timeout; correlate
   its allocation failure/OOM kill with **this leaf's** `memory.events`/local
   events and observed memory usage. Account for swap (`memory.swap.max`) and
   overcommit; allocator failure without the kernel evidence is inconclusive.
   Never start these checks if the host-file gates fail. These tests can consume
   the stated budget and kill the allocating child; the probe approval must
   explicitly accept that bounded cost. Do not stress the shared host first to
   discover whether limits exist.
8. Preserve command, image ID, host PID/starttime, both namespace views, ancestor
   tables, restrictions, event/counter samples and exit statuses outside served
   directories. Any inconclusive/missing result is FAIL/UNVERIFIED, never PASS.
   Successful engine metadata alone cannot satisfy any resource acceptance gate.
   Cleanup only the recorded disposable container under that separate approval;
   stopping/removing it are **NOT AUTHORIZED – DO NOT EXECUTE** in this assessment.
   No image/volume removal or generic cleanup. Chromium and Django still require
   their own reviewed execution gates even if this resource probe passes.

## 10. Existing WSL repair versus separate VM/test host

| Criterion | A: Existing WSL2 repair | B: Separate disposable Linux VM/test host |
| --- | --- | --- |
| Isolation | Changes a shared development user's bus and controller ancestry; tests can be container-isolated afterward. | Separates test lifecycle, bus, engine/storage and cgroups from current development sessions; hypervisor/host resource contention still exists. |
| Live-workload risk | No existing containers here, but eight user sockets, pause/D-Bus processes and active Codex/terminals; restart risk remains. | No interruption to these user services if a separate host is chosen; requires separately verified VM identity and no valuable workloads there. |
| Host changes | One package, one instance drop-in, configuration reloads, bus activation and possibly a disruptive session cycle. | No repair to this WSL environment; VM provisioning/account/delegation setup is separate work requiring explicit approval. |
| Complexity | Small apparent edit; systemd propagation, session integration and old-runtime behavior remain acceptance gates. | More initial setup/source transfer; simpler independent lifecycle once a prepared cgroup-v2 test account is validated. |
| Reproducibility | Host state and simultaneous development activity can drift. | Record OS/runtime/image identities and reset a disposable baseline independently. Neither option guarantees browser parity without pinned fonts/runtime. |
| Storage/resources | Reuses local image store; package itself is tiny; harness budget still applies. | Extra OS disk/memory, duplicated image/package cache, at least prior 12 GiB provisioning budget plus OS and evidence. VM sizing must leave room beyond the 2 GiB probe and later 4 GiB browser container. These are estimates, not allocations. |
| Maintenance/rollback | Package/drop-in rollback cannot restore sessions or runtime state. | Stop/discard the dedicated environment after preserving evidence; no shared user-session rollback. Snapshot/artifact lifetime must be planned; VM deletion is not authorized here. |
| Django/Chromium suitability | Feasible only after real leaf/behavioral gates and sandbox compatibility pass; current Podman/crun versions remain unverified for that workload. | Prefer a prepared Linux host with demonstrated cpu/memory/pids delegation; same pinned source/image/packages, private networking, synthetic fixtures, limits and enabled Chromium sandbox remain mandatory. |

**Recommend B for this visual regression effort**, subject to choosing a concrete
available location and reviewing provisioning/costs. No prepared VM was discovered
or created here and none is assumed to exist. The absence of containers reduces
A's storage/migration exposure substantially; it does not justify risking current
sessions merely to provision a test harness. A remains reasonable if the owner
accepts the documented maintenance effects and wants this host repaired generally.

Minimal independently approvable next step: review this report/patch, then
identify a specific disposable Linux test host and approve **read-only cgroup/
runtime/isolation preflight there** with a concrete resource/storage plan. This
does not authorize creating a VM or transferring project data. If A is selected
instead, approve only pinned package acquisition plus offline payload/script
audit first; installation/restart and the resource probe remain separate gates.

## 11. Uncertainties, change list and review patch

Unresolved: exact package payload/script/trigger effects and remote availability;
clients of existing session buses/Podman socket and retained namespace holders;
workloads outside UID 1000/local rootless storage; whether a live reload suffices;
whether this WSL/systemd combination propagates CPU from root on the proposed
request; any hidden outer hierarchy restrictions; old-runtime behavior after
session teardown; actual quota enforcement; and Chromium sandbox/harness success.
No unsupported WSL defect or historical memory/PID conclusion is inferred.

What changed: exactly one new, untracked repository file:

```text
docs/superpowers/plans/2026-10-22-siem-ui-2b2c-r2-cgroup-repair-impact-assessment.md
```

How to test/review: verify branch/HEAD, the sole untracked-file status, all baseline
tracked bytes, empty tracked/staged diffs, report whitespace/UTF-8/fences/links and
the complete new-file patch. These document checks do not execute proposed repair
or probe commands. Results are retained in
[final-checks.json](/tmp/siem-ui2b2c-r2-evidence/final-checks.json).

Complete full-index patch including this untracked report:
[siem-ui2b2c-r2-review.patch](/tmp/siem-ui2b2c-r2-review.patch).
It is external to avoid a self-referential patch inside the report. The patch is
checked by applying in a fresh `/tmp` directory, byte-comparing the resulting
report and reverse-checking against the current report, without staging/committing.

All existing tracked files, including protected CSS and the two prerequisite
reports, are preserved. No application/browser test is claimed; none was run.
No repair, package install/download, network request, service activation/restart,
cgroup/configuration write, container run or VM creation occurred. No staging,
commit, push, merge, deployment or automatic provisioning continuation follows.

**STOP for independent review.**
