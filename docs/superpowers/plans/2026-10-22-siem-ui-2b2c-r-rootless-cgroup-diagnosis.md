# SIEM UI-2b.2c-R: Read-only rootless Podman/cgroup diagnosis

Date: 2026-10-22. Branch: `refactor/siem-modernization`.
Approved baseline: `4598579b6d6ad7ce70ceb3fc4fdbd92246268531`
(`docs(ui): document isolated browser resource blocker`).

**Finding:** WSL2 already runs systemd and an active user manager. The concrete
gaps are a missing public user D-Bus endpoint and CPU delegation restricted by
the installed user-manager unit. Podman falls back to cgroupfs while its caller
runs in a root-owned, undelegated `/non-systemd` cgroup. The earlier probe did
not establish the host cgroup leaf, so it cannot settle memory/PID enforcement.

Investigation complete within the authorized read-only scope. Resource acceptance
and Chromium remain **UNVERIFIED**; provisioning remains **BLOCKED**. No container
execution, host repair, package installation, network download or provisioning ran.
**STOP for independent review.**

## Baseline and evidence boundary

Preflight passed: correct branch, exact HEAD above, empty
`rtk git status --porcelain=v1 --untracked-files=all`, and HEAD contains the
approved [resource-blocker report](2026-10-21-siem-ui-2b2c-visual-baseline-infrastructure.md).
Section 15 and its retained evidence were read. No baseline exception was used.

Initial sandboxed checks were unsuitable as host evidence: PID 1 was the Codex
sandbox, the cgroup mount was read-only, and all three systemd/loginctl bus checks
returned `Operation not permitted` (exit 1). Read-only host probes were repeated
with execution permission outside that sandbox. This did not start a container,
change host permissions or relax any container/browser security setting.

Raw host command stdout/stderr and exit statuses are retained in
[commands.json](/tmp/siem-ui2b2c-r-evidence/commands.json) and
[followup-commands.json](/tmp/siem-ui2b2c-r-evidence/followup-commands.json).
[host-cgroups.json](/tmp/siem-ui2b2c-r-evidence/host-cgroups.json) and
[delegation-and-docs.json](/tmp/siem-ui2b2c-r-evidence/delegation-and-docs.json)
record paths, ownership, modes, access queries and local documentation excerpts.
Collectors are retained at `/tmp/siem-ui2b2c-r-{collect,followup}.py`; they contain
only metadata queries and file reads, with writes confined to diagnostic evidence.

## Observed facts and command output

Selected queries/output below summarize the full read-only commands retained in
the JSON. All exited 0 except the explicitly recorded bus/package-query failures.

| Command | Observed output |
| --- | --- |
| `ps -p 1 -o pid=,comm=` | `1 systemd`. |
| `systemctl is-system-running` | `running`. |
| `systemctl --user is-system-running` | `running`. |
| `loginctl show-user chris -p State -p Linger -p RuntimePath` | `State=active`, `Linger=no`, `RuntimePath=/run/user/1000`. |
| `systemctl --version` | systemd `249.11-0ubuntu3.23`, unified hierarchy. |
| `systemctl show user@1000.service -p Delegate -p DelegateControllers -p ControlGroup -p MainPID` | `Delegate=yes`, `DelegateControllers=memory pids`, `ControlGroup=/user.slice/user-1000.slice/user@1000.service`, `MainPID=701`. |
| `systemctl show user-1000.slice` with selected accounting/controller properties | CPU/memory/tasks accounting all `yes`; `DisableControllers=` empty. This does not prove CPU delegation. |
| `/usr/bin/podman --version` | `podman version 3.4.4`. |
| `/usr/bin/podman --remote=false info --format '{{json .Host}}'` | Rootless, local engine; cgroup v2; effective manager `cgroupfs`; controllers `memory,pids`; crun `0.17`. Warns no systemd user session is available and falls back from systemd. |
| `busctl --user --no-pager status` | **Exit 1:** `Failed to connect to bus: No such file or directory`. |
| `systemctl --user show dbus.socket dbus.service` with selected state properties | Both `LoadState=not-found`, `ActiveState=inactive`, `SubState=dead`. |

The public socket `/run/user/1000/bus` is absent despite
`DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus`. The private
`/run/user/1000/systemd/private` socket exists, owned by UID 1000, and the user
manager is reachable by `systemctl --user`. Manager liveness and public session-bus
availability are different facts; Podman's warning does **not** establish that
systemd or the user manager is absent. `/etc/wsl.conf` already has `boot.systemd=true`.

Read-only `dpkg-query` confirms `dbus-user-session` is not installed. `dbus`
`1.12.20-2ubuntu4.1`, `libpam-systemd` and systemd are installed. The combined query
exited 1 because some requested packages were absent; that is inventory evidence.
`apt-cache policy/show dbus-user-session` read existing local metadata only and
reported candidate `1.12.20-2ubuntu4.1`; no index refresh or network access occurred.
Remote availability and any future installation transaction are unverified.

The installed `/lib/systemd/system/user@.service` explicitly contains:

```ini
[Service]
Delegate=pids memory
```

Its effective drop-in list contains only the vendor `timeout.conf`. No active
`cgroup_manager`, `cgroups`, `cgroupns` or `cgroup_parent` override was found in the
inspected standard containers.conf files/drop-ins; configuration override environment
variables were unset. Podman's systemd-to-cgroupfs fallback is directly observed.

## Actual versus expected cgroup behavior

Host `/proc/self/cgroup` is `0::/non-systemd`; PID 1 is in `/init.scope`.
User-manager PID 701 is in
`/user.slice/user-1000.slice/user@1000.service/init.scope`.
The caller and the delegated user-manager subtree are therefore distinct.

| Host path | Available / enabled for children | Ownership and quota observations |
| --- | --- | --- |
| `/sys/fs/cgroup` | Controllers include `cpu`; subtree enables only `memory pids`. | Root-owned, no UID 1000 write access. `cpu.max=max 100000`; memory/PID maxima `max`. |
| `/sys/fs/cgroup/non-systemd` | `memory pids` / empty subtree control. | Directory/subtree control root-owned and not writable by UID 1000. No `cpu.max`; memory/PID maxima `max`. |
| `.../user.slice` | `memory pids` / `memory pids`. | Root-owned; no CPU interface. |
| `.../user.slice/user-1000.slice` | `memory pids` / `memory pids`. | Root-owned; `pids.max=84331`; memory `max`; no CPU interface. |
| `.../user-1000.slice/user@1000.service` | `memory pids` / `memory pids`. | Directory and subtree control owned/writable by UID 1000; no CPU interface. |
| `.../user@1000.service/init.scope` | `memory pids` / empty subtree control. | UID 1000-owned; no CPU interface; memory/PID maxima `max`. |

Access results are metadata/`os.access` queries, not attempted writes. PID 1's
namespace symlinks were permission-denied; no privilege escalation was used to
inspect them. Host mountinfo reports a cgroup2 mount rooted at `/`, with `nsdelegate`.
Paths describe the hierarchy visible in this WSL host context; ancestors outside
that namespace/mount view were not established.

Expected: controllers propagate from each parent's `cgroup.subtree_control` into
children. The observed root does not enable CPU for its children, and the effective
user-manager delegation excludes it. Thus the present user hierarchy cannot supply
the required CPU quota interface. Memory/PID controllers exist in the owned user
subtree; `max` at a parent does not prevent a child quota. Conversely, a child's
`max` does not remove an ancestor's limit, such as the observed user-slice PID cap.

Local primary references: [cgroups(7)](/usr/share/man/man7/cgroups.7.gz),
[cgroup_namespaces(7)](/usr/share/man/man7/cgroup_namespaces.7.gz),
[systemd.resource-control(5)](/usr/share/man/man5/systemd.resource-control.5.gz),
and the installed [Podman rootless notes](/usr/share/doc/podman/rootless.md.gz).
These describe controller propagation, namespace-relative paths and systemd-managed
rootless cgroup-v2 support. The installed Podman manual also warns that changing
cgroup managers can break commands targeting containers created under another manager.

### What the previous probe proves

Its `0::/` denotes the process's **cgroup-namespace-relative root**, not an identified
host hierarchy root. The installed Podman run manual documents private cgroup
namespaces as the v2 default; the earlier command did not override that mode.
A private root may itself be a constrained leaf. The pathname alone proves neither
missing cgroups nor missing quotas.

The retained previous evidence lacks the host PID/cgroup-leaf mapping, container
mountinfo and namespace identity needed to correlate its `/sys/fs/cgroup` view.
The disposable container used `--rm` and is gone. Its memory/PID `max` values and
absent CPU file resemble the current `/non-systemd` view, but similarity does not
prove they were read from that exact host path.

Consequently: **CPU delegation is demonstrably inadequate in the current tree;
historical memory/PID enforcement versus incorrect visibility remains UNVERIFIED.**
The earlier assertion failure correctly blocked acceptance; it did not prove all
three quotas were absent at the real container leaf. No container was run here.

## Confirmed causes, hypotheses and feasible remedies

Confirmed prerequisites missing: public user D-Bus endpoint/units, CPU delegation,
and an owned delegation in the caller's current `/non-systemd` path. Confirmed
behavior: Podman selects cgroupfs after warning about systemd-session availability.
The missing public bus is a strong explanation for that fallback, but the exact
internal Podman connection/detection branch was not traced. A crun defect, inherent
WSL2 inability to enforce limits, and historical memory/PID non-enforcement are
**not established**.

A supported target is the existing systemd/cgroup-v2 host with a reachable public
user bus, `cpu memory pids` delegated through the systemd-owned ancestry to the
user manager, and **systemd-managed** rootless Podman/crun for new disposable tests.
This avoids asking an unprivileged process to manage root-owned `/non-systemd`.
The kernel exposes CPU and systemd is already running, so a local repair appears
feasible. Success still requires separately authorized, host-leaf-correlated quota
verification; metadata and accounting flags alone cannot establish acceptance.

**All commands and configuration below are proposals, NOT AUTHORIZED and NOT EXECUTED.**
An administrator would first review the package transaction and maintenance window.
The cached package candidate matches installed dbus, but no download/provenance
verification or dependency transaction review has been performed.

```bash
# Administrator: proposed package installation and instance-specific unit edit.
rtk apt-get install --no-install-recommends dbus-user-session=1.12.20-2ubuntu4.1
rtk systemctl edit user@1000.service
```

Proposed instance drop-in content, preserving memory/PID delegation:

```ini
[Service]
Delegate=
Delegate=cpu memory pids
```

Only after impact review, an administrator could apply the unit change during
maintenance; the user-bus activation commands run as `chris`:

```bash
# Administrator; restarting this unit can interrupt all of this user's services.
rtk systemctl daemon-reload
rtk systemctl restart user@1000.service
# chris, after the user manager is available again:
rtk systemctl --user daemon-reload
rtk systemctl --user start dbus.socket
```

Systemd should arrange the requested controller propagation; do not directly edit
cgroup files, change their ownership, enable lingering or alter WSL configuration.
Review whether controlled relogin is preferable to a user-manager restart.
No engine-default change is proposed. A later, separately authorized metadata check
can explicitly select `--cgroup-manager=systemd` for the **new test** context.
Any container quota probe requires its own exact reviewed offline command and
host-PID/leaf correlation; this report requests or executes no such probe.

## Risks, rollback and recommendation

Installing user-session integration changes user-bus/session behavior. Restarting
`user@1000.service` can stop user services, development tools and user-managed
containers. Restoring the bus can also change Podman's automatic manager selection
back to systemd; existing cgroupfs containers may require different management
handling. Their workloads/storage were not inspected, so impact cannot be certified.

No storage driver, graph root, image, volume or database change is required by
these findings. Avoid storage migration, reset/prune, container recreation and
global manager changes. Before any future repair, preserve the exact existing
unit/drop-in and package state, and inventory affected workloads under separate
authorization. Rollback would remove only the newly introduced instance override,
restore previous package/session configuration and use an agreed reload/relogin
window. Package removal is not an automatic safe rollback; dependent user services
must be reviewed. No rollback action was needed or performed here.

For this visual-test effort, a prepared isolated Linux VM is preferable **if the
shared development host must remain undisturbed**. It is not technically required
by the observed kernel/systemd capabilities. Local repair is plausible with explicit
administrator approval and maintenance planning; this diagnosis authorizes neither
option, provisioning nor a browser test.

What changed: this report only. All **253 baseline tracked files**, including the
approved blocker report and all six protected CSS files, remain byte-identical.
No SIEM application, template, configuration or dependency file changed.
Validation covers baseline bytes, report syntax/links/whitespace and the complete
[review patch](/tmp/siem-ui2b2c-r-review.patch); results are retained in
[final-checks.json](/tmp/siem-ui2b2c-r-evidence/final-checks.json).
Application/browser tests were not run. No commit, push, merge or deployment ran.

**STOP for independent review.** No repair or provisioning resumes automatically.
