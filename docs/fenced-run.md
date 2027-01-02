# Fenced runs: `vouch run`

**Applies to:** `vouch.tools.fence`, the `vouch run` command
**Needs:** Linux 5.13 or newer with Landlock enabled. Kernel enforcement from a
grant (section 8) also needs the `vouch-ebpf` helper and administrator rights.

## 1. What it does

An agent runs code as you. Left alone, it can read anything you can read,
including the private keys that sign on its behalf.

`vouch run` starts the agent inside a fence. The Linux kernel then lets it reach
its workspace, the system folders a program needs to start, and the paths you
list. Opening, creating, writing, renaming and removing any other file is
refused by the kernel, for the agent and for every process it starts, for as
long as they live. Section 3 says exactly what else the fence refuses and what
it leaves open, such as the network.

The Vouch Protocol key store is always outside the fence, in `~/.vouch` or
wherever `VOUCH_DIR` puts it. So is the key file that `VOUCH_KEY` names. That is the Identity
Sidecar idea held in place by the operating system: the agent reasons and asks,
a separate process holds the key and signs.

No administrator rights are needed, and nothing has to be installed.

## 2. Quick start

```bash
cd my-agent-project
vouch run -- python agent.py
```

Everything after `--` is the command to run. The current folder becomes the
workspace. Inside the agent:

```python
open("notes.txt").read()                    # fine, it is in the workspace
open("/home/you/.bashrc").read()            # PermissionError
open("/home/you/.vouch/keys/agent.key")     # PermissionError
```

To see the fence without running anything:

```bash
vouch run --plan -- python agent.py
```

## 3. What the agent can reach

| Path | Access |
|---|---|
| The workspace (`--workspace`, default: current folder) | read, write, create, delete, rename, execute |
| System runtime folders (`/usr`, `/bin`, `/lib` and friends) | read, execute |
| A few system files (`/etc/ssl`, `/etc/resolv.conf`, `/etc/hosts`, `/dev/null` and similar) | what a program needs to start and resolve names |
| `/etc/passwd`, `/etc/group`, `/etc/os-release`, `/etc/debian_version`, `/etc/mime.types` | read. `whoami`, `id`, `ssh`, `python -m venv` and file-type lookups need them; they hold no secrets |
| A private temporary folder, set as `TMPDIR` | read, write. Removed when the agent exits |
| Paths you add with `--ro`, `--rx`, `--rw` | the access you chose |

Two more things happen before the agent starts:

- Environment variables named `VOUCH_*` that carry key material or a shared
  secret (for example `VOUCH_KEY`, which can hold a key inline, and `VOUCH_REPLAY_STORE`) are removed from its environment.
- File descriptors the launcher inherited are closed, so an open handle cannot
  carry a file across the fence.
- A socket on the agent's standard input, output or error is refused, other
  than a connected local socket (such as a link to the system journal): an
  unconnected one would let the agent reach a local service without making a
  socket. `--allow-local-services` lets one through.

Your other programs stay out of the agent's reach as processes too. Where
Linux lets an ordinary user make one, the agent runs in a process-number space
(a PID namespace, inside a user namespace that maps you to yourself) of its
own: it cannot name `vouch run`, its supervisor or any other process of yours,
so it cannot signal them, change their limits or priority, or reach into them.
When the agent ends, the kernel ends everything it started. Inside, the agent
sees small process numbers of its own (it is usually number 2), and files that
belong to other users, such as root's, show the owner `nobody`; access works as
before. A `/proc` you give the agent still shows the machine's process numbers:
`/proc/self` names the agent, `/proc/<its own number>` does not. Ubuntu
24.04's AppArmor rule against unprivileged user namespaces,
`kernel.unprivileged_userns_clone=0` and `user.max_user_namespaces=0` turn
this off; the report says which isolation was used, as
`"processIsolation": "pid-namespace"` or `"filter"`.

Either way, the system call filter is a second wall: the agent cannot signal
`vouch run` or its supervisor, take a handle to either, have the kernel signal
them for it through signal-driven I/O, or change the resource limits, nice
value, disk priority or scheduling of any process but itself.

When the agent ends, `vouch run` stops every process it started that is still
running, before it returns. Each run has a small supervisor process of its
own, which starts the agent. In a PID namespace the kernel ends the agent's
processes; without one, the supervisor watches the agent's whole process tree
(Linux's child subreaper) through a `/proc` it opened before the agent started,
so a process that detached itself, in a session of its own or by forking
twice, is stopped too. None outlives the run to read what you type next or to
change files after the checks below. Only the agent's processes are stopped:
other runs in the same program, and the program's own child processes, are
left alone. The report counts the processes that were still running and were
stopped as `leftoverProcessesEnded`, and `vouch run` says so. If the
supervisor ends early, or cannot look for leftovers, `vouch run` says that
processes the agent started may still be running, and the report says
`"supervisorLost": true`.

The agent never gets your terminal. When any of its standard input, output
and error is a terminal, it gets a terminal of its own (a pseudo-terminal)
that `vouch run` owns instead:

- started in the foreground with standard input on the terminal, what you
  type reaches the agent and what it writes reaches you, the window size
  follows yours, and Ctrl-C reaches the agent. Ctrl-Z is passed on to the
  agent as a keystroke rather than stopping it;
- otherwise (in the background, or with standard input from a file or a
  pipe), what the agent writes reaches you, and a terminal on standard input
  is replaced with `/dev/null`.

When the agent ends, `vouch run` closes that terminal and puts yours back as
it was, so nothing the agent started can read what you type afterwards.

Of what the agent writes, only what draws on the screen reaches your terminal.
`vouch run` reads the output the way a terminal does, and passes on:

- text, with tab, new line, carriage return, backspace and the bell. A byte
  that is not valid UTF-8 shows as the replacement character, as a UTF-8
  terminal would show it anyway;
- colours and text styles, cursor movement, erasing, inserting and deleting
  characters and lines, scrolling and the scroll region (CSI sequences with
  numbers only);
- showing and hiding the cursor, the alternate screen that full-screen tools
  use, and bracketed paste;
- saving and restoring the cursor, and scrolling back one line (`ESC 7`,
  `ESC 8` and `ESC M`);
- links (OSC 8) to an `http` or `https` address. The text a link shows can
  differ from where it goes, as on a web page: check the address before you
  open it. Links to `file` addresses are removed.

Everything else is removed: setting your clipboard (OSC 52) or the window
title, asking for or changing the terminal's colours, every query a terminal
answers by typing into its input, DCS, APC, PM and SOS strings, all other
escape sequences and control characters, and C1 controls in any form. ESC,
CAN and SUB end any sequence. A sequence longer than `vouch run` reads (64
bytes for a CSI sequence, about 2 KiB for a link) is removed whole. When the
agent ends, `vouch run` switches back what it left on: the alternate screen,
bracketed paste, a hidden cursor, a scroll region, colours and an open link.

Erasing includes `CSI 3 J`, which clears your terminal's scrollback as well
as the screen. Text passes as text, so characters that change how text is
shown without being visible themselves (right-to-left marks and other
direction controls, zero-width spaces and joiners) reach your terminal too.

Colour output from tools such as git, ls, pytest and npm looks the same
(`ls --hyperlink` keeps its colours and loses its `file` links).
Full-screen tools such as vim, less and top work, with some losses: they
cannot set the window title, ask the terminal for its colours, turn on mouse
reporting (clicking and scrolling with the mouse in them does nothing),
change the cursor's shape, or switch the keyboard to application mode (the
arrow keys still work, because these tools also read the ordinary form).
Borders that a tool draws with the DEC line-drawing character set may show
as letters.

### What else the fence refuses

Landlock checks opening, creating, writing, renaming and removing files. A
small system call filter refuses more of what could change your files or reach
your other programs without those checks:

- changing a file's owner (`chown` in every form) and setting or removing
  its extended attributes, and so its ACLs, in every form. io_uring, which
  can set extended attributes past the filter, is refused entirely;
- signal-driven I/O: turning it on (`O_ASYNC`, `FIOASYNC`), choosing its
  signal (`F_SETSIG`), and choosing who gets the signals (`F_SETOWN`,
  `F_SETOWN_EX`, `FIOSETOWN`, `SIOCSPGRP`). Otherwise the kernel would send
  any signal the agent picks, SIGKILL included, to a process it names;
- changing another process's resource limits (`prlimit`), nice value
  (`setpriority`), disk priority (`ioprio_set`) or scheduling (`sched_set*`):
  only its own, named as process 0. Reading another process's limits works;
- making, snapshotting or removing a btrfs or bcachefs subvolume, and
  changing a btrfs subvolume's flags or received-from record. A subvolume
  looks like a folder, but these commands skip the folder checks: a snapshot
  could copy files the agent wrote into a folder it may only read, and
  removing a subvolume deletes everything in it;
- changing a file's flags (what `chattr` changes), its extended flags or
  project id, its version number (`FS_IOC_SETVERSION`, and ext4's own
  `EXT4_IOC_SETVERSION`), or its encryption policy, turning on fs-verity,
  and resetting bcachefs's inherited file options. These work through a file
  opened only for reading. `file_setattr()`, a system call in Linux 6.17 and
  newer that changes extended flags and project id by path, is refused too;
- adding or removing a file system encryption key (fscrypt). Removing the
  key of an encrypted home folder would lock every file in it, for every
  program of yours, until you unlock it again;
- System V shared memory, semaphores and message queues, POSIX message
  queues (`mq_open` and the rest), and the kernel keyring (`add_key`,
  `request_key`, `keyctl`), entirely. They are not files, so Landlock does
  not see them, and your other programs keep data and secrets there. POSIX
  shared memory and named semaphores are files in `/dev/shm` and follow the
  fence;
- local services. A service on your machine acts for you outside the fence:
  over the session bus, `systemd-run --user` would run any command unfenced,
  and an SSH or GPG agent signs with your keys. So the agent makes no Unix
  sockets other than connected pairs (`socketpair`, stream or sequenced),
  and the launcher removes `SSH_AUTH_SOCK`, `DBUS_SESSION_BUS_ADDRESS` and
  `GPG_AGENT_INFO` from its environment. `--allow-local-services` leaves
  both open, for an agent you trust to use them.

On Linux 6.12 and newer (Landlock ABI 6) the fence also keeps signals, and
connections to abstract Unix sockets, inside the fence, so the agent cannot
stop or disturb your other programs. With `--allow-local-services`, abstract
Unix sockets stay open.

The filter is written for x86-64 and 64-bit Arm. It also refuses system calls
made for another architecture, so 32-bit programs do not run inside the
fence. On other machines (64-bit RISC-V, POWER, IBM Z, LoongArch) there is no
filter, so local services cannot be closed: `vouch run` stops and says so,
unless you pass `--allow-local-services`, and the report then says
`"syscallFilter": "off"` and `"localServices": true`. The Landlock fence still
governs files there.

Some programs fail inside the fence because of it: the `chown`, `chgrp`,
`setfacl` and `setfattr` commands; programs that need io_uring and do not fall
back to ordinary calls; programs that keep credentials in the kernel keyring,
such as Kerberos with a `KEYRING:` credential cache; programs that use System V
IPC or POSIX message queues; and, unless you pass `--allow-local-services`,
anything that talks to a local service, such as `ssh-add`, git over SSH with
keys in an SSH agent, `gpg` signing, `docker`, `systemctl --user` or
`notify-send`. Copying tools that try to keep extended attributes or ACLs (for
example `cp -a`) may warn that they could not.

Some need a small change to work inside the fence:

- git reads your `~/.gitconfig`, which is outside the fence, and stops when
  it cannot. Set `GIT_CONFIG_GLOBAL=/dev/null` for the agent, or add
  `--ro ~/.gitconfig`;
- Python's `multiprocessing` Manager and the `forkserver` start method use
  Unix sockets, and `forkserver` is the default from Python 3.14. Call
  `multiprocessing.set_start_method("fork")`, or pass
  `--allow-local-services`;
- `multiprocessing.Pool` and other users of named semaphores need
  `/dev/shm`. `--rw /dev/shm` gives it, and with it the shared memory of
  your other programs;
- an environment variable that points outside the fence makes the programs
  that follow it fail there. `PYTHONPATH` naming a source checkout, for
  example, breaks `python -m venv` and anything else that starts Python.
  Unset it for the agent, or add the folder with `--rx`.

### What the fence leaves open

Without `--grant` (section 8), these stay open, and the agent can use them:

- the network. The agent can connect to any host and port over TCP and UDP,
  including services on this machine that listen on a TCP port, such as a
  database or a local web page. Use `--grant` for connection rules;
- the mode and times of any file it can name, inside the fence or not,
  read-only paths such as a `--rx` toolchain included: `chmod`, `fchmod`,
  `utime` and `utimensat` work. So the agent could make one of your files
  readable to other users, or make `ssh` refuse a key whose mode it changed.
  Build tools, git, `python -m venv` and archivers need these calls, so the
  plain fence allows them. With `--grant` on a kernel that runs BPF security
  programs, a change of mode or times needs the grant's write;
- signals to your other programs, on kernels before Linux 6.12;
- what your files look like from outside. For a file whose path it knows or
  guesses, the agent can read its size, times, owner and mode (`stat`), a
  symbolic link's target (`readlink`), and its extended attribute names and
  values. It cannot list a folder outside the fence, but it can watch one
  with `inotify` and learn the names of files made, opened, changed and
  removed there;
- the workspace's git files. The workspace is the agent's, `.git` included,
  and git runs commands named in a repository's files the next time you use
  git there, outside the fence. After the agent ends (and once nothing it
  started is left running), `vouch run` compares those files with how they
  were before it started. If any changed, it says so and lists them under
  `gitChanged` in the report: check them before you run git there. With
  `--grant`, a rule that gives the agent read alone on `<workspace>/.git`
  keeps the git folder unchanged; a hooks folder or an included file in the
  work tree needs a read rule of its own.

  Watched, for every repository in the workspace (a `.git` folder or file at
  any depth): its git folder, except the objects, logs, refs, `lfs` and
  index that hold only data; a `.git` file and the git folder it names; the
  folder `commondir` names; `.gitmodules`; and the files `include.path` and
  `includeIf` name and the folder `core.hooksPath` names, in the repository's
  configuration or in your `~/.gitconfig`, `~/.config/git/config` or
  `/etc/gitconfig`, when they sit in the workspace. Not watched: anything
  outside the workspace, and a work tree's `.gitattributes`, which can pick
  only filters and drivers that your configuration already defines. The
  files that make git run something (configuration, `commondir`, `.git`
  files, hooks, `info`, submodule and worktree configuration, included
  files, the hooks folder) are recorded first; the rest of each git folder
  after them, up to 20,000 files. The whole check has one budget: 15
  seconds, 64 MiB read, and 2,000 configuration files read, each file read
  once however it is named. If the check cannot finish (out of budget, a folder it cannot
  list, any error), `vouch run` says "could not check the workspace's git
  files; treat them as changed" and records why under `gitCheck` in the
  report. It reports changes; it does not undo them.

## 4. Options

| Option | Meaning |
|---|---|
| `--workspace DIR` | Folder the agent works in. Default: the current folder |
| `--ro PATH` | Extra path the agent may read |
| `--rx PATH` | Extra path the agent may read and execute |
| `--rw PATH` | Extra path the agent may read and change |
| `--protect PATH` | Extra path that must stay outside the fence |
| `--drop-env NAME` | Extra environment variable to remove |
| `--no-system-paths` | Leave the system runtime folders out |
| `--report FILE` | Write a JSON record of the fence that was applied |
| `--plan` | Print the fence and exit |
| `--allow-unfenced` | Run the command on a machine that cannot enforce the fence |
| `--allow-local-services` | Let the agent reach local services over Unix sockets (section 3) |
| `--breaker-start LABELS` | With a grant that uses breaker labels: what the agent's input and output already carry, as a comma list of `private_data`, `untrusted_input` and `exfiltration`, or `none` (section 8) |

`--ro`, `--rx`, `--rw`, `--protect` and `--drop-env` can be repeated.

### Interpreters installed in your home folder

If Python, Node or another toolchain lives outside the system folders, give it
read and execute access:

```bash
vouch run --rx ~/miniconda3 -- python agent.py
vouch run --rx ~/.nvm -- node agent.js
```

When the program is outside the fence, `vouch run` stops before starting it and
names the folder to add.

### The key store stays out

A fence that would contain the key store is refused. This stops with an error,
because your home folder holds `~/.vouch`:

```bash
vouch run --workspace ~ -- python agent.py
```

Pick the project folder as the workspace. If the keys themselves are in the
project folder, because `VOUCH_DIR` or `VOUCH_KEY` points there, move them out of
it first. Use `--protect` for other folders
that hold secrets you want the same guarantee for.

## 5. The fence report

`--report FILE` writes a record of the fence when the agent starts, and adds the
exit code when it ends. The file has to sit outside every path the agent can
write, so the agent cannot change its own record.

```bash
vouch run --report ~/fence-reports/run-1.json -- python agent.py
```

The record has this shape:

```json
{
  "type": "FenceReport",
  "version": 1,
  "fenced": true,
  "mechanism": "landlock",
  "covers": ["filesystem"],
  "landlockAbi": {"kernel": 3, "used": 3},
  "noNewPrivileges": true,
  "syscallFilter": "fence",
  "localServices": false,
  "landlockScopes": ["abstract-unix-socket", "signal"],
  "workspace": "/home/alice/project",
  "paths": [
    {"path": "/home/alice/project", "access": "workspace", "directory": true},
    {"path": "/usr", "access": "read-execute", "directory": true}
  ],
  "protected": ["/home/alice/.vouch", "/home/alice/.ssh/vouch_signing"],
  "droppedEnvironment": ["VOUCH_KEY"],
  "executable": {"path": "/usr/bin/python3", "sha256": "<SHA-256 of the program file>"},
  "argumentCount": 1,
  "startedAt": "2026-11-27T08:30:00Z",
  "endedAt": "2026-11-27T08:30:04Z",
  "exitCode": 0
}
```

The record keeps the program's path and digest and the number of arguments.
Argument values stay out, since they can hold secrets. `syscallFilter` is
`"fence"` when the system call filter of section 3 was applied, and `"off"` on
a machine it is not written for. `localServices` says whether
`--allow-local-services` was given, and `landlockScopes` appears on Linux 6.12
and newer. `gitChanged`, added when the agent ends, lists the workspace's git
files the agent changed (section 3). With `--grant`, the filter and scopes are
recorded in the `kernel` part of the record instead.

## 6. From Python

```python
from vouch.tools.fence import FencePolicy, run_fenced

exit_code = run_fenced(
    ["python", "agent.py"],
    FencePolicy(
        workspace="./project",
        read_only=("/data/catalog",),
        read_execute=("/opt/toolchain",),
    ),
    report_path="/var/log/agents/run-1.json",
)
```

`plan_fence(command, policy)` returns the resolved fence without running
anything. `landlock_abi()` returns the kernel's Landlock version, or 0 when the
fence cannot be enforced on this machine.

## 7. How it works

The fence uses Landlock, a security module built into Linux. A process hands the
kernel a list of paths with the access allowed on each, then asks the kernel to
apply that list to itself. From then on the kernel checks every file open,
create, rename and removal against the list. The list can be tightened later
and never loosened, and every child process inherits it.

`vouch run` splits into two processes:

1. The launcher resolves the paths, checks that none of them reaches the key
   store, and builds the list in the kernel.
2. A child process applies the list to itself, gives up the ability to gain
   privileges, installs the system call filter, and then becomes your
   command. The fence is in place before the command's first instruction.

The launcher stays outside the fence, waits, and returns the agent's exit code.
When the agent ends, it checks the workspace's git files (section 3).

The launcher starts a supervisor for the run, and the supervisor starts the
agent (section 3), in a PID namespace of its own where the machine allows
one. The agent runs in a session of its own, so it cannot type into the
terminal you started it from: whenever a standard stream is a terminal, it
gets a pseudo-terminal of its own. The launcher passes interrupt, quit, terminate,
hang-up and window-size signals on through the supervisor, so Ctrl-C still
stops the agent. If the launcher itself goes away, the supervisor stops the
agent and everything it started.

## 8. Kernel enforcement from a grant

The fence above is a list the agent applies to itself, built from the paths you
give on the command line. A grant can add a second layer. With `--grant`, the
kernel itself enforces what a signed grant allows, on the agent and on every
process it starts, from outside the agent's process tree.

```bash
vouch run --grant ~/grants/agent.json --grant-issuer did:key:z6Mk... \
  --audit ~/agent-logs/run-1.jsonl -- python agent.py
```

| Option | Meaning |
|---|---|
| `--grant FILE` | The signed grant, or a grant chain (a JSON list, root first) |
| `--grant-issuer DID` | The DID that must have issued the root grant (needed with `--grant`) |
| `--grant-any-issuer` | Accept a root grant from anyone, and a grant file the agent could change |
| `--audit FILE` | Write every kernel decision as a JSON line |
| `--kernel-optional` | Run even when the kernel cannot enforce all of the grant |
| `--grant-offline` | Skip the grant's revocation status check |
| `--allow-privileged-agent` | Run even as root or with capabilities |
| `--grant-without-landlock` | With `--allow-unfenced`, run a grant where Landlock is unavailable |
| `--ebpf-helper CMD` | The command that starts the `vouch-ebpf` helper |

### What the grant says

The grant is a signed Vouch Protocol credential. Its
`credentialSubject.intent.kernelScope` lists the files and folders the agent
may read and write, the hosts it may connect to, and the hosts it may ping. A
file access, an outbound connection or a ping the scope does not list is
refused. The kernel also
refuses the other things listed under "What else the agent cannot do" below.
What is not on these lists, such as incoming UDP, is not governed by the
grant.

```json
"kernelScope": [
  {"kind": "file", "path": "/srv/project", "ops": ["read", "write"]},
  {"kind": "file", "path": "/usr", "ops": ["read"]},
  {"kind": "file", "path": "/srv/project/deploy.sh", "ops": ["write"], "singleUse": true},
  {"kind": "connect", "host": "api.example.com", "port": 443},
  {"kind": "icmp", "host": "192.0.2.10"}
]
```

- A `file` entry covers the path and everything beneath it. The operations are
  `read` and `write`. Starting a program counts as reading its file, so list
  the folders the agent's programs and libraries live in. Opening a file with
  `O_TRUNC`, which empties it, counts as writing it, whatever else the open
  asks for. The rules govern opening, creating, changing and removing files
  (and changing their mode, owner, times and attributes). Reading a file's
  size, times, owner, link target or extended attributes by its path is not
  governed (section 3): those stay visible for any path the agent names.
  The workspace's `.git` folder holds commands git runs for you later, so a
  rule giving read alone on `<workspace>/.git`, next to the read and write
  rule on the workspace, keeps the agent from changing them. A hooks folder
  or included configuration file in the work tree (core.hooksPath,
  include.path) needs a read rule of its own.
- A `connect` entry allows outbound connections to one host and port. A host
  name is looked up once, when the rules load. If the agent looks names up
  itself, list your name server too, for example `127.0.0.53` on port 53.
  A name server answers questions about any domain, so an agent that can
  reach one can also send small amounts of data out inside the names it
  looks up.
  The rules are for connections the agent makes and datagrams it sends. The
  agent cannot accept connections: `listen()` is refused. Incoming UDP is
  not covered: a UDP socket the agent binds to a port receives datagrams from
  any process or machine that can reach that port, and the rules do not
  judge them.
- An `icmp` entry allows ping (ICMP echo requests) to one host. Without one,
  the agent sends no ICMP at all and cannot make a ping socket. An `icmp`
  entry has no port and is never single use. In a grant chain, every grant
  must list the host for the agent to ping it.
- `"singleUse": true` allows one use. The kernel spends it on the first use
  and refuses every use after that. A single-use path stays where it is: the
  agent cannot rename or move it, or any folder above it, and cannot remove
  those folders, so the path never gets a second name without the limit.

### What else the agent cannot do

Where the kernel runs BPF security programs (see below), these are refused for
the agent and everything it starts, whatever the grant says:

- sockets other than TCP and UDP over IPv4 and IPv6 and routing netlink, and
  ping sockets where the grant has an `icmp` entry. Raw, packet, SCTP, CAN,
  VSOCK and the other kinds are refused when the agent tries to make one. Unix sockets work only in connected pairs made with
  `socketpair()`: connecting a Unix socket, sending on one to an address, and
  giving one a name (`bind`) are refused. So are the two ways a Unix socket
  gets a name without `bind`: turning on `SO_PASSCRED` or `SO_PASSPIDFD`
  on it (the kernel then names it on its first connect or send), and dropping a datagram socket's peer with
  `connect(AF_UNSPEC)`. So the agent cannot reach local services such as the
  session bus, Docker or an SSH agent, and no other process can send it data
  or open files that way;
- hard links, and swapping two names (`RENAME_EXCHANGE`) unless the agent may
  read and write both;
- changing a file's times unless the agent may write it, and changing
  extended attributes or ACLs at all;
- the file controls of section 3: btrfs and bcachefs subvolume commands, and
  changing a file's flags, extended flags or project id
  (`FS_IOC_FSSETXATTR`), version number or encryption policy, and turning on
  fs-verity. These are refused by the kernel programs too, for 32-bit calls
  as well;
- signal-driven I/O: turning it on (`O_ASYNC`, `FIOASYNC`), choosing its
  signal (`F_SETSIG`), and choosing who gets the signals (`F_SETOWN`,
  `F_SETOWN_EX`, `FIOSETOWN`, `SIOCSPGRP`). On your terminal those signals
  would go to your shell, outside the agent's tree;
- signals to processes outside its own tree (signal 0, which only asks
  whether a process exists, is allowed);
- changing the nice value, the disk priority (`ioprio_set`) or the
  scheduling (policy, priority, which processors it may run on) of a process
  outside its own tree. `setpriority()` for a whole user or process group
  leaves the processes outside the tree as they were;
- changing the resource limits of any process but its own (`prlimit`), and
  of its own when another of its threads names it by process number. A CPU
  time limit of 0 would kill a process, and a file size limit of 0 would stop
  its next write. Reading another process's limits is allowed;
- reaching into a process outside its own tree: tracing it (`ptrace`),
  reading or writing its memory (`/proc/PID/mem`, `process_vm_readv`,
  `process_vm_writev`), taking its open files (`pidfd_getfd`), and reading
  its open files, folders or environment through `/proc`, even where Yama
  would allow it;
- System V shared memory, semaphores and message queues, entirely. They are
  named by number, not by path, and any process of yours can use another's,
  so the agent can neither make one nor find, attach, use or remove one of
  your other programs'. POSIX shared memory and named semaphores live in
  `/dev/shm` and follow the file rules;
- POSIX message queues, entirely: opening, making and removing them. They
  live in the kernel's own mqueue mount, which no rule names (a rule for `/`
  does not reach them), and every user's queues share one machine-wide
  limit;
- the kernel keyring, entirely: reading, adding, changing, linking or
  revoking keys in any keyring. Your keyrings hold secrets other programs of
  yours stored there. Programs that keep credentials in the keyring, such as
  Kerberos with a `KEYRING:` credential cache, do not find them inside the
  fence;
- watching a file or folder for changes (`inotify`, `fanotify`) without
  read on it. A watch reports the names of files made, opened, changed and
  removed there;
- adding or removing file system encryption keys (fscrypt), and
  `file_setattr()` on Linux 6.17 and newer;
- changing the root folder, and making a user namespace.

There too, a socket made outside the agent's tree and handed in, for example
an inherited descriptor, is judged by the same connection rules when the
agent connects it or sends on it to an address.

SCTP sockets, and every other IPv4 and IPv6 kind besides TCP, UDP and ping,
are refused on every kernel, with or without BPF security programs. Ping
sockets are refused the same way unless the grant has an `icmp` entry.

### Every packet is checked again

The checks above judge a connection when the agent makes it and a datagram
when the agent addresses it. Behind them sits a second check that the kernel
runs on every packet the agent's sockets send, on its way out, on every
kernel, BPF security programs or not.

Think of it as a guard at the door as well as one at the desk. The desk
checks the address on the form. The door checks the address on the envelope
that actually leaves. If a socket gets past the desk without being asked,
the door still stops its packets.

So a socket that never passes the connection checks still reaches only what
the grant lists. A ping socket can send to an address it never connected
to, and on some kernels a raw socket might be made. Their packets are held
to the same rules: TCP and UDP to an address and port a `connect` entry
allows, and ping to a host an `icmp` entry allows. Anything else is dropped.
For UDP and ping the agent gets "operation not permitted"; a TCP connection
whose packets are dropped times out instead.

The check also drops a packet that could travel somewhere other than its
destination address: one with IPv4 options (which can carry a source route)
or with IPv6 extension headers (such as a routing header). The one exception
is the large-packet header the kernel itself adds to very big TCP packets.
It drops a piece of a fragmented packet too, since only the first piece
carries a port. The kernel checks packets before it splits them, so the
agent's own large datagrams are not affected. On a machine that wraps
traffic in IPsec, the wrapped packets look like a different protocol to the
check, and are dropped.

Every dropped packet is written to the audit file, with its destination and
protocol (hooks `egress4` and `egress6`). Allowed packets are not, since
there are far too many. A single-use `connect` entry is spent by the
connection checks, never here, so the connection it allowed keeps working.

The packet check is required. If the kernel cannot attach it, the helper
loads nothing and reports enforcement as off, as it does when any other
kernel program fails to attach, and `vouch run` refuses to start unless
`--kernel-optional` is given.

On every kernel, with `--grant`, `vouch run` also:

- refuses to start when standard input, output or error is a socket, other
  than a connected local (Unix) socket such as a link to the system journal.
  An Internet socket made outside the agent's tree may already be connected
  somewhere, and an unconnected local one can receive from anyone. Give the
  agent a terminal, a pipe or a file instead;
- sets no_new_privs on the agent, so neither the agent nor anything it starts
  gains privileges through a setuid program or file capabilities;
- gives the agent a small system call filter. It refuses the file controls
  of section 3, and signal-driven I/O, the same calls as above, so the agent
  cannot have the kernel signal a process outside its tree. It refuses
  System V IPC (`shmget`, `shmat`, `shmctl`, `shmdt`, `semget`, `semop`,
  `semtimedop`, `semctl`, `msgget`, `msgsnd`, `msgrcv`, `msgctl`), POSIX
  message queues (`mq_open`, `mq_unlink`, `mq_timedsend`,
  `mq_timedreceive`, `mq_notify`, `mq_getsetattr`) and the kernel keyring
  (`add_key`, `request_key`, `keyctl`) on every kernel, as it does without a
  grant, and changing a file's owner or group (`chown`, `fchown`, `lchown`,
  `fchownat`) on every kernel too, whatever the grant's write rules say. On
  a kernel without BPF security programs, it also refuses changing a file's
  extended attributes as in section 3, and, stricter than
  without a grant, changing a file's mode and times by path (`chmod`,
  `utime`, `utimensat` with a path; `fchmod` and `futimens` on a file the
  agent opened pass), and stands in for the socket checks
  above: only TCP, UDP and routing netlink sockets, Unix sockets only in
  connected pairs, no `listen()`, and no io_uring. There it also keeps
  resource limits, nice value, disk priority and scheduling to the agent's
  own process: `prlimit` may set limits only for process 0 (the caller), and
  `setpriority`, `ioprio_set`, `sched_setparam`, `sched_setscheduler`,
  `sched_setattr` and `sched_setaffinity` may name only process 0. A program
  that names one of its own threads or children there is refused too. And
  `fanotify_init` is refused. `inotify` is not: there, the agent can watch
  any folder your user can read, inside the fence or not, and learn the
  names of files made, opened, changed and removed in it, though not their
  contents. The filter is written for x86-64 and 64-bit Arm. On other
  machines, `vouch run` refuses to run a grant unless `--kernel-optional` is
  given, even where the kernel runs BPF security programs;
- needs the Landlock fence. Besides files, Landlock keeps the agent from
  tracing processes outside its own fence, reading their memory and taking
  their open files. On a machine without Landlock, `--allow-unfenced` alone
  does not run a grant: add `--grant-without-landlock` to accept that, where
  the kernel also lacks BPF security programs, nothing keeps the agent out of
  your other processes.

On Linux 6.12 and newer (Landlock ABI 6), the fence also keeps signals and
abstract Unix sockets inside the agent's own domain.

### The same rules, every time

`vouch run` turns the scope into a rule set by a fixed procedure: paths and
hosts are written one standard way, entries for the same path merge, and
everything is sorted. The rule set is written in the JSON Canonicalization
Scheme and hashed with SHA-256. So anyone who holds the grant can work out the
same rule set and the same digest, and compare it with the one in the report.

`vouch run --grant grant.json --grant-issuer DID --plan -- python agent.py`
prints the rule set and its digest without running anything. The helper
prints the same with
`vouch-ebpf compile grant.json`. The helper compiles the grant again before it
loads anything, and refuses to load a rule set whose digest does not match.

### Sub-agents can only get less

`--grant` also takes a grant chain: a JSON list of grants, root first, where each
grant was made under the one before it. `vouch run` checks every signature and
the link between each pair, and refuses a grant that allows anything the one
above it does not. Each grant gets a control group (cgroup) of its own, nested
like the chain, and the agent runs in the deepest one. On every file open and
every connection the kernel checks the agent's own group and then each group
above it, so the agent gets only what every level allows.

### Two of three, never all three

An agent that holds private data, reads content you do not control, and has a
way to send data out can be talked into leaking. So a grant can label what it
lets the agent reach, and the kernel keeps count:

- `private_data`: data that must not leak, such as a customer file;
- `untrusted_input`: content you do not control, such as a web page or a mail folder;
- `exfiltration`: a way to send data out, such as a web API.

These are the same three names `vouch trifecta` uses. Any entry takes a
`labels` list:

```json
[
  {"kind": "file", "path": "/srv/customers", "ops": ["read"], "labels": ["private_data"]},
  {"kind": "file", "path": "/srv/work", "ops": ["read", "write"], "labels": []},
  {"kind": "connect", "host": "api.example.com", "port": 443}
]
```

The kernel counts which of the three the agent and its sub-agents have touched
in one run. Any two pass. The step that would add the third is refused with
"operation not permitted", in any order and from any process of the agent, and
the count cannot be reset during the run. Here the agent can read the customer
file and work in `/srv/work`. Once it has read the file, a connection to
`api.example.com` is refused, because that entry counts as `exfiltration` and
`untrusted_input`. `vouch run` then says which label was refused, what the
agent already held, and what to change: drop that label from the entry, or
split the job into two runs that each need only two of the three.

How labels work:

- A grant without labels, or with only empty lists, works exactly as before and
  keeps its rule set digest.
- Once any entry in the chain has labels, a `connect` or `icmp` entry without
  labels counts as `exfiltration` and `untrusted_input`. An entry for a host
  name must keep both, since other names can share its addresses, and so must
  an entry for port 53, since name lookups carry data both ways. Only an IP
  address on another port may have fewer.
- Once any entry in the chain has labels, every file entry that allows `write`,
  in every grant of the chain, must list `labels` too. Write `[]` for none, so
  an unlabeled place to write is always a choice you wrote down.
- A file label covers its path and everything under it. The folders above a
  labeled path cannot be removed, renamed or replaced by a link, and nothing can
  be renamed onto the labeled path itself. So a program that saves a labeled
  file by writing a copy and renaming it over the old one is refused: it has to
  write the file in place.
- No link may be made at a labeled path, inside a labeled folder, or in a
  folder above one, and no link may be moved into or out of such a place. A
  link there would send a later writer's data somewhere unlabeled. A folder
  can't be moved into or within a labeled place either, since it could hold
  such a link, and neither can a file with a second name (a hard link). Copy
  it in instead.
- A labeled folder that holds a file with a second name is refused before
  the agent starts, since the other name would carry none of the labels. The
  message names the first such file, says how many there are, and gives the
  command that fixes it: a copy of its own (`cp -p FILE FILE.copy && mv
  FILE.copy FILE`), or in a git clone that shares files with another,
  `git -C REPO repack -a -d && git -C REPO prune-packed`. If a file gets a
  second name during the run, it can no longer be opened under its labeled
  name.
- A link inside the folder that leads outside it is never refused. The
  kernel judges what is opened through a link by the place it leads to, with
  that place's own labels, so the link gives no way around them. Such links
  get a one-line warning that names up to three of them, and the run starts.
  This covers a Python `.venv` link or a dotfile link. A link whose target
  holds `..` is counted as leading out, even if it points to nothing yet.
- The same check looks for a second path to the folder's contents through a
  mount, and refuses only when the grant reaches that path with fewer labels
  than the folder has: a mount that shows the folder, a part of it, or a
  folder above it at a second path (a bind mount), and a mount inside the
  folder whose contents are shown at a second path too. A refusal names the
  place and its labels. The simplest fix is to label a folder that has no
  second path, or to narrow the grant so it doesn't reach the other path;
  unmounting is the last resort. On btrfs, a nested subvolume
  is part of the folder and is checked like any other folder in it. The
  check doesn't follow links while it walks. A folder with more than 200,000
  entries, or one it can't read whole, is refused, never checked in part.
- A labeled path must be written as the real path: one that goes through a
  link, a labeled file with a second name (a hard link), and a labeled path on
  a file system that can ignore letter case are refused before the agent starts.

The agent's standard input and output are open before it starts, so `vouch run`
counts them first: a terminal or `/dev/null` counts as nothing, a socket as
`untrusted_input` and `exfiltration`, a pipe or file you can read from as
`untrusted_input`, and one the agent writes to as `exfiltration` (for example
`vouch run ... | tee log`). A file handed in, as in `vouch run ... <
/data/customers.csv`, also counts the labels the grant gives its path, the same
as if the agent had opened it there. `vouch run` finds that path from the open
file and checks that it still leads to the same file. A file it can't tie to one
path counts as `private_data` too: one that was deleted, one with a second name
(a hard link), or one whose path now leads elsewhere or nowhere. So does a file
on a path the grant doesn't reach, since the agent could not have opened it
itself. A folder or a device handed in is judged the same way, by its path, so a
folder's names never reach the agent without the folder's labels. A shell
here-string or here-document (`<<<` or `<<`) often comes in as a small deleted
file in `/tmp` or `$TMPDIR`. It counts as `private_data` like any deleted file,
and `vouch run` says it looks like one: if it carries nothing private, say what
it carries with `--breaker-start`, for example `--breaker-start untrusted_input`.
`vouch run` names each stream and what it counted, for example `standard input is the file
'/data/customers.csv' (private_data, untrusted_input)`. If they carry
nothing that matters, pass `--breaker-start none`, or name what they carry, for
example `--breaker-start exfiltration`. A start with all three is refused.

Two things the count takes on trust. A terminal counts as nothing because a
person is at it. When a program drives the terminal instead (pexpect, `script`,
`docker run -t`, a CI runner or an agent harness), it carries input in and
output out, so pass `--breaker-start untrusted_input,exfiltration`. And the
agent's environment variables are not counted: a secret in one is already held
when the agent starts, so keep secrets out of the environment of a breaker run,
or give them through a labeled file instead.

In a run with labels, the agent cannot turn on a socket's error queue
(`IP_RECVERR`, `IPV6_RECVERR`), since network errors could bring in bytes from
anyone without being counted. It also cannot change its core dump limit, which is set
to "no dumps", so a crash cannot carry its memory out. Reports leave out the
agent's process name and number, and show file names below a rule's path and
addresses no rule names as a keyed hash, so the agent cannot use them to send
data out either.

File labels need BPF LSM. Without it, `vouch run` refuses to start, or with
`--kernel-optional` runs with the breaker off and says so. Labels on `connect`
and `icmp` entries alone work without BPF LSM.

The report's `kernel.breaker` holds `state` (the labels the tree held at the
end), `start` (what it started with) and `trips` (how many steps were refused).
The audit file's first line has `breaker` and `breakerStart`, and a decision
that changed the count or was refused has a `breaker` object with `before`,
`after` and, when refused, `refused`.

### The audit file

`--audit FILE` writes one JSON line for each allow or deny decision the kernel
makes, with the time, the process, the path or address, and the reason. The
first line says whether kernel enforcement was on, and the last line counts the
decisions. Like the report, the file has to sit outside every path the agent
can write.

The kernel queues allows and refusals separately, so a busy agent cannot push
a refusal out by filling the queue with allows. A queue can still fill up if
the agent makes decisions faster than they are written out. Nothing is lost
silently: the counts `unreportedAllows` and `unreportedDenials` in the last line
and in the report say how many decisions were made but not written.

If writing the audit file fails, for example because the disk is full,
`vouch run` says so and keeps watching the helper, and the report says
`"auditComplete": false` with the error. While every decision it received was
written, the report says `"auditComplete": true`.

### Checking the grant

A signature only shows that a grant is whole. It does not show who should be
allowed to set the agent's rules: anyone can make a key and sign a grant. So
`--grant` needs `--grant-issuer DID`, and `vouch run` refuses a root grant
that this DID did not issue. Later grants in a chain are tied to the root by
the delegatee each grant names.

`vouch run` also refuses a grant file that sits where the agent can write:
in the workspace, in a `--rw` path, in a path the grant itself lets the
agent write, or behind a symbolic link or bind mount into one of those
(every link on the way is followed). A grant file with a second hard link
is refused too. The agent could otherwise swap the grant for the next run.
A grant piped in on standard input (`--grant /dev/stdin`) has no file to
swap, so it passes. Keep grants in a folder the agent cannot reach,
such as `~/grants`.

For a grant you signed yourself for this one run, `--grant-any-issuer`
accepts a root grant from any issuer and a grant file anywhere, and says so
on the terminal. The report says whether the issuer was pinned:
`"issuerPinned": true` or `false`, under `kernel`.

`vouch run` checks every grant's signature and validity window. A grant that
carries a `credentialStatus` is also checked against its issuer's status list,
and the run stops if the grant is revoked or suspended, or if the list cannot
be read. On a machine with no network, `--grant-offline` skips the status
check, and the report says `"statusChecked": false`.

### When the kernel cannot do it

Loading kernel programs needs administrator rights, and file rules need a
kernel that runs BPF security programs (BPF LSM, with `bpf` in the `lsm=` boot
setting). With `--grant`, `vouch run` refuses to start the agent unless the
kernel enforces both the file and the connection rules, and says what is
missing.

`--kernel-optional` runs anyway with what the machine can do, and says so:

- no helper, or no administrator rights: the grant's rules are not enforced
  by the kernel. The Landlock fence governs files, and the system call filter
  does everything it does without BPF LSM (below);
- no BPF LSM: the grant's connection rules are enforced, its file rules are
  not. The Landlock fence governs files and keeps tracing, memory access and
  open files of processes outside the fence out of reach. The system call
  filter refuses Unix sockets other than connected pairs, listening, socket
  kinds other than TCP and UDP, io_uring, System V IPC, the kernel keyring
  and fanotify, and keeps limits, priority and scheduling to the agent's own
  process, and refuses changes of owner and extended attributes, and of mode
  and times by path, as said above. Signals to processes outside the tree
  are kept in only on Linux 6.12 and newer (Landlock ABI 6), and `inotify`
  can watch folders outside the fence, as said above.

A grant that fails its checks, or a rule set the helper refuses, always stops
the run with exit code 125.

### The agent runs as you, not as administrator

Kernel rules cannot hold back a process with administrator rights: it could
change the rule tables or load programs of its own. So with `--grant`,
`vouch run` refuses to start when it runs as root or holds capabilities.
Run `vouch run` as an ordinary user and give administrator rights to the
helper alone. `--allow-privileged-agent` turns the check off, for a machine
where you accept that the agent is not contained.

### The helper

The kernel side is a small Go program, `vouch-ebpf`, built from `ebpf/` in the
repository with `go build ./cmd/vouch-ebpf`. `vouch run` finds it through
`--ebpf-helper`, then the `VOUCH_EBPF_HELPER` environment variable, then your
`PATH`.

To give administrator rights to the helper alone, install it where only root
can change it and allow exactly one command in your sudo rules, with its
arguments, for example with `visudo -f /etc/sudoers.d/vouch-ebpf`:

```text
alice ALL=(root) NOPASSWD: /usr/local/bin/vouch-ebpf serve --events
```

Then point `vouch run` at it with
`VOUCH_EBPF_HELPER="sudo -n /usr/local/bin/vouch-ebpf"`. Do not allow the
helper's other commands through sudo; it refuses `compile` and
`--cgroup-parent` when started that way.

The helper moves exactly one process: a direct child of the `vouch run` that
started it, running as the same user. It runs in a session of its own and
ignores interrupt, hang-up and terminate signals, so Ctrl-C reaches
`vouch run`, which stops the agent first, and only then does the helper end
the agent's tree and stop. If the helper is killed outright, the kernel drops
its rules at once; `vouch run` sees the helper's output end, stops the agent
and its whole tree straight away, and the report says
`"enforced": false, "endedEarly": true`. The same happens if `vouch run`
cannot go on reading the helper. If the helper ends without confirming that
it ended the agent's tree, `vouch run` ends what is left of the tree itself,
and the report says `"enforced": false`.

To end the tree in one step, the helper gives your user write access to one
file, the `cgroup.kill` of the tree's top cgroup, and nothing else. Writing
it makes the kernel end every process in the tree at once, including any
process being started at that moment, so no process can slip away by
starting a new one. The agent runs as your user too, but its fence keeps it
away from the cgroup files, and writing that one would only end its own tree. On kernels
before 5.14, which have no `cgroup.kill`, `vouch run` ends the tree's
processes one by one, and the agent's own PID namespace (where it has one)
ends the rest.

The kernel's out-of-memory killer never picks the helper. The agent's tree
has limits of its own: at most three quarters of the machine's memory, and at
most 8,192 processes and threads. Neither is ever higher than the limits on
the cgroup `vouch run` itself runs in, or on any cgroup above it, so a user
slice with `MemoryMax=2G` gives the tree at most 2 GB too, although the tree
sits outside that slice. When the tree runs out of room under its
memory limit, the kernel ends one of the tree's own processes. The report
lists the limits under `limits`. Where the kernel's memory and pids
controllers cannot be turned on for the tree, `limits` says why, and the
tree runs without them.

## 9. Other systems

On a machine that cannot enforce the fence, `vouch run` stops with a message and
exit code 125. With `--allow-unfenced` it runs the command and the report says
`"fenced": false`, so anything that reads the report can tell the two apart.
With `--grant` as well, it also needs `--grant-without-landlock` (section 8).

## 10. Exit codes

| Code | Meaning |
|---|---|
| the command's own code | The command ran |
| 128 + N | The command was ended by signal N |
| 125 | The launcher refused the policy or the grant, or cannot enforce the fence |
| 126 | The command was found but could not be started |
| 127 | The command was not found |

A step the two-of-three breaker refuses (section 8) does not end the run: the
agent gets "operation not permitted", and the run ends with the command's own
code. A grant whose labels cannot be enforced, or a start with all three
labels, is refused before the command starts, with 125.
