# Fenced runs: `vouch run`

**Applies to:** `vouch.tools.fence`, the `vouch run` command
**Needs:** Linux 5.13 or newer with Landlock enabled

## 1. What it does

An agent runs code as you. Left alone, it can read anything you can read,
including the private keys that sign on its behalf.

`vouch run` starts the agent inside a fence. The Linux kernel then lets it reach
its workspace, the system folders a program needs to start, and the paths you
list. Opening, creating, writing, renaming and removing any other file is
refused by the kernel, for the agent and for every process it starts, for as
long as they live. Section 3 says exactly what else the fence refuses and what
it leaves open, such as the network.

The Vouch Protocol key store is always outside the fence. That is the Identity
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
open("/etc/passwd").read()                  # PermissionError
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

These stay open, and the agent can use them:

- the network. The agent can connect to any host and port over TCP and UDP,
  including services on this machine that listen on a TCP port, such as a
  database or a local web page;
- the mode and times of any file it can name, inside the fence or not,
  read-only paths such as a `--rx` toolchain included: `chmod`, `fchmod`,
  `utime` and `utimensat` work. So the agent could make one of your files
  readable to other users, or make `ssh` refuse a key whose mode it changed.
  Build tools, git, `python -m venv` and archivers need these calls, so the
  fence allows them;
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
  `gitChanged` in the report: check them before you run git there.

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

Pick the project folder as the workspace. Use `--protect` for other folders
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
files the agent changed (section 3).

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
create, rename and removal against the list. The list can be tightened later and never loosened, and every
child process inherits it.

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

## 8. Other systems

On a machine that cannot enforce the fence, `vouch run` stops with a message and
exit code 125. With `--allow-unfenced` it runs the command and the report says
`"fenced": false`, so anything that reads the report can tell the two apart.

## 9. Exit codes

| Code | Meaning |
|---|---|
| the command's own code | The command ran |
| 128 + N | The command was ended by signal N |
| 125 | The launcher refused the policy or cannot enforce the fence |
| 126 | The command was found but could not be started |
| 127 | The command was not found |
