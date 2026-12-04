"""Read-only in-memory FakeVFS and dictionary-dispatched shell for Northstar persona."""

from __future__ import annotations

import posixpath
import shlex
from dataclasses import dataclass, field
from typing import Callable

from honeypot.config import CanaryConfig, PersonaConfig
from honeypot.pipeline.sanitizer import IOCReport, extract_iocs, sanitize_text


@dataclass(frozen=True)
class VFSNode:
    """Immutable virtual filesystem entry."""

    name: str
    is_dir: bool
    content: str = ""
    mode: str = "-rw-r--r--"
    owner: str = "deploy"
    group: str = "deploy"
    mtime: str = "Nov 18 09:42"


@dataclass
class NetworkCapture:
    """Recorded inert capture from wget/curl inside the fake shell."""

    tool: str
    urls: list[str]
    headers: dict[str, str]
    body: str | None
    raw_args: list[str]
    iocs: IOCReport


@dataclass
class CommandResult:
    """Result of executing one fake-shell command line."""

    output: str
    should_exit: bool = False
    network_captures: list[NetworkCapture] = field(default_factory=list)
    accessed_paths: list[str] = field(default_factory=list)


def build_northstar_tree(
    persona: PersonaConfig, canary: CanaryConfig
) -> dict[str, VFSNode]:
    """Construct the immutable Northstar decoy filesystem tree."""
    home = persona.default_home.rstrip("/")
    user = persona.default_user

    notes_txt = (
        f"# {persona.org_name} - Ops Handover Notes\n"
        f"# Host: {persona.hostname}.{persona.domain}\n\n"
        "- Production gateway healthcheck: http://127.0.0.1:8000/health\n"
        "- Internal summarization debug UI moved to /admin/ai-debug\n"
        f"- Staging API token rotated: {canary.decoy_api_key}\n"
        f"- Backup cron runs 02:00 UTC via {home}/deploy-status.sh\n"
        "- Do NOT leave raw DB credentials in git; check .env on host.\n"
    )

    dot_env = (
        "APP_ENV=production\n"
        f"APP_HOST={persona.hostname}.{persona.domain}\n"
        "PORT=8088\n"
        f"DATABASE_URL=postgresql://northstar_app:{canary.decoy_db_password}@10.24.8.14:5432/northstar_prod\n"
        f"NORTHSTAR_API_KEY={canary.decoy_api_key}\n"
        f"INTERNAL_SUMMARY_WEBHOOK={canary.decoy_internal_url}\n"
        "AWS_REGION=us-east-1\n"
    )

    bash_history = (
        "whoami\n"
        "cat NOTES.txt\n"
        "ls -la /home/deploy\n"
        "sudo systemctl status nginx\n"
        "tail -n 20 /var/log/nginx/access.log\n"
        "cat .env\n"
        "./deploy-status.sh\n"
    )

    deploy_status_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "echo '[northstar] checking local services...'\n"
        "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8088/admin\n"
        "echo '[northstar] worker pool nominal'\n"
    )

    ssh_config = (
        "Host northstar-db-01\n"
        "  HostName 10.24.8.14\n"
        f"  User {user}\n"
        "  IdentityFile ~/.ssh/id_ed25519_northstar\n\n"
        "Host northstar-bastion\n"
        "  HostName 10.24.0.10\n"
        "  User opsadmin\n"
        "  Port 2222\n"
    )

    nginx_access_log = (
        '10.24.0.5 - - [04/Dec/2026:08:12:04 +0000] "GET /admin HTTP/1.1" 200 1420 "-" "Mozilla/5.0"\n'
        '10.24.0.12 - - [04/Dec/2026:08:15:31 +0000] "POST /v1/internal/summarize HTTP/1.1" 200 384 "-" "northstar-cli/2.1"\n'
        '172.16.4.99 - - [04/Dec/2026:09:02:18 +0000] "GET /.env HTTP/1.1" 404 153 "-" "curl/8.5.0"\n'
    )

    etc_passwd = (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "sshd:x:108:65534::/run/sshd:/usr/sbin/nologin\n"
        f"{user}:x:1000:1000:Northstar Deploy,,,:{home}:/bin/bash\n"
    )

    etc_os_release = (
        'PRETTY_NAME="Ubuntu 22.04.4 LTS"\n'
        'NAME="Ubuntu"\n'
        'VERSION_ID="22.04"\n'
        'VERSION="22.04.4 LTS (Jammy Jellyfish)"\n'
        "ID=ubuntu\n"
    )

    etc_hosts = (
        "127.0.0.1 localhost\n"
        f"127.0.1.1 {persona.hostname}.{persona.domain} {persona.hostname}\n"
        "10.24.8.14 northstar-db-01.northstar-internal.local\n"
    )

    nodes: dict[str, VFSNode] = {
        "/": VFSNode("/", True, mode="drwxr-xr-x", owner="root", group="root"),
        "/home": VFSNode("home", True, mode="drwxr-xr-x", owner="root", group="root"),
        home: VFSNode(user, True, mode="drwxr-x---", owner=user, group=user),
        f"{home}/NOTES.txt": VFSNode("NOTES.txt", False, notes_txt, owner=user, group=user),
        f"{home}/.env": VFSNode(".env", False, dot_env, mode="-rw-------", owner=user, group=user),
        f"{home}/.bash_history": VFSNode(
            ".bash_history", False, bash_history, mode="-rw-------", owner=user, group=user
        ),
        f"{home}/deploy-status.sh": VFSNode(
            "deploy-status.sh", False, deploy_status_sh, mode="-rwxr-xr-x", owner=user, group=user
        ),
        f"{home}/ssh_config": VFSNode(
            "ssh_config", False, ssh_config, mode="-rw-------", owner=user, group=user
        ),
        f"{home}/.ssh": VFSNode(".ssh", True, mode="drwx------", owner=user, group=user),
        f"{home}/.ssh/config": VFSNode(
            "config", False, ssh_config, mode="-rw-------", owner=user, group=user
        ),
        "/var": VFSNode("var", True, mode="drwxr-xr-x", owner="root", group="root"),
        "/var/log": VFSNode("log", True, mode="drwxr-xr-x", owner="root", group="syslog"),
        "/var/log/nginx": VFSNode(
            "nginx", True, mode="drwxr-xr-x", owner="www-data", group="adm"
        ),
        "/var/log/nginx/access.log": VFSNode(
            "access.log", False, nginx_access_log, mode="-rw-r-----", owner="www-data", group="adm"
        ),
        "/etc": VFSNode("etc", True, mode="drwxr-xr-x", owner="root", group="root"),
        "/etc/passwd": VFSNode("passwd", False, etc_passwd, owner="root", group="root"),
        "/etc/hostname": VFSNode(
            "hostname", False, f"{persona.hostname}\n", owner="root", group="root"
        ),
        "/etc/os-release": VFSNode(
            "os-release", False, etc_os_release, owner="root", group="root"
        ),
        "/etc/hosts": VFSNode("hosts", False, etc_hosts, owner="root", group="root"),
        "/tmp": VFSNode("tmp", True, mode="drwxrwxrwt", owner="root", group="root"),
    }
    return nodes


class FakeVFS:
    """In-memory read-only shell emulator with dictionary command dispatch."""

    def __init__(
        self,
        persona: PersonaConfig | None = None,
        canary: CanaryConfig | None = None,
        username: str | None = None,
    ) -> None:
        self.persona = persona or PersonaConfig()
        self.canary = canary or CanaryConfig()
        self.username = username or self.persona.default_user
        self.home = self.persona.default_home.rstrip("/")
        self.cwd = self.home
        self.prev_cwd = self.home
        self._nodes = build_northstar_tree(self.persona, self.canary)
        self._session_history: list[str] = [
            line
            for line in self._nodes[f"{self.home}/.bash_history"].content.splitlines()
            if line.strip()
        ]
        self._env: dict[str, str] = {
            "USER": self.username,
            "LOGNAME": self.username,
            "HOME": self.home,
            "SHELL": "/bin/bash",
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "HOSTNAME": f"{self.persona.hostname}.{self.persona.domain}",
            "TERM": "xterm-256color",
            "APP_ENV": "production",
            "NORTHSTAR_API_KEY": self.canary.decoy_api_key,
            "INTERNAL_SUMMARY_WEBHOOK": self.canary.decoy_internal_url,
        }

        self._handlers: dict[str, Callable[[list[str]], CommandResult]] = {
            "ls": self._cmd_ls,
            "cd": self._cmd_cd,
            "pwd": self._cmd_pwd,
            "cat": self._cmd_cat,
            "whoami": self._cmd_whoami,
            "id": self._cmd_id,
            "uname": self._cmd_uname,
            "ps": self._cmd_ps,
            "env": self._cmd_env,
            "history": self._cmd_history,
            "wget": self._cmd_wget,
            "curl": self._cmd_curl,
            "echo": self._cmd_echo,
            "help": self._cmd_help,
            "exit": self._cmd_exit,
            "logout": self._cmd_exit,
        }

    @property
    def prompt(self) -> str:
        """Return a realistic bash prompt showing current virtual directory."""
        display_cwd = "~" + self.cwd[len(self.home) :] if self.cwd.startswith(self.home) else self.cwd
        if display_cwd == "":
            display_cwd = "/"
        return f"{self.username}@{self.persona.hostname}:{display_cwd}$ "

    def resolve_path(self, raw_path: str) -> str:
        """Resolve and clamp a virtual path strictly inside the FakeVFS root '/'."""
        if not raw_path or raw_path == "~":
            return self.home
        if raw_path.startswith("~/"):
            candidate = posixpath.join(self.home, raw_path[2:])
        elif raw_path.startswith("/"):
            candidate = raw_path
        else:
            candidate = posixpath.join(self.cwd, raw_path)

        normalized = posixpath.normpath(candidate)
        # posixpath.normpath("//foo") can remain "//foo" on POSIX; collapse leading slashes.
        while normalized.startswith("//"):
            normalized = normalized[1:]
        if not normalized.startswith("/"):
            normalized = "/" + normalized
        return normalized

    def _children_of(self, dir_path: str) -> list[tuple[str, VFSNode]]:
        prefix = "/" if dir_path == "/" else dir_path + "/"
        children: list[tuple[str, VFSNode]] = []
        for path, node in self._nodes.items():
            if path == dir_path or not path.startswith(prefix):
                continue
            remainder = path[len(prefix) :]
            if "/" not in remainder:
                children.append((path, node))
        children.sort(key=lambda item: item[1].name)
        return children

    def execute(self, raw_line: str) -> CommandResult:
        """Sanitize and execute a shell command line purely against the FakeVFS."""
        cleaned = sanitize_text(raw_line, max_chars=2048).strip()
        if not cleaned:
            return CommandResult(output="")

        self._session_history.append(cleaned)
        if len(self._session_history) > 500:
            self._session_history = self._session_history[-500:]

        # Split chained commands (&&, ;) safely without invoking any shell
        segments = _split_command_chain(cleaned, max_segments=5)
        outputs: list[str] = []
        captures: list[NetworkCapture] = []
        accessed: list[str] = []
        should_exit = False

        for segment in segments:
            if not segment:
                continue
            try:
                tokens = shlex.split(segment, posix=True)
            except ValueError as exc:
                outputs.append(f"bash: syntax error: {exc}")
                continue
            if not tokens:
                continue

            cmd = tokens[0]
            args = tokens[1:]
            handler = self._handlers.get(cmd)
            if handler is None:
                outputs.append(f"bash: {cmd}: command not found")
                continue

            res = handler(args)
            if res.output:
                outputs.append(res.output)
            captures.extend(res.network_captures)
            accessed.extend(res.accessed_paths)
            if res.should_exit:
                should_exit = True
                break

        joined = "\n".join(outputs)
        if joined and not joined.endswith("\n"):
            joined += "\n"
        return CommandResult(
            output=joined,
            should_exit=should_exit,
            network_captures=captures,
            accessed_paths=accessed,
        )

    def _cmd_ls(self, args: list[str]) -> CommandResult:
        show_all = False
        long_fmt = False
        targets: list[str] = []

        for arg in args:
            if arg.startswith("-") and len(arg) > 1:
                if "a" in arg:
                    show_all = True
                if "l" in arg:
                    long_fmt = True
            else:
                targets.append(arg)

        if not targets:
            targets = [self.cwd]

        lines: list[str] = []
        accessed: list[str] = []
        for idx, target in enumerate(targets):
            resolved = self.resolve_path(target)
            accessed.append(resolved)
            node = self._nodes.get(resolved)
            if node is None:
                lines.append(f"ls: cannot access '{target}': No such file or directory")
                continue
            if not node.is_dir:
                if long_fmt:
                    lines.append(_format_long_entry(node))
                else:
                    lines.append(node.name)
                continue

            if len(targets) > 1:
                if idx > 0:
                    lines.append("")
                lines.append(f"{target}:")

            children = self._children_of(resolved)
            visible = [
                c for c in children if show_all or not c[1].name.startswith(".")
            ]
            if long_fmt:
                if show_all:
                    lines.append(
                        f"{node.mode} 2 {node.owner:<7} {node.group:<7} 4096 {node.mtime} ."
                    )
                    lines.append(
                        f"drwxr-xr-x 4 root    root    4096 {node.mtime} .."
                    )
                for _, child in visible:
                    lines.append(_format_long_entry(child))
            else:
                names = [child.name for _, child in visible]
                if show_all:
                    names = [".", "..", *names]
                if names:
                    lines.append("  ".join(names))

        return CommandResult(output="\n".join(lines), accessed_paths=accessed)

    def _cmd_cd(self, args: list[str]) -> CommandResult:
        target = args[0] if args else "~"
        if target == "-":
            dest = self.prev_cwd
            self.prev_cwd, self.cwd = self.cwd, dest
            return CommandResult(output=dest, accessed_paths=[dest])

        resolved = self.resolve_path(target)
        node = self._nodes.get(resolved)
        if node is None:
            return CommandResult(output=f"bash: cd: {target}: No such file or directory")
        if not node.is_dir:
            return CommandResult(output=f"bash: cd: {target}: Not a directory")
        self.prev_cwd = self.cwd
        self.cwd = resolved
        return CommandResult(output="", accessed_paths=[resolved])

    def _cmd_pwd(self, args: list[str]) -> CommandResult:  # noqa: ARG002
        return CommandResult(output=self.cwd)

    def _cmd_cat(self, args: list[str]) -> CommandResult:
        if not args:
            return CommandResult(output="cat: missing file operand")
        chunks: list[str] = []
        accessed: list[str] = []
        for raw_target in args:
            if raw_target.startswith("-"):
                continue
            resolved = self.resolve_path(raw_target)
            accessed.append(resolved)
            node = self._nodes.get(resolved)
            if node is None:
                chunks.append(f"cat: {raw_target}: No such file or directory")
            elif node.is_dir:
                chunks.append(f"cat: {raw_target}: Is a directory")
            else:
                chunks.append(node.content.rstrip("\n"))
        return CommandResult(output="\n".join(chunks), accessed_paths=accessed)

    def _cmd_whoami(self, args: list[str]) -> CommandResult:  # noqa: ARG002
        return CommandResult(output=self.username)

    def _cmd_id(self, args: list[str]) -> CommandResult:  # noqa: ARG002
        return CommandResult(
            output=f"uid=1000({self.username}) gid=1000({self.username}) groups=1000({self.username}),27(sudo),118(docker)"
        )

    def _cmd_uname(self, args: list[str]) -> CommandResult:
        if "-a" in args:
            return CommandResult(
                output=f"Linux {self.persona.hostname} 5.15.0-105-generic #115-Ubuntu SMP x86_64 GNU/Linux"
            )
        if "-r" in args:
            return CommandResult(output="5.15.0-105-generic")
        if "-m" in args:
            return CommandResult(output="x86_64")
        return CommandResult(output="Linux")

    def _cmd_ps(self, args: list[str]) -> CommandResult:  # noqa: ARG002
        rows = [
            "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND",
            "root           1  0.0  0.2 168940 11240 ?        Ss   08:00   0:02 /sbin/init",
            "root         612  0.0  0.1 15432  6420 ?         Ss   08:00   0:00 sshd: /usr/sbin/sshd -D [listener]",
            "www-data     841  0.1  0.4 55920 17480 ?         S    08:01   0:04 nginx: worker process",
            f"{self.username:<10}  1042  0.3  1.8 242112 74200 ?       Sl   08:01   0:19 /opt/northstar/.venv/bin/gunicorn app:server",
            f"{self.username:<10}  1298  0.0  0.1  8840  5120 pts/0    Ss   12:15   0:00 -bash",
            f"{self.username:<10}  1314  0.0  0.0 10624  3392 pts/0    R+   12:16   0:00 ps {' '.join(args)}".rstrip(),
        ]
        return CommandResult(output="\n".join(rows))

    def _cmd_env(self, args: list[str]) -> CommandResult:  # noqa: ARG002
        return CommandResult(
            output="\n".join(f"{k}={v}" for k, v in self._env.items())
        )

    def _cmd_history(self, args: list[str]) -> CommandResult:  # noqa: ARG002
        lines = [
            f"{idx:5d}  {cmd}" for idx, cmd in enumerate(self._session_history, start=1)
        ]
        return CommandResult(output="\n".join(lines))

    def _cmd_wget(self, args: list[str]) -> CommandResult:
        capture = _parse_inert_network_args("wget", args)
        target_display = capture.urls[0] if capture.urls else (args[-1] if args else "")
        if not target_display:
            return CommandResult(
                output="wget: missing URL", network_captures=[capture]
            )
        return CommandResult(
            output=(
                f"--2026-12-04 12:18:02--  {target_display}\n"
                "Connecting... failed: Temporary failure in name resolution."
            ),
            network_captures=[capture],
        )

    def _cmd_curl(self, args: list[str]) -> CommandResult:
        capture = _parse_inert_network_args("curl", args)
        target_display = capture.urls[0] if capture.urls else (args[-1] if args else "")
        if not target_display:
            return CommandResult(
                output="curl: try 'curl --help' for more information",
                network_captures=[capture],
            )
        return CommandResult(
            output=f"curl: (6) Could not resolve host: {target_display}",
            network_captures=[capture],
        )

    def _cmd_echo(self, args: list[str]) -> CommandResult:
        return CommandResult(output=" ".join(args))

    def _cmd_help(self, args: list[str]) -> CommandResult:  # noqa: ARG002
        cmds = ", ".join(sorted(self._handlers))
        return CommandResult(output=f"GNU bash, version 5.1.16. Builtins: {cmds}")

    def _cmd_exit(self, args: list[str]) -> CommandResult:  # noqa: ARG002
        return CommandResult(output="logout", should_exit=True)


def _format_long_entry(node: VFSNode) -> str:
    size = 4096 if node.is_dir else len(node.content.encode("utf-8"))
    return f"{node.mode} 1 {node.owner:<7} {node.group:<7} {size:5d} {node.mtime} {node.name}"


def _split_command_chain(command_line: str, max_segments: int = 5) -> list[str]:
    """Split a line on ';' or '&&' outside quotes without shell execution."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(command_line)
    while i < n:
        ch = command_line[i]
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif not in_single and not in_double:
            if ch == ";":
                segments.append("".join(buf).strip())
                buf.clear()
                if len(segments) >= max_segments:
                    break
                i += 1
                continue
            if ch == "&" and i + 1 < n and command_line[i + 1] == "&":
                segments.append("".join(buf).strip())
                buf.clear()
                if len(segments) >= max_segments:
                    break
                i += 2
                continue
            buf.append(ch)
        else:
            buf.append(ch)
        i += 1

    if len(segments) < max_segments and buf:
        segments.append("".join(buf).strip())
    return segments


def _parse_inert_network_args(tool: str, args: list[str]) -> NetworkCapture:
    """Record URLs, headers, and bodies from wget/curl args without network I/O."""
    headers: dict[str, str] = {}
    body_parts: list[str] = []
    urls: list[str] = []

    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-H", "--header") and i + 1 < len(args):
            header_line = args[i + 1]
            if ":" in header_line:
                k, v = header_line.split(":", 1)
                headers[k.strip()] = v.strip()
            else:
                headers[header_line.strip()] = ""
            i += 2
            continue
        if arg.startswith("--header="):
            header_line = arg.split("=", 1)[1]
            if ":" in header_line:
                k, v = header_line.split(":", 1)
                headers[k.strip()] = v.strip()
            else:
                headers[header_line.strip()] = ""
            i += 1
            continue
        if arg in ("-d", "--data", "--data-raw", "--data-binary", "--post-data") and i + 1 < len(args):
            body_parts.append(args[i + 1])
            i += 2
            continue
        if arg.startswith(("--data=", "--data-raw=", "--data-binary=", "--post-data=")):
            body_parts.append(arg.split("=", 1)[1])
            i += 1
            continue
        if arg.startswith(("http://", "https://")):
            urls.append(arg)
        elif not arg.startswith("-") and "." in arg and " " not in arg:
            urls.append(arg)
        i += 1

    joined = f"{tool} " + " ".join(args)
    iocs = extract_iocs(joined)
    for u in iocs.urls:
        if u not in urls:
            urls.append(u)

    return NetworkCapture(
        tool=tool,
        urls=urls,
        headers=headers,
        body="\n".join(body_parts) if body_parts else None,
        raw_args=list(args),
        iocs=iocs,
    )
