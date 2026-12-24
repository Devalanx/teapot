#!/usr/bin/env python3
"""PreToolUse hook (Bash): route remote access and credentialed HTTP through Teapot.

This is guidance that catches common mistakes, not a security boundary.

Denies, with a message telling the model which Teapot tool to use:
  - ssh / scp / sftp / sshpass / mosh run as a command (any segment of a pipeline
    or chain, also after sudo/env/timeout/nice/nohup/exec/command)
  - rsync to or from a remote (host:path or -e ssh)
  - the same inside sh/bash/zsh -c, eval, env -S, xargs, find -exec/-execdir
  - git with an inline ssh command (-c core.sshCommand=..., GIT_SSH_COMMAND=, GIT_SSH=)
  - curl / wget / http(ie) sending credentials (Authorization, API-key/token
    headers, -u user:pass, --oauth2-bearer, headers or config read from a file)
    to a NON-local host (judged by the parsed URL hostname, not userinfo)

Allowed: ssh-keygen/ssh-add/ssh-keyscan, `teapot ssh ...`, git over ssh (including
ssh settings already in git config on disk), and credentialed curl to localhost /
127.0.0.0/8 / ::1 / *.localhost (local dev).
Fails open on malformed input so a hook bug never blocks unrelated commands.
"""
import ipaddress
import json
import re
import shlex
import sys
from urllib.parse import urlsplit

REMOTE_CMDS = {"ssh", "scp", "sftp", "sshpass", "mosh"}
WRAPPERS = {"sudo", "env", "nohup", "exec", "command", "time", "timeout", "nice", "stdbuf", "doas", "setsid"}
OPT_WITH_ARG = {"-u", "-g", "-h", "-p", "-C", "-U", "-r", "-t", "-s", "-k", "-n"}  # sudo/timeout/nice options that take a value
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "ash", "mksh", "fish"}
XARGS_OPT_WITH_ARG = {"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file", "--delimiter",
                      "--max-args", "--max-procs", "--max-chars", "--max-lines", "--replace", "--eof"}
FIND_EXEC = {"-exec", "-execdir", "-ok", "-okdir"}
HTTP_CMDS = {"curl", "wget", "http", "https", "httpie", "xh"}
CRED_HEADER = re.compile(r"(?i)\b(authorization|x-api-key|api[-_]?key|x-auth-token|x-access-token|private-token|cookie)\s*:")
GIT_SSH_ENV = re.compile(r"^GIT_SSH(_COMMAND)?=")
MAX_DEPTH = 6

TEAPOT_SSH = ("Blocked by teapot-guard: don't use raw {cmd} — it would put SSH credentials in your hands. "
              "Use the Teapot MCP tools instead: ssh_exec (commands; sudo:true for root, cwd for a directory), "
              "ssh_upload / ssh_download (file content), ssh_copy (scp: copy a local file to/from the server). Credentials are applied automatically. "
              "For a server not in list_services, call ssh_setup with host — Teapot asks the user for the login details in its window.")
TEAPOT_HTTP = ("Blocked by teapot-guard: this sends a credential to a remote API from the shell. "
               "Use the Teapot MCP tool `call` instead (auth is applied automatically and masked in the response). "
               "If you were given the secret, store it first with secret_set. If the API isn't in list_services, "
               "just make the `call` with a service name and env: Teapot opens its window for the user to add it "
               "(host, auth, token) and your call waits.")


def segments(cmd):
    """Split a shell line into simple-command segments. Quote-aware: separators
    inside quotes don't split. Command substitutions ($(...), `...`), even inside
    double quotes, are checked as their own lines."""
    lex = shlex.shlex(cmd.replace("\n", ";"), posix=True, punctuation_chars=";&|()")
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        tokens = list(lex)
    except ValueError:
        tokens = cmd.split()
    words = []
    for tok in tokens:
        if tok and all(c in ";&|()" for c in tok):
            if words:
                yield words
            words = []
            continue
        for m in re.finditer(r"\$\((.*)|`([^`]*)", tok):
            yield from segments(m.group(1) or m.group(2) or "")
        words.append(tok)
    if words:
        yield words


def split_words(s):
    try:
        return shlex.split(s)
    except ValueError:
        return s.split()


def strip_prefix(words):
    """Drop VAR=value assignments and wrapper commands (and their options) in front.
    Returns (assignments, remaining words). `env -S "cmd args"` is expanded in place."""
    assigns = []
    i = 0
    while i < len(words):
        w = words[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w):
            assigns.append(w)
            i += 1
        elif w.rsplit("/", 1)[-1] in WRAPPERS:
            is_env = w.rsplit("/", 1)[-1] == "env"
            i += 1
            while i < len(words) and (words[i].startswith("-") or re.match(r"^\d+(\.\d+)?[smhd]?$", words[i])):
                o = words[i]
                if is_env and o in ("-S", "--split-string") and i + 1 < len(words):
                    words = words[:i] + split_words(words[i + 1]) + words[i + 2:]
                elif is_env and o.startswith("--split-string="):
                    words = words[:i] + split_words(o.split("=", 1)[1]) + words[i + 1:]
                elif is_env and o.startswith("-S") and len(o) > 2:
                    words = words[:i] + split_words(o[2:]) + words[i + 1:]
                else:
                    i += 2 if o in OPT_WITH_ARG else 1
        else:
            break
    return assigns, words[i:]


# Teapot's own secrets on disk, and its console's credentials. Same OS user means
# the shell could read them directly — so any command that names them is refused,
# heredoc bodies included (a python/node script is just as able to open a file).
TEAPOT_FILES = re.compile(r"(?i)(\.config/teapot|TEAPOT_DIR|TEAPOT_PASSPHRASE|daemon\.env|vault\.bin|"
                          r"mcp-logs-teapot|x-teapot-token|/api/session|"
                          r"\.ssh/(id_|[^\s/'\"]*(_key|\.pem|\.key)\b))")
TEAPOT_FILE_MSG = ("Blocked by teapot-guard: this touches Teapot's vault/passphrase, its console "
                   "credentials, or private SSH keys. Those are for Teapot only — use Teapot's MCP tools.")


CRED_FLAGS = {"-u", "--user", "--oauth2-bearer", "--password", "--http-password", "--proxy-user", "-a", "--auth"}
# Options whose next argument is a value, not a URL (curl / wget / httpie).
HTTP_OPT_WITH_ARG = {
    "-H", "--header", "-u", "--user", "-d", "--data", "--data-raw", "--data-binary", "--data-ascii",
    "--data-urlencode", "--json", "-F", "--form", "--form-string", "-X", "--request", "-o", "--output",
    "-A", "--user-agent", "-e", "--referer", "-b", "--cookie", "-c", "--cookie-jar", "-T", "--upload-file",
    "-w", "--write-out", "-K", "--config", "-m", "--max-time", "--connect-timeout", "-x", "--proxy",
    "-U", "--proxy-user", "-a", "--auth", "--auth-type", "--oauth2-bearer", "--cacert", "--cert", "--key",
    "-E", "-r", "--range", "--resolve", "--connect-to", "-P", "--directory-prefix", "--retry",
    "--limit-rate", "--password", "--http-password", "--http-user", "--session", "--verify",
}


def sends_credential(args):
    for i, a in enumerate(args):
        nxt = args[i + 1] if i + 1 < len(args) else ""
        if CRED_HEADER.search(a) or a in CRED_FLAGS:
            return True
        if a.startswith(("--user=", "--oauth2-bearer=", "--password=", "--http-password=", "--auth=")):
            return True
        if a.startswith("-u") and len(a) > 2 and not a.startswith("--"):  # -uuser:pass
            return True
        # Headers or a whole config read from a file may carry a credential we can't see.
        if a in ("-H", "--header") and nxt.startswith("@"):
            return True
        if a.startswith(("-H@", "--header=@", "--config=")):
            return True
        if a in ("-K", "--config") or (a.startswith("-K") and len(a) > 2):
            return True
    return False


def is_local_url(a):
    """Judge locality by the parsed hostname only (userinfo like localhost:80@evil.com is ignored)."""
    try:
        host = (urlsplit(a if "://" in a else "http://" + a).hostname or "").lower()
    except ValueError:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def url_args(prog, args):
    """Positional (non-option, non-option-value) arguments: the URLs."""
    out = []
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            skip = a in HTTP_OPT_WITH_ARG
            continue
        if re.search(r"\s", a):
            continue
        if prog in ("http", "https", "httpie", "xh"):
            if re.match(r"^[A-Z]+$", a):  # METHOD
                continue
            return [a]  # httpie: first positional is the URL, the rest are request items
        out.append(a)
    return out


def all_local(prog, args):
    """True when every URL the command names is local (dev servers are fine)."""
    urls = url_args(prog, args)
    return bool(urls) and all(is_local_url(a) for a in urls)


def check(cmd, depth=0):
    if depth > MAX_DEPTH:
        return None
    for seg in segments(cmd):
        reason = check_words(seg, depth)
        if reason:
            return reason
    return None


def git_inline_ssh(args):
    for i, a in enumerate(args):
        if a == "-c":
            val = args[i + 1] if i + 1 < len(args) else ""
        elif a.startswith("-c"):
            val = a[2:]
        elif a.startswith("--config-env="):
            val = a.split("=", 1)[1]
        elif a == "--config-env":
            val = args[i + 1] if i + 1 < len(args) else ""
        else:
            continue
        if val.lower().startswith("core.sshcommand="):
            return True
    return False


def check_words(seg, depth):
    if depth > MAX_DEPTH:
        return None
    assigns, words = strip_prefix(seg)
    if any(GIT_SSH_ENV.match(a) for a in assigns):
        return TEAPOT_SSH.format(cmd="ssh via GIT_SSH_COMMAND/GIT_SSH")
    if not words:
        return None
    prog = words[0].rsplit("/", 1)[-1]
    args = words[1:]
    if prog in REMOTE_CMDS:
        return TEAPOT_SSH.format(cmd=prog)
    if prog == "export" and any(GIT_SSH_ENV.match(a) for a in args):
        return TEAPOT_SSH.format(cmd="ssh via GIT_SSH_COMMAND/GIT_SSH")
    if prog == "git" and git_inline_ssh(args):
        return TEAPOT_SSH.format(cmd="ssh via git -c core.sshCommand")
    if prog in SHELLS:
        for i, a in enumerate(args):
            if not a.startswith("-"):
                break  # a script file, not -c
            if not a.startswith("--") and "c" in a[1:]:
                if i + 1 < len(args):
                    return check(args[i + 1], depth + 1)
                break
    if prog == "eval":
        return check(" ".join(args), depth + 1)
    if prog == "xargs":
        i = 0
        while i < len(args) and args[i].startswith("-"):
            i += 2 if args[i] in XARGS_OPT_WITH_ARG else 1
        if i < len(args):
            return check_words(args[i:], depth + 1)
    if prog == "find":
        i = 0
        while i < len(args):
            if args[i] in FIND_EXEC:
                j = i + 1
                while j < len(args) and args[j] not in (";", "\\;", "+"):
                    j += 1
                reason = check_words(args[i + 1:j], depth + 1)
                if reason:
                    return reason
                i = j
            i += 1
    if prog == "rsync":
        remote = any(re.match(r"^([^/\s]+@)?[A-Za-z0-9.\-\[\]]+:", a) and not a.startswith("-") for a in args)
        via_ssh = any(a in ("-e", "--rsh") or a.startswith(("--rsh=", "-essh")) for a in args)
        if remote or via_ssh:
            return TEAPOT_SSH.format(cmd="rsync over ssh")
    if prog in HTTP_CMDS and sends_credential(args) and not all_local(prog, args):
        return TEAPOT_HTTP
    return None


def main():
    try:
        data = json.load(sys.stdin)
        cmd = (data.get("tool_input") or {}).get("command") or ""
    except Exception:
        return 0
    # Heredoc bodies are data (scripts, docs) fed to a program, not commands run by
    # this shell: drop them so text that mentions ssh doesn't trip the guard.
    # ponytail: an unquoted heredoc's $(...) would expand and is no longer checked.
    if TEAPOT_FILES.search(cmd):
        reason = TEAPOT_FILE_MSG
    else:
        reason = None
    cmd = re.sub(r"<<-?\s*(['\"]?)(\w+)\1([^\n]*)\n.*?\n[ \t]*\2[ \t]*(?=\n|$)", r"<<\2\3", cmd, flags=re.S)
    reason = reason or check(cmd)
    if reason:
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
