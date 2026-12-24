#!/usr/bin/env python3
"""PreToolUse hook (Bash): route remote access and credentialed HTTP through Teapot.

Denies, with a message telling the model which Teapot tool to use:
  - ssh / scp / sftp / sshpass / mosh run as a command (any segment of a pipeline
    or chain, also after sudo/env/timeout/nohup/exec/command)
  - rsync to or from a remote (host:path or -e ssh)
  - curl / wget / http(ie) sending credentials (Authorization, API-key/token
    headers, -u user:pass, --oauth2-bearer) to a NON-local host

Allowed: ssh-keygen/ssh-add/ssh-keyscan, `teapot ssh ...`, git over ssh, and
credentialed curl to localhost / 127.0.0.1 / ::1 / *.localhost (local dev).
Fails open on malformed input so a hook bug never blocks unrelated commands.
"""
import json
import re
import shlex
import sys

REMOTE_CMDS = {"ssh", "scp", "sftp", "sshpass", "mosh"}
WRAPPERS = {"sudo", "env", "nohup", "exec", "command", "time", "timeout", "nice", "stdbuf", "doas"}
OPT_WITH_ARG = {"-u", "-g", "-h", "-p", "-C", "-U", "-r", "-t", "-s", "-k", "-n"}  # sudo/timeout/nice options that take a value
HTTP_CMDS = {"curl", "wget", "http", "https", "httpie", "xh"}
CRED_HEADER = re.compile(r"(?i)\b(authorization|x-api-key|api[-_]?key|x-auth-token|x-access-token|private-token|cookie)\s*:")
LOCAL_HOST = re.compile(r"(?i)^(https?://)?(localhost|127\.\d+\.\d+\.\d+|\[::1\]|[^/:]+\.localhost)([:/]|$)")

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


def strip_prefix(words):
    """Drop VAR=value assignments and wrapper commands (and their options) in front."""
    i = 0
    while i < len(words):
        w = words[i]
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", w):
            i += 1
        elif w.rsplit("/", 1)[-1] in WRAPPERS:
            i += 1
            while i < len(words) and (words[i].startswith("-") or re.match(r"^\d+[smhd]?$", words[i])):
                i += 2 if words[i] in OPT_WITH_ARG else 1
        else:
            break
    return words[i:]


# Teapot's own secrets on disk, and its console's credentials. Same OS user means
# the shell could read them directly — so any command that names them is refused,
# heredoc bodies included (a python/node script is just as able to open a file).
TEAPOT_FILES = re.compile(r"(?i)(\.config/teapot|TEAPOT_DIR|TEAPOT_PASSPHRASE|daemon\.env|vault\.bin|"
                          r"mcp-logs-teapot|x-teapot-token|/api/session|"
                          r"\.ssh/(id_|[^\s/'\"]*(_key|\.pem|\.key)\b))")
TEAPOT_FILE_MSG = ("Blocked by teapot-guard: this touches Teapot's vault/passphrase, its console "
                   "credentials, or private SSH keys. Those are for Teapot only — use Teapot's MCP tools.")


CRED_FLAGS = {"-u", "--user", "--oauth2-bearer", "--password", "--http-password", "--proxy-user", "-a", "--auth"}


def sends_credential(args):
    for a in args:
        if CRED_HEADER.search(a) or a in CRED_FLAGS:
            return True
        if a.startswith(("--user=", "--oauth2-bearer=", "--password=", "--http-password=", "--auth=")):
            return True
        if a.startswith("-u") and len(a) > 2 and not a.startswith("--"):  # -uuser:pass
            return True
    return False


def all_local(args):
    """True when every URL the command names is local (dev servers are fine)."""
    urls = [a for a in args if not a.startswith("-") and ("://" in a or LOCAL_HOST.match(a))]
    return bool(urls) and all(LOCAL_HOST.match(a) for a in urls)


def check(cmd):
    for seg in segments(cmd):
        words = strip_prefix(seg)
        if not words:
            continue
        prog = words[0].rsplit("/", 1)[-1]
        args = words[1:]
        if prog in REMOTE_CMDS:
            return TEAPOT_SSH.format(cmd=prog)
        if prog == "rsync":
            remote = any(re.match(r"^([^/\s]+@)?[A-Za-z0-9.\-\[\]]+:", a) and not a.startswith("-") for a in args)
            via_ssh = any(a in ("-e", "--rsh") or a.startswith(("--rsh=", "-essh")) for a in args)
            if remote or via_ssh:
                return TEAPOT_SSH.format(cmd="rsync over ssh")
        if prog in HTTP_CMDS and sends_credential(args) and not all_local(args):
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
