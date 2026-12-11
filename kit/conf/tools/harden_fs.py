#!/usr/bin/env python3
"""Idempotent config transforms for the VPS hardening plan.

Python 3.6 compatible (Ubuntu 18.04 ships 3.6): no PEP 563 future import, no
PEP 604 unions, no dict ordering assumptions.

Every subcommand takes --root so the exact production logic can be rehearsed on a
copy of /etc (scripts/rehearse.sh) before it touches a live server.

Subcommands
  default-server-strip   remove "default_server" from every enabled vhost except
                         00-default-deny.conf (nginx allows exactly one per addr:port)
  blocklist-include      add 'include snippets/blocklist.conf;' to each server block
  fail2ban-defaults      set bantime/findtime/maxretry (+ignoreip) in jail.local [DEFAULT]
  fail2ban-append        append the jail sections from a file, once
  sshd-apply             merge key/value pairs into sshd_config (18.04 has no drop-in)
"""
from typing import List, Optional

import argparse
import glob
import os
import re
import shutil
import sys

SKIP_VHOST = "00-default-deny.conf"


def _server_files(root):
    # type: (str) -> List[str]
    files = sorted(glob.glob(os.path.join(root, "etc/nginx/sites-enabled/*")))
    return [f for f in files if not re.search(r"\.(bak|orig|old|disabled)$", f)]


def _read(path):
    # type: (str) -> str
    # newline="" keeps CRLF intact: several stock vhosts are CRLF and a silent
    # LF conversion shows up as a whole-file rewrite.
    with open(path, "r", encoding="utf-8", errors="surrogateescape", newline="") as fh:
        return fh.read()


def _write(path, text, backup_suffix):
    # type: (str, str, str) -> None
    # Backup lives in a dot-directory, never next to the file: nginx loads every
    # file in sites-enabled/ (include has no extension filter), so a *.bak copy
    # left there becomes a live, conflicting vhost.
    bakdir = os.path.join(os.path.dirname(path), ".vps-backup")
    if not os.path.isdir(bakdir):
        os.makedirs(bakdir, mode=0o700)
    bak = os.path.join(bakdir, os.path.basename(path) + backup_suffix)
    if not os.path.exists(bak):
        shutil.copy2(path, bak)
    # Write-then-rename: atomic, keeps mode and breaks any hardlink to a backup copy
    # (editing through a hardlinked vhost would otherwise rewrite the backup too).
    tmp = path + ".vps-tmp"
    with open(tmp, "w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
        fh.write(text)
    shutil.copystat(path, tmp)
    os.replace(tmp, path)


def report(action, names):
    # type: (str, List[str]) -> int
    print("  %s: %s" % (action, ", ".join(names) if names else "degisiklik yok"))
    return 0


def default_server_strip(root):
    # type: (str) -> int
    changed = []
    for link in _server_files(root):
        if os.path.basename(link) == SKIP_VHOST:
            continue
        real = os.path.realpath(link)
        if not os.path.isfile(real):
            continue
        src = _read(real)
        if "default_server" not in src:
            continue
        new = re.sub(r"^([ \t]*listen\s+[^;#]*?)\s+default_server\b", r"\1", src, flags=re.M)
        if new != src:
            _write(real, new, ".bak-default-server")
            changed.append(os.path.basename(real))
    return report("default_server kaldirildi", changed)


def blocklist_include(root, include="snippets/blocklist.conf"):
    # type: (str, str) -> int
    """Insert the include after every "server {" line of every enabled vhost.

    Anchoring on "server {" (not on server_name) covers vhosts without a
    server_name, multi-server files, and CRLF files - all of which exist on a
    long-lived box. Line endings of the file are preserved.
    """
    changed, skipped = [], []
    for link in _server_files(root):
        if os.path.basename(link) == SKIP_VHOST:
            continue
        real = os.path.realpath(link)
        if not os.path.isfile(real):
            continue
        src = _read(real)
        if "blocklist.conf" in src:
            continue
        nl = "\r\n" if "\r\n" in src else "\n"
        # The \r must NOT be part of the match: consuming it and inserting "\r\n"
        # afterwards yields "\r\r\n" and an LF-only include line in a CRLF file
        # (mixed endings, and a spurious CR in diffs). Anchor with a lookahead.
        heads = list(re.finditer(r"^([ \t]*)server[ \t]*\{(?=[ \t]*\r?$)", src, flags=re.M))
        if not heads:
            skipped.append(os.path.basename(real))
            continue
        for m in reversed(heads):
            indent = m.group(1) + "    "
            src = src[:m.end()] + nl + indent + "include " + include + ";" + src[m.end():]
        _write(real, src, ".bak-blocklist")
        changed.append(os.path.basename(real))
    rc = report("blocklist include eklendi", changed)
    if skipped:
        print("  ! include eklenemedi (server blogu yok): %s" % ", ".join(skipped))
    return rc


def fail2ban_defaults(path, admin_ip=None, bantime="1d", findtime="1h", maxretry="5"):
    # type: (str, Optional[str], str, str, str) -> int
    src = _read(path) if os.path.exists(path) else ""
    # A plain str.partition("[DEFAULT]") matches the SAMPLE inside the stock
    # comment header ("# [DEFAULT]"), which pushes our keys above [INCLUDES] and
    # makes fail2ban abort with "File contains no section headers".
    head = re.search(r"^\[DEFAULT\][ \t]*\r?$", src, flags=re.M)
    if not head:
        src = "[DEFAULT]" + ("\r\n" if "\r\n" in src else "\n") + src
        head = re.search(r"^\[DEFAULT\][ \t]*\r?$", src, flags=re.M)
    rest = src[head.end():]
    nxt = re.search(r"^\[", rest, flags=re.M)
    body, tail = (rest[:nxt.start()], rest[nxt.start():]) if nxt else (rest, "")
    head_text, sep = src[:head.start()], src[head.start():head.end()]
    for key, value in (("bantime", bantime), ("findtime", findtime), ("maxretry", maxretry)):
        line = "%s = %s" % (key, value)
        pat = re.compile(r"^[ \t]*" + key + r"[ \t]*=.*$", flags=re.M)
        if pat.search(body):
            body = pat.sub(line, body, count=1)
        else:
            body = body.rstrip("\n") + "\n" + line + "\n"
    if admin_ip:
        line = "ignoreip = 127.0.0.1/8 ::1 " + admin_ip
        pat = re.compile(r"^[ \t]*ignoreip[ \t]*=.*$", flags=re.M)
        if pat.search(body):
            body = pat.sub(line, body, count=1)
        else:
            body = body.rstrip("\n") + "\n" + line + "\n"
    _write(path, head_text + sep + body + tail, ".bak-hardening")
    msg = "  [DEFAULT] guncellendi: bantime=%s findtime=%s maxretry=%s" % (bantime, findtime, maxretry)
    if admin_ip:
        msg += " ignoreip+=%s" % admin_ip
    print(msg)
    return 0


def fail2ban_append(jail_local, append_file):
    # type: (str, str) -> int
    src = _read(jail_local) if os.path.exists(jail_local) else ""
    with open(append_file, encoding="utf-8") as fh:
        extra = fh.read()
    # Split on section headers by hand: re.split() with a zero-width lookahead
    # raises ValueError on Python 3.6 (Ubuntu 18.04).
    heads = [(m.start(), m.group(1)) for m in re.finditer(r"^\[([^\]]+)\]", extra, flags=re.M)]
    added, replaced = [], []
    for i, (pos, name) in enumerate(heads):
        if name == "DEFAULT":
            continue
        end = heads[i + 1][0] if i + 1 < len(heads) else len(extra)
        block = extra[pos:end].strip("\n")
        # Stock jail.local already CONTAINS these sections (disabled), so a naive
        # "skip if header exists" leaves every jail switched off. Replace instead.
        existing = re.search(r"^\[%s\][^\[]*" % re.escape(name), src, flags=re.M)
        if existing:
            if existing.group(0).strip() != block:
                src = src[:existing.start()] + block + "\n" + src[existing.end():]
                replaced.append(name)
            continue
        src = src.rstrip("\n") + "\n\n" + block + "\n"
        added.append(name)
    if replaced:
        print("  jail guncellendi: %s" % ", ".join(replaced))
    _write(jail_local, src, ".bak-jails")
    return report("jail eklendi", added)


def stock_default_disable(root):
    # type: (str) -> int
    """Remove sites-enabled/default when it is the stock nginx welcome page.

    00-default-deny.conf takes over default_server, so the stock vhost would only
    add a duplicate server_name "_" warning.
    """
    removed = []
    for link in _server_files(root):
        if os.path.basename(link) != "default":
            continue
        real = os.path.realpath(link)
        if not os.path.isfile(real):
            continue
        src = _read(real)
        if "Welcome to nginx" not in src and "ssl-cert-snakeoil" not in src:
            print("  ! sites-enabled/default stok sayfa degil, DOKUNULMADI: %s" % real)
            continue
        keep = os.path.join(os.path.dirname(link), ".vps-backup")
        if not os.path.isdir(keep):
            os.makedirs(keep, mode=0o700)
        shutil.copy2(real, os.path.join(keep, "default.disabled"))
        os.remove(link)
        removed.append("default")
    return report("stok default vhost devre disi", removed)


def sshd_apply(hardening, target):
    # type: (str, str) -> int
    pairs = []
    for line in _read(hardening).splitlines():
        line = line.strip()
        if not line or line.startswith("#") or len(line.split(None, 1)) < 2:
            continue
        key, value = line.split(None, 1)
        pairs.append((key, value))
    src = _read(target)
    missing = []
    for key, value in pairs:
        # [^\r\n] instead of "." so an existing CRLF line keeps its \r.
        pat = re.compile(r"^[ \t]*" + re.escape(key) + r"[ \t]+[^\r\n]*", flags=re.I | re.M)
        if pat.search(src):
            src = pat.sub(key + " " + value, src, count=1)
        else:
            missing.append(key + " " + value)
    if missing:
        nl = "\r\n" if "\r\n" in src else "\n"
        block = nl.join(missing) + nl
        # sshd applies the directives after a Match line only to that match block.
        # Appending to the end of a config that ends with "Match User x" would make
        # the hardening apply to one user only - silently. Insert before the first
        # Match line instead.
        match = re.search(r"^[ \t]*Match[ \t]", src, flags=re.I | re.M)
        if match:
            src = src[:match.start()] + block + src[match.start():]
        else:
            src = src.rstrip("\r\n") + nl + block
    _write(target, src, ".bak-hardening")
    msg = "  sshd_config guncellendi (%d anahtar): %s" % (len(pairs), ", ".join(k for k, _ in pairs))
    if missing:
        msg += " | Match oncesine eklendi: %s" % ", ".join(line.split(None, 1)[0] for line in missing)
    print(msg)
    return 0


def main(argv=None):
    # type: (Optional[List[str]]) -> int
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")
    sub.required = True

    p = sub.add_parser("default-server-strip"); p.add_argument("--root", default="/")
    p = sub.add_parser("blocklist-include")
    p.add_argument("--root", default="/")
    p.add_argument("--include", default="snippets/blocklist.conf")

    p = sub.add_parser("stock-default-disable"); p.add_argument("--root", default="/")

    p = sub.add_parser("fail2ban-defaults")
    p.add_argument("--file", required=True); p.add_argument("--admin-ip", default=None)

    p = sub.add_parser("fail2ban-append")
    p.add_argument("--jail-local", required=True); p.add_argument("--file", required=True)

    p = sub.add_parser("sshd-apply")
    p.add_argument("--file", required=True); p.add_argument("--target", required=True)

    args = ap.parse_args(argv)
    if args.cmd == "default-server-strip":
        return default_server_strip(args.root)
    if args.cmd == "blocklist-include":
        return blocklist_include(args.root, args.include)
    if args.cmd == "stock-default-disable":
        return stock_default_disable(args.root)
    if args.cmd == "fail2ban-defaults":
        return fail2ban_defaults(args.file, args.admin_ip)
    if args.cmd == "fail2ban-append":
        return fail2ban_append(args.jail_local, args.file)
    if args.cmd == "sshd-apply":
        return sshd_apply(args.file, args.target)
    return 2


if __name__ == "__main__":
    sys.exit(main())
