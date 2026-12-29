#!/usr/bin/env python3
"""
aegis-code: read-only 2FA code viewer for an encrypted Aegis vault backup.

Decrypts the vault in memory only and prints the current code for one or more
services (comma-separated). Supports TOTP, Steam Guard and HOTP entries.

READ-ONLY GUARANTEE: the vault is opened for reading once and never written.
There is no output flag, nothing is written to disk, and secrets are never
printed. The only thing that ever leaves memory is the code you asked for
(at the --shell prompt, '| command' hands it to a command of your choosing).
Core dumps are disabled (best effort, Unix) so a crash cannot write the
decrypted vault to a core file.

With --shell the password is asked once and the decrypted vault stays in this
process's memory until you quit (Enter, q, Ctrl+C or Ctrl+D at the prompt).

Codes rejected by a service? Check this machine's clock first: TOTP is time-based,
so a wrong system time gives valid-looking codes that never work.

Requires: pip install cryptography
"""

import argparse
import base64
import getpass
import hashlib
import hmac
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import time
import unicodedata
from datetime import UTC, datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

STEAM_CHARS = "23456789BCDFGHJKMNPQRTVWXY"
HASHES = {"SHA1": hashlib.sha1, "SHA256": hashlib.sha256, "SHA512": hashlib.sha512}
SUPPORTED = ("totp", "steam", "hotp")
MAX_PASSWORD_ATTEMPTS = 3
NEXT_BELOW_ONCE = 10  # one-shot mode: also show the next code when <= this many seconds are left
NEXT_BELOW_LIVE = 5   # live mode: same, but with a tighter threshold


BACKUP_RE = re.compile(r"^aegis-backup-\d{8}-\d{6}")  # Aegis names backups by timestamp


class WrongPassword(Exception):
    pass


def die(msg, code=1):
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(code)


# ---------------------------------------------------------------- vault ----

def decrypt_vault(data, password):
    """Decrypt an Aegis vault (already parsed JSON) in memory. Pure function."""
    header = data["header"]
    slots = [s for s in header["slots"] if s.get("type") == 1]  # 1 = password slot
    if not slots:
        die("vault has no password slot (biometric-only slots are not supported)")

    pw = password.encode("utf-8")
    master_key = None
    for slot in slots:
        kdf = Scrypt(
            salt=bytes.fromhex(slot["salt"]),
            length=32,
            n=slot["n"],
            r=slot["r"],
            p=slot["p"],
        )
        key = kdf.derive(pw)
        params = slot["key_params"]
        try:
            master_key = AESGCM(key).decrypt(
                bytes.fromhex(params["nonce"]),
                bytes.fromhex(slot["key"]) + bytes.fromhex(params["tag"]),
                None,
            )
            break
        except InvalidTag:
            continue
    if master_key is None:
        raise WrongPassword()

    params = header["params"]
    content = base64.b64decode(data["db"])
    db = AESGCM(master_key).decrypt(
        bytes.fromhex(params["nonce"]),
        content + bytes.fromhex(params["tag"]),
        None,
    )
    return json.loads(db.decode("utf-8"))


def humanize_age(seconds):
    seconds = max(0, int(seconds))
    for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if seconds >= size:
            n = seconds // size
            return f"{n} {unit}{'s' if n != 1 else ''} ago"
    return "just now"


def resolve_vault(path):
    """Accept a vault file or a folder of backups (newest aegis-backup-* wins).

    Always tells you (on stderr) which file is used and when it was last modified,
    so a stale backup is obvious before you trust a code from it.
    """
    if os.path.isdir(path):
        try:
            names = [n for n in os.listdir(path)
                     if BACKUP_RE.match(n) and os.path.isfile(os.path.join(path, n))]
        except OSError as e:
            die(f"cannot read {path}: {e.strerror}")
        if not names:
            die(f"no aegis-backup-* files found in {path}")
        path = os.path.join(path, max(names))  # timestamped names sort chronologically
    try:
        age = time.time() - os.path.getmtime(path)
    except OSError as e:
        die(f"cannot read {path}: {e.strerror}")
    print(f"vault: {os.path.basename(path)} (modified {humanize_age(age)})", file=sys.stderr)
    return path


def open_vault(data):
    """Return the database of a parsed vault, asking for the password if encrypted."""
    header = data.get("header") or {}
    if not header.get("slots"):  # unencrypted Aegis export
        db = data["db"]
        return db if isinstance(db, dict) else json.loads(db)

    for attempt in range(MAX_PASSWORD_ATTEMPTS):
        password = getpass.getpass("Aegis vault password: ")
        try:
            return decrypt_vault(data, password)
        except WrongPassword:
            left = MAX_PASSWORD_ATTEMPTS - attempt - 1
            print("Wrong password." + (f" {left} attempt(s) left." if left else ""),
                  file=sys.stderr)
    die("too many wrong passwords")


def load_db(path):
    """Read the vault file (read-only) and return the decrypted database."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except OSError as e:
        die(f"cannot read {path}: {e.strerror}")
    except ValueError:  # bad JSON, or a binary file that is not UTF-8 text
        die(f"{path} is not valid JSON")

    bad = f"{path} is not a valid Aegis vault, or it is damaged"
    try:
        db = open_vault(data)
    except (KeyError, ValueError, TypeError, AttributeError, InvalidTag):
        die(bad)
    if not isinstance(db, dict):
        die(bad)
    return db


# ---------------------------------------------------------------- codes ----

def b32decode(secret):
    s = secret.replace(" ", "").replace("-", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def _truncate(key, counter, algo):
    digest = hmac.new(key, struct.pack(">Q", counter), HASHES[algo]).digest()
    offset = digest[-1] & 0x0F
    return struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF


def hotp_code(key, counter, digits=6, algo="SHA1"):
    return str(_truncate(key, counter, algo) % (10 ** digits)).zfill(digits)


def steam_code(key, counter):
    n = _truncate(key, counter, "SHA1")
    out = ""
    for _ in range(5):
        out += STEAM_CHARS[n % len(STEAM_CHARS)]
        n //= len(STEAM_CHARS)
    return out


def compute(entry, now):
    """Return a dict describing the current code(s) for an entry, or None."""
    kind = entry.get("type")
    if kind not in SUPPORTED:
        return None
    info = entry.get("info", {})
    key = b32decode(info["secret"])
    algo = info.get("algo", "SHA1").upper()
    digits = info.get("digits", 6)

    if kind in ("totp", "steam"):
        period = info.get("period", 30)
        counter = int(now // period)
        code = steam_code(key, counter) if kind == "steam" else hotp_code(key, counter, digits, algo)
        return {"code": code, "left": period - (now % period), "period": period}

    counter = info.get("counter", 0)  # HOTP
    return {
        "counter": counter,
        "codes": [hotp_code(key, counter + i, digits, algo) for i in range(3)],
    }


# -------------------------------------------------------------- display ----

def label(entry):
    issuer, name = entry.get("issuer", ""), entry.get("name", "")
    if issuer and name:
        return f"{issuer} ({name})"
    return issuer or name or "(unnamed)"


def group(code):
    if code.isdigit() and len(code) in (6, 8):
        h = len(code) // 2
        return f"{code[:h]} {code[h:]}"
    return code


def _char_width(ch):
    """Terminal cells one character occupies: 0 (combining), 1 or 2 (wide: CJK, emoji)."""
    if unicodedata.combining(ch) or unicodedata.category(ch) in ("Mn", "Me", "Cf"):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def cell_width(s):
    return sum(_char_width(c) for c in s)


def clip(s, width):
    """Longest prefix of s that fits in `width` terminal cells."""
    used = 0
    for i, ch in enumerate(s):
        used += _char_width(ch)
        if used > width:
            return s[:i]
    return s


def pad(s, width):
    """Left-align s in `width` terminal cells (str.ljust counts characters, not cells)."""
    return s + " " * (width - cell_width(s))


MAX_LABEL = 32  # longer labels are truncated so a row never wraps (keeps --live redraw intact)


def fields(entry, now, next_below):
    """Return (label, code, timer, next) as display strings for one entry."""
    name = label(entry)
    if cell_width(name) > MAX_LABEL:
        name = clip(name, MAX_LABEL - 2) + ".."
    try:
        r = compute(entry, now)
    except Exception:  # e.g. a damaged secret: flag this row, keep the others working
        return name, "-", "invalid entry (bad secret?)", ""
    if r is None:
        return name, "-", f"{entry.get('type')} not supported", ""
    if "codes" in r:
        c = r["codes"]
        return name, c[0], f"HOTP #{r['counter']}", f"next: {c[1]}, {c[2]}"
    left = max(1, math.ceil(r["left"]))
    filled = round(10 * r["left"] / r["period"])
    timer = f"[{'#' * filled}{'-' * (10 - filled)}] {left:>2}s"
    nxt = ""
    if r["left"] <= next_below:
        nxt = f"next: {group(compute(entry, now + r['left'] + 1)['code'])}"
    return name, group(r["code"]), timer, nxt


def render(entries, now, next_below):
    """Build one aligned line per entry (label | code | timer | next)."""
    rows = [fields(e, now, next_below) for e in entries]
    w = [max(cell_width(r[i]) for r in rows) for i in range(3)]
    return [f"{pad(name, w[0])}  {pad(code, w[1])}  {pad(timer, w[2])}" + (f"  {nxt}" if nxt else "")
            for name, code, timer, nxt in rows]


def enable_ansi():
    if os.name == "nt":
        os.system("")  # turns on ANSI escape handling in Windows terminals


def clock_line():
    local = datetime.now().astimezone()
    utc = local.astimezone(UTC)
    return (f"system clock: {local:%Y-%m-%d %H:%M:%S} (offset {local:%z}, "
            f"UTC {utc:%H:%M:%S}). Compare it with another device.")


def preamble(entries):
    """Context printed to stderr before the codes: the clock to check, HOTP caveat."""
    print(clock_line(), file=sys.stderr)
    if any(e.get("type") == "hotp" for e in entries):
        print("note: HOTP counters in a backup can be stale; the next codes are shown too.",
              file=sys.stderr)


def plain_codes(entries, now):
    """Bare current codes (no label, spacing or timer) for piping; problems go to stderr."""
    codes = []
    for e in entries:
        try:
            r = compute(e, now)
        except (KeyError, ValueError, TypeError):  # damaged secret, unknown algorithm
            r = None
        if r is None:
            print(f"skipped {label(e)}: unsupported or invalid entry", file=sys.stderr)
            continue
        codes.append(r["codes"][0] if "codes" in r else r["code"])
    return codes


def show_once(entries, with_preamble=True):
    if with_preamble:
        preamble(entries)
    now = time.time()
    if not sys.stdout.isatty():  # piped or redirected (e.g. `| xclip`): bare codes only
        codes = plain_codes(entries, now)
        if not codes:
            die("no code to output")
        # One code: no trailing newline, so a clipboard doesn't end up with one.
        sys.stdout.write("\n".join(codes) + ("" if len(codes) == 1 else "\n"))
        return
    print("\n".join(render(entries, now, NEXT_BELOW_ONCE)))


def show_live(entries):
    enable_ansi()

    if any(e.get("type") == "hotp" for e in entries):
        print("note: HOTP counters in a backup can be stale; the next codes are shown too.",
              file=sys.stderr)

    print("Live mode, Ctrl+C to quit.\n", file=sys.stderr)

    n = len(entries) + 1
    first = True
    try:
        while True:
            now = time.time()
            if not first:
                sys.stdout.write(f"\033[{n}A")

            width = max(20, shutil.get_terminal_size((80, 24)).columns - 1)

            # Redraw the clock and codes together so the clock never interferes with the codes.
            sys.stdout.write("\033[2K\r" + clip(clock_line(), width) + "\n")

            for ln in render(entries, now, NEXT_BELOW_LIVE):  # clip: a wrapped row breaks the redraw
                sys.stdout.write("\033[2K\r" + clip(ln, width) + "\n")

            sys.stdout.flush()
            first = False
            time.sleep(1 - (time.time() % 1) + 0.02)
    except KeyboardInterrupt:
        print()


# ------------------------------------------------------------ selection ----

def match(entries, query):
    words = query.lower().split()
    return [e for e in entries
            if all(w in f"{e.get('issuer', '')} {e.get('name', '')}".lower() for w in words)]


def pick(matches, term):
    """Ask which of several matches to show. Returns a list (empty = skipped)."""
    print(f'Multiple matches for "{term}":', file=sys.stderr)
    for i, e in enumerate(matches, 1):
        print(f"  {i}) {label(e)}  [{e.get('type')}]", file=sys.stderr)
    while True:
        print("Pick (e.g. 3 or 3,4,5), a = all, Enter = skip: ", end="", file=sys.stderr, flush=True)
        raw = input().strip().lower()
        if not raw:
            return []
        if raw == "a":
            return matches
        try:
            idx = [int(x) for x in raw.split(",")]
            if all(1 <= i <= len(matches) for i in idx):
                return [matches[i - 1] for i in idx]
        except ValueError:
            pass
        print("Invalid choice.", file=sys.stderr)


def list_entries(entries):
    for i, e in enumerate(sorted(entries, key=lambda x: label(x).lower()), 1):
        note = "" if e.get("type") in SUPPORTED else "  (unsupported)"
        print(f"{i:>3}. {label(e)}  [{e.get('type')}]{note}")


def select(entries, query, take_all):
    """Turn 'steam,google work' into a sorted list of supported entries."""
    chosen, seen = [], set()
    for term in [t.strip() for t in query.split(",") if t.strip()]:
        matches = match(entries, term)
        if not matches:
            print(f"no entry matches '{term}'", file=sys.stderr)
            continue
        picked = matches if (take_all or len(matches) == 1) else pick(matches, term)
        for e in picked:
            if id(e) not in seen:
                seen.add(id(e))
                chosen.append(e)
    for e in chosen:
        if e.get("type") not in SUPPORTED:
            print(f"skipping {label(e)}: type '{e.get('type')}' is not supported", file=sys.stderr)
    return sorted((e for e in chosen if e.get("type") in SUPPORTED),
                  key=lambda e: label(e).lower())  # same order as the full listing


def display(chosen, live, with_preamble=True):
    if live and sys.stdout.isatty():
        show_live(chosen)
    else:
        if live:
            print("not a terminal, ignoring --live", file=sys.stderr)
        show_once(chosen, with_preamble)


def pipe_codes(entries, command):
    """Send the bare current code(s) to a command's stdin instead of printing them."""
    now = time.time()
    codes = plain_codes(entries, now)
    if not codes:
        return
    sh = os.environ.get("SHELL") if os.name != "nt" else None
    result = subprocess.run(command, shell=True, executable=sh,
                            input="\n".join(codes), text=True)
    if result.returncode:
        print(f"command failed (exit {result.returncode})", file=sys.stderr)
        return
    for e in entries:
        name, _, timer, _ = fields(e, now, 0)
        print(f"sent: {name}  {timer}", file=sys.stderr)


def shell(entries, args):
    """Prompt loop: the vault is already decrypted, so no further passwords."""
    print("Type services like -s, add | command to pipe. ? lists all. Enter, q or Ctrl+D quits.", file=sys.stderr)
    while True:
        query = ""
        try:
            query = input("> ").strip()
            if query.lower() in ("", "q", "quit", "exit"):
                break
            if query in ("?", "list"):
                list_entries(entries)
                continue
            query, bar, command = (s.strip() for s in query.partition("|"))
            if bar and not command:
                print("nothing after |", file=sys.stderr)
                continue
            chosen = select(entries, query, args.all)
        except (KeyboardInterrupt, EOFError):
            print()
            if not query:  # interrupted at the prompt itself: leave
                break
            continue  # interrupted inside a pick menu: back to the prompt
        if chosen and command:
            pipe_codes(chosen, command)
        elif chosen:
            display(chosen, args.live, with_preamble=False)


# ----------------------------------------------------------------- main ----

def disable_core_dumps():
    """Best effort: a crash must not leave the decrypted vault in a core file."""
    try:
        import resource  # Unix only
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass  # e.g. Windows: nothing to do, and this is only hardening


def main():
    p = argparse.ArgumentParser(
        usage="%(prog)s -i VAULT [-s SERVICES] [-a] [-l] [-r]",
        description="Read-only 2FA code viewer for an encrypted Aegis vault backup.",
        epilog="Several matches: pick by number (3 or 3,4,5), a = all, Enter = skip.\n"
               "At the -r prompt: ? lists entries, Enter/q quits, Ctrl+C stops a live view.\n"
               "Pipe at the prompt: github | clip (bare code only).\n"
               "Writes nothing to disk itself. Codes rejected? Check this machine's clock.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-i", "--input", required=True, metavar="VAULT",
                   help="backup file, or a folder (newest aegis-backup-* is used)")
    p.add_argument("-s", "--service", metavar="SERVICES",
                   help="comma-separated: github,steam. Words in one term must all "
                        "match one entry: 'google work'. Omit to list entries")
    p.add_argument("-a", "--all", action="store_true",
                   help="show every match instead of asking")
    p.add_argument("-l", "--live", action="store_true",
                   help="refresh codes every second until Ctrl+C")
    p.add_argument("-r", "--shell", action="store_true",
                   help="ask the password once, then look up services at a prompt "
                        "(same syntax as -s; with -s, that runs first)")
    args = p.parse_args()

    if args.shell and not sys.stdin.isatty():
        die("--shell needs an interactive terminal")

    disable_core_dumps()  # before the vault is decrypted into memory
    db = load_db(resolve_vault(args.input))
    entries = db.get("entries", [])

    if args.shell:
        if not args.live:  # live mode redraws the clock itself
            preamble(entries)
        if args.service:
            chosen = select(entries, args.service, args.all)
            if chosen:
                display(chosen, args.live, with_preamble=False)
        shell(entries, args)
        return

    if not args.service:
        list_entries(entries)
        return

    chosen = select(entries, args.service, args.all)
    if not chosen:
        die("nothing to show (run without --service to list all entries)")
    display(chosen, args.live)


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print()
        sys.exit(130)