#!/usr/bin/env python3
"""Download the MSYS2 CLANG64 packages the Windows build links against and
unpack them into one sysroot directory (default ~/tools/msys2-clang64).

Run on Linux. The package set is pinned in `sysroot.lock` (sha256sum format:
"<sha256>  <file name>"), next to this script. Every file is checked against
that hash before it is unpacked, cached files included, so a changed mirror
file stops the build instead of shipping in the release zip.

    python3 -I fetch-sysroot.py [sysroot-dir]

To move to newer packages (or after changing ROOTS):

    TYPEON_MSYS2_KEYRING=msys2.kbx python3 -I fetch-sysroot.py --update-lock

This resolves the dependencies from the current repo database, takes each
package's hash from the database and rewrites the lock. The database
signature is checked with gpgv; TYPEON_MSYS2_KEYRING (required) names a binary
keyring (`gpg --dearmor` of msys2.gpg from the msys2-keyring package), and
TYPEON_MSYS2_FINGERPRINT (required, 40 hex chars) must be one of its key
fingerprints — no fingerprint is pinned in this repo, so pinning fails closed
when it is unset. Review and commit the new lock.
"""
import hashlib, io, os, re, sys, tarfile, urllib.request, subprocess, tempfile

REPO = "https://repo.msys2.org/mingw/clang64/"
PREFIX = "mingw-w64-clang-x86_64-"
ROOTS = ["gtk4", "libadwaita", "gstreamer", "gst-plugins-base", "gst-plugins-good",
         "gst-plugins-bad", "gst-libav", "adwaita-icon-theme", "ffmpeg"]
LOCK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sysroot.lock")

def fetch(url):
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read()

def sha256(data):
    return hashlib.sha256(data).hexdigest()

def keyring_fingerprints(keyring_abs):
    out = subprocess.run(
        ["gpg", "--batch", "--no-default-keyring", "--keyring", keyring_abs,
         "--with-colons", "--with-fingerprint", "--list-keys"],
        capture_output=True, text=True, check=True).stdout
    fps = set()
    for line in out.splitlines():
        for field in line.split(":"):
            if re.fullmatch(r"[0-9A-F]{40}", field):
                fps.add(field)
    return fps

def check_db_signature(raw):
    keyring = os.environ.get("TYPEON_MSYS2_KEYRING")
    if not keyring:
        sys.exit("TYPEON_MSYS2_KEYRING not set: the repo database signature must be checked before pinning hashes")
    pinned_fpr = (os.environ.get("TYPEON_MSYS2_FINGERPRINT") or "").strip().upper().replace(" ", "")
    if not re.fullmatch(r"[0-9A-F]{40}", pinned_fpr):
        sys.exit("TYPEON_MSYS2_FINGERPRINT not set/invalid (expected 40 hex chars): the MSYS2 signing key is not pinned in this repo, so refusing to pin hashes")
    if pinned_fpr not in keyring_fingerprints(os.path.abspath(keyring)):
        sys.exit("TYPEON_MSYS2_FINGERPRINT is not a fingerprint in TYPEON_MSYS2_KEYRING")
    sig = fetch(REPO + "clang64.db.sig")
    with tempfile.TemporaryDirectory() as tmp:
        db, sf = os.path.join(tmp, "clang64.db"), os.path.join(tmp, "clang64.db.sig")
        with open(db, "wb") as f:
            f.write(raw)
        with open(sf, "wb") as f:
            f.write(sig)
        subprocess.run(["gpgv", "--keyring", os.path.abspath(keyring), sf, db], check=True)

def parse_db(raw):
    # The repo DB is a zstd tar; Python's tarfile has no zstd before 3.14.
    raw = subprocess.run(["zstd", "-dc"], input=raw, capture_output=True, check=True).stdout
    pkgs, provides = {}, {}
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        for m in tar.getmembers():
            f = tar.extractfile(m) if m.name.endswith("/desc") else None
            if f is None:
                continue
            fields, key = {}, None
            for line in f.read().decode().splitlines():
                if line.startswith("%") and line.endswith("%"):
                    key = line.strip("%"); fields[key] = []
                elif line and key:
                    fields[key].append(line)
            name = fields["NAME"][0]
            pkgs[name] = fields
            for p in fields.get("PROVIDES", []):
                provides[re.split(r"[<>=]", p)[0]] = name
    return pkgs, provides

def resolve(pkgs, provides):
    want, todo, unresolved = set(), [PREFIX + r for r in ROOTS], set()
    while todo:
        raw_name = re.split(r"[<>=]", todo.pop())[0]
        name = raw_name if raw_name in pkgs else provides.get(raw_name)
        if not name:
            unresolved.add(raw_name)
            continue
        if name in want:
            continue
        want.add(name)
        todo += pkgs[name].get("DEPENDS", [])
    if unresolved:
        sys.exit("unresolved dependencies (refusing to write an incomplete lock): " + ", ".join(sorted(unresolved)))
    return sorted(want)

def update_lock():
    raw = fetch(REPO + "clang64.db")
    check_db_signature(raw)
    pkgs, provides = parse_db(raw)
    lines = []
    for n in resolve(pkgs, provides):
        if "SHA256SUM" not in pkgs[n] or "FILENAME" not in pkgs[n]:
            sys.exit(f"package {n} lacks SHA256SUM/FILENAME in the repo database")
        lines.append(f'{pkgs[n]["SHA256SUM"][0]}  {pkgs[n]["FILENAME"][0]}')
    with open(LOCK, "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"wrote {LOCK} ({len(lines)} packages)")

def read_lock():
    if not os.path.exists(LOCK):
        sys.exit(f"missing {LOCK}: run with --update-lock first")
    pinned = []
    for line in open(LOCK):
        line = line.strip()
        if line:
            digest, fn = line.split(None, 1)
            # Names only, never paths: the lock decides where files land.
            if "/" in fn or fn.startswith("."):
                sys.exit(f"bad file name in lock: {fn}")
            pinned.append((digest.lower(), fn))
    return pinned

def safe_extract(verified_bytes, root):
    """Extract a .pkg.tar.zst from the exact bytes whose sha256 was verified.

    Every member (and symlink/hardlink target) is validated to stay under
    `root` before anything is written; extraction then goes through
    tarfile's data filter where available.
    """
    raw = subprocess.run(["zstd", "-dc"], input=verified_bytes, capture_output=True, check=True).stdout
    root_abs = os.path.abspath(root)
    with tarfile.open(fileobj=io.BytesIO(raw)) as tar:
        keep = []
        for m in tar.getmembers():
            parts = [p for p in m.name.split("/") if p not in ("", ".")]
            if not parts:
                continue
            # Packages hold clang64/... plus .PKGINFO/.MTREE; only the tree is wanted.
            if re.fullmatch(r"\.[A-Z].*", parts[0]) and len(parts) == 1:
                continue
            if os.path.isabs(m.name) or ".." in parts:
                sys.exit(f"unsafe tar member {m.name!r}: absolute path or '..' component")
            dest = os.path.abspath(os.path.join(root_abs, *parts))
            if dest != root_abs and not dest.startswith(root_abs + os.sep):
                sys.exit(f"unsafe tar member {m.name!r}: escapes the sysroot")
            if m.isdev() or m.isfifo():
                sys.exit(f"unsafe tar member {m.name!r}: device/fifo")
            if m.issym() or m.islnk():
                target = m.linkname
                resolved = (os.path.abspath(target) if os.path.isabs(target)
                            else os.path.abspath(os.path.join(os.path.dirname(dest), target))
                            if m.issym() else os.path.abspath(os.path.join(root_abs, target)))
                if resolved != root_abs and not resolved.startswith(root_abs + os.sep):
                    sys.exit(f"unsafe tar link {m.name!r} -> {target!r}: target escapes the sysroot")
            keep.append(m)
        try:
            tar.extractall(root_abs, members=keep, filter="data")
        except TypeError:  # Python without tarfile filters: members already validated above.
            tar.extractall(root_abs, members=keep)

def main():
    args = sys.argv[1:]
    if "--update-lock" in args:
        args.remove("--update-lock")
        update_lock()
        return  # lock updated; do not also download/unpack in the same run
    root = os.path.expanduser(args[0] if args else "~/tools/msys2-clang64")
    cache = os.path.join(root, ".pkgcache")
    os.makedirs(cache, exist_ok=True)
    pinned = read_lock()
    print(f"{len(pinned)} packages")
    for digest, fn in pinned:
        path = os.path.join(cache, fn)
        data = open(path, "rb").read() if os.path.exists(path) else None
        if data is None or sha256(data) != digest:
            print("get", fn)
            data = fetch(REPO + fn)
            if sha256(data) != digest:
                sys.exit(f"sha256 mismatch for {fn}: the mirror file is not the pinned one")
            with open(path + ".part", "wb") as f:
                f.write(data)
            os.rename(path + ".part", path)
        # Extract from the same in-memory bytes that were just hash-verified
        # above (never re-open the path: that would be a different copy).
        safe_extract(data, root)
    # pkg-config files carry prefix=/clang64; the build sets PKG_CONFIG_SYSROOT_DIR=root.
    print("sysroot:", os.path.join(root, "clang64"))

if __name__ == "__main__":
    main()
