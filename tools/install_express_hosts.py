"""Install bundled ExpressVPN locations without replacing local entries."""
import os
from pathlib import Path
import sys
import tempfile


def install(source, target):
    defaults = source.read_text(encoding="utf-8").splitlines()
    original = target.read_bytes() if target.exists() else b""

    def hostname(line):
        return line.rsplit("|", 1)[-1].strip().lower()

    seen = {hostname(line) for line in original.decode("utf-8-sig").splitlines()
            if line.strip() and not line.lstrip().startswith("#")}
    additions = []
    for line in defaults:
        if line.strip() and not line.lstrip().startswith("#") and hostname(line) not in seen:
            additions.append(line)
            seen.add(hostname(line))
    if not additions:
        return
    data = original + (b"\n" if original and not original.endswith(b"\n") else b"")
    data += ("\n".join(additions) + "\n").encode("utf-8")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as stream:
        tmp = Path(stream.name)
    try:
        tmp.write_bytes(data)
        tmp.chmod(target.stat().st_mode & 0o777 if target.exists() else 0o644)
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)


def install_template(source, target):
    if target.is_file() and target.stat().st_size:
        return
    data = source.read_bytes()
    if not data.strip():
        raise ValueError("Empty bundled ExpressVPN template")
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as stream:
        tmp = Path(stream.name)
    try:
        tmp.write_bytes(data)
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)


if __name__ == "__main__":
    install(Path(__file__).with_name("express_hosts.txt"), Path(sys.argv[1]))
    install_template(Path(__file__).with_name("express_template.ovpn"),
                     Path(sys.argv[1]).with_name("express_template.ovpn"))
