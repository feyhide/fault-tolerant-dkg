"""Create short-lived, local-only certificates for the secure demo."""

import argparse
from pathlib import Path
import shutil
import subprocess
import sys


def _find_openssl() -> str:
    executable = shutil.which("openssl")
    if executable:
        return executable
    if sys.platform == "win32":
        for candidate in (
            Path(r"C:\Program Files\Git\usr\bin\openssl.exe"),
            Path(r"C:\Program Files\OpenSSL-Win64\bin\openssl.exe"),
        ):
            if candidate.is_file():
                return str(candidate)
    raise RuntimeError("OpenSSL executable not found; install OpenSSL or provide CA-issued PEM files")


def _run(openssl: str, args: list[str]) -> None:
    subprocess.run([openssl, *args], check=True)


def generate_development_pki(output_dir: Path, total_nodes: int, days: int = 30) -> None:
    if total_nodes < 2 or not 1 <= days <= 365:
        raise ValueError("Require at least two nodes and a certificate lifetime from 1 to 365 days")
    output_dir.mkdir(parents=True, exist_ok=True)
    names = ["ca.crt", "ca.key", "ca.srl", "participant.ext"]
    for name in ["controller", *(f"node-{pid}" for pid in range(1, total_nodes + 1))]:
        names.extend((f"{name}.crt", f"{name}.key", f"{name}.csr", f"{name}.ext"))
    expected = [output_dir / name for name in names]
    if any(path.exists() for path in expected):
        raise FileExistsError("Refusing to overwrite existing development CA files")

    openssl = _find_openssl()
    ca_key = output_dir / "ca.key"
    ca_cert = output_dir / "ca.crt"
    _run(openssl, [
        "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", str(days),
        "-keyout", str(ca_key), "-out", str(ca_cert),
        "-subj", "/CN=fault-tolerant-dkg-local-dev-ca",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    ])

    extensions = output_dir / "participant.ext"
    extensions.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth,clientAuth\n",
        encoding="ascii",
    )
    try:
        for name in ["controller", *(f"node-{pid}" for pid in range(1, total_nodes + 1))]:
            key = output_dir / f"{name}.key"
            request = output_dir / f"{name}.csr"
            cert = output_dir / f"{name}.crt"
            _run(openssl, [
                "req", "-new", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(request), "-subj", f"/CN={name}",
            ])
            _run(openssl, [
                "x509", "-req", "-in", str(request), "-CA", str(ca_cert),
                "-CAkey", str(ca_key), "-CAcreateserial", "-days", str(days),
                "-extfile", str(extensions), "-out", str(cert),
            ])
            request.unlink()
    finally:
        extensions.unlink(missing_ok=True)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate short-lived TEST certificates; never use these for production"
    )
    parser.add_argument("--output-dir", default="certs/local-dev")
    parser.add_argument("--total-nodes", type=int, default=5)
    parser.add_argument("--days", type=int, default=30)
    args = parser.parse_args(argv)
    try:
        generate_development_pki(Path(args.output_dir), args.total_nodes, args.days)
    except (OSError, subprocess.CalledProcessError, RuntimeError, ValueError) as exc:
        parser.error(str(exc))
    print(f"Development-only certificates created in {args.output_dir}")
    print("Private keys are unencrypted test keys. Do not reuse them outside a local demo.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
