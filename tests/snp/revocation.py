"""Exercise signed revocation lists with an isolated synthetic CA hierarchy."""

import argparse
import ctypes
import datetime
import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]


class Bytes(ctypes.Structure):
    _fields_ = [("data", ctypes.c_void_p), ("length", ctypes.c_int64)]


def run(*command, cwd):
    result = subprocess.run(command, cwd=cwd, capture_output=True, timeout=20)
    if result.returncode:
        raise SystemExit(result.stderr.decode(errors="replace"))
    return result.stdout


def test(openssl, work):
    suffix = ".dylib" if sys.platform == "darwin" else ".so"
    shared = "-dynamiclib" if sys.platform == "darwin" else "-shared"
    library = work / f"crypto{suffix}"
    compiler = shlex.split(os.environ.get("CC", "cc"))
    cppflags = shlex.split(os.environ.get("CPPFLAGS", ""))
    linkflags = shlex.split(os.environ.get("LDFLAGS", ""))
    run(*compiler, *cppflags, shared, "-fPIC", ROOT / "src/platform/snp_crypto.c",
        *linkflags, "-lcrypto", "-o", library, cwd=work)
    verify = ctypes.CDLL(str(library)).knix_snp_verify_crypto
    verify.argtypes = [Bytes] * 6
    verify.restype = ctypes.c_int32

    def crypto(*args):
        return run(openssl, *args, cwd=work)

    def request(name, algorithm, *options):
        crypto("req", "-new", "-newkey", algorithm, *options, "-noenc", "-subj", f"/CN=Knix test {name}",
               "-keyout", f"{name}.key", "-out", f"{name}.csr")

    request("root", "rsa:3072")
    (work / "root.ext").write_text("basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n")
    crypto("x509", "-req", "-in", "root.csr", "-signkey", "root.key", "-days", "7", "-sha384",
           "-extfile", "root.ext", "-out", "root.pem")
    request("issuer", "rsa:3072")
    (work / "index.txt").touch()
    (work / "serial").write_text("01\n")
    (work / "ca.cnf").write_text("""[ca]
default_ca=local
[local]
database=index.txt
serial=serial
new_certs_dir=.
certificate=root.pem
private_key=root.key
default_md=sha384
default_days=4
default_crl_days=2
policy=names
x509_extensions=issuer
[names]
commonName=supplied
[issuer]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
""")
    crypto("ca", "-config", "ca.cnf", "-batch", "-notext", "-in", "issuer.csr", "-out", "issuer.pem")
    request("leaf", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1")
    (work / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n")
    crypto("x509", "-req", "-in", "leaf.csr", "-CA", "issuer.pem", "-CAkey", "issuer.key", "-set_serial", "3",
           "-days", "3", "-sha384", "-extfile", "leaf.ext", "-outform", "DER", "-out", "leaf.der")

    def revocation_list(*options):
        crypto("ca", "-config", "ca.cnf", "-gencrl", *options, "-out", "crl.pem")
        return crypto("crl", "-in", "crl.pem", "-outform", "DER")

    def verify_result(name, crl, expected):
        root = crypto("x509", "-in", "root.pem", "-outform", "DER")
        chain = (work / "issuer.pem").read_bytes() + (work / "root.pem").read_bytes()
        values = (bytes(1184), chain, (work / "leaf.der").read_bytes(), crl, hashlib.sha256(root).digest(), bytes(105))
        buffers = [ctypes.create_string_buffer(value) for value in values]
        result = verify(*(Bytes(ctypes.addressof(buf), len(value)) for buf, value in zip(buffers, values)))
        if result != expected:
            raise SystemExit(f"SNP {name}: status={result} expected={expected}")
        print(f"SNP {name}: pass")

    # A fresh CRL allows this unsigned fixture to reach signature verification.
    verify_result("fresh CRL", revocation_list(), 5)
    now = datetime.datetime.now(datetime.timezone.utc)
    start = (now - datetime.timedelta(days=2)).strftime("%Y%m%d%H%M%SZ")
    end = (now - datetime.timedelta(days=1)).strftime("%Y%m%d%H%M%SZ")
    verify_result("expired signed CRL", revocation_list("-crl_lastupdate", start, "-crl_nextupdate", end), 4)
    crypto("ca", "-config", "ca.cnf", "-revoke", "issuer.pem", "-crl_reason", "keyCompromise")
    verify_result("revoked signing CA", revocation_list(), 4)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--openssl", default="openssl")
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(prefix="knix-crl-") as fixture:
        test(args.openssl, Path(fixture))


if __name__ == "__main__":
    main()
