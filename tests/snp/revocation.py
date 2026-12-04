"""Exercise signed revocation lists with an isolated synthetic CA hierarchy."""

import argparse
import datetime
import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]


def run(*command, cwd):
    result = subprocess.run(command, cwd=cwd, capture_output=True, timeout=20)
    if result.returncode:
        raise SystemExit(result.stderr.decode(errors="replace"))
    return result.stdout


def test(openssl, k, work):
    program = work / "crypto.c"
    binary = work / "verify-fixture"
    compiler = shlex.split(os.environ.get("CC", "cc"))
    linkflags = shlex.split(os.environ.get("LDFLAGS", ""))
    assembly = work / "portable-abi.S"
    assembly.write_bytes(run(k, "run", ROOT / "scripts/portable_abi.k", "--offline", cwd=ROOT))
    run(k, "-o", program, "--standalone", "--offline", ROOT / "tests/snp/crypto.k", cwd=ROOT)
    run(*compiler, "-O2", "-pthread", program, assembly,
        *linkflags, "-lcrypto", "-lm", "-o", binary, cwd=work)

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
[restricted]
issuingDistributionPoint=@scope
[scope]
onlyuser=yes
[delta]
2.5.29.27=ASN1:INTEGER:1
""")
    crypto("ca", "-config", "ca.cnf", "-batch", "-notext", "-in", "issuer.csr", "-out", "issuer.pem")
    request("leaf", "ec", "-pkeyopt", "ec_paramgen_curve:secp384r1")
    (work / "leaf.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n")
    crypto("x509", "-req", "-in", "leaf.csr", "-CA", "issuer.pem", "-CAkey", "issuer.key", "-set_serial", "3",
           "-days", "3", "-sha384", "-extfile", "leaf.ext", "-outform", "DER", "-out", "leaf.der")

    def revocation_list(*options):
        crypto("ca", "-config", "ca.cnf", "-gencrl", *options, "-out", "crl.pem")
        return crypto("crl", "-in", "crl.pem", "-outform", "DER")

    root = crypto("x509", "-in", "root.pem", "-outform", "DER")
    chain = (work / "issuer.pem").read_bytes() + (work / "root.pem").read_bytes()
    files = [work / filename for filename in ("report.bin", "chain.pem", "leaf.der", "crl.der", "root.pin")]
    files[0].write_bytes(bytes(1184))
    files[1].write_bytes(chain)
    files[4].write_bytes(hashlib.sha256(root).digest())

    def verify_result(name, crl, expected):
        files[3].write_bytes(crl)
        result = subprocess.run([binary, *files], capture_output=True, timeout=10)
        if result.returncode != expected:
            raise SystemExit(f"SNP {name}: status={result.returncode} expected={expected}\n"
                             f"{result.stderr.decode(errors='replace')}")
        print(f"SNP {name}: pass")

    # A fresh CRL allows this unsigned fixture to reach signature verification.
    verify_result("fresh CRL", revocation_list(), 5)
    verify_result("scoped CRL", revocation_list("-crlexts", "restricted"), 4)
    verify_result("delta CRL", revocation_list("-crlexts", "delta"), 4)
    now = datetime.datetime.now(datetime.timezone.utc)
    start = (now - datetime.timedelta(days=2)).strftime("%Y%m%d%H%M%SZ")
    end = (now - datetime.timedelta(days=1)).strftime("%Y%m%d%H%M%SZ")
    verify_result("expired signed CRL", revocation_list("-crl_lastupdate", start, "-crl_nextupdate", end), 4)
    crypto("ca", "-config", "ca.cnf", "-revoke", "issuer.pem", "-crl_reason", "keyCompromise")
    verify_result("revoked signing CA", revocation_list(), 4)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--openssl", default="openssl")
    cli.add_argument("--k", default=os.environ.get("KNIX_K"))
    args = cli.parse_args()
    compiler = args.k or run("sh", ROOT / "scripts/toolchain.sh", cwd=ROOT).decode().strip()
    if os.sep in compiler:
        compiler = Path(compiler).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="knix-crl-") as fixture:
        test(args.openssl, compiler, Path(fixture))


if __name__ == "__main__":
    main()
