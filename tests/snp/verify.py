"""Replay a public AMD-signed report against the offline verifier."""

import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile
import zipfile

EVIDENCE_SHA256 = "f826dd72f4292d9083b78c2051fff143efeddce58efcd07af136d96caeeb6061"
DEBUG_REPORT_SHA256 = "377e6241d3b373ab1df80c0f96978594e7e21f4797dd6ea95e2957e1c1e26060"
DEBUG_VCEK_SHA256 = "0d057f9b6e29a69eda9c0154b259567d291c1c08d73a11e9d31ace07c435b6d8"
DIRECTORY = "gcp-n2d-sev-snp-vtpm/snp/"


def replay(binary, evidence, chain, other_chain, crl, debug):
    if hashlib.sha256(evidence.read_bytes()).hexdigest() != EVIDENCE_SHA256:
        raise SystemExit("unexpected SEV-SNP evidence archive")
    with tempfile.TemporaryDirectory(prefix="knix-snp-") as temp, zipfile.ZipFile(evidence) as archive:
        work = Path(temp)

        def write(name, data):
            path = work / name
            path.write_bytes(data)
            return path

        def flipped(path, offset):
            data = bytearray(path.read_bytes())
            data[offset] ^= 1
            return write(f"{path.name}.bad", data)

        report = write("report.bin", archive.read(DIRECTORY + "report.bin"))
        challenge = write("challenge", bytes.fromhex(archive.read(DIRECTORY + "nonce.hex").decode("ascii")))
        leaf = write("vcek.der", archive.read(DIRECTORY + "certs/vcek.der"))
        measurement = write("measurement", bytes.fromhex(
            "ccdc5cf01ba25526bd65503d95931b787b4385a3277cfe4448addf9c3e894948ae8cf7b099620e3e22717de2fb5d26fa"
        ))
        base = ["Milan", report, challenge, measurement, chain, leaf, crl, "0", "4", "0", "29", "222"]

        def check(name, expected, text, replace=None, source=None):
            args = (source or base).copy()
            if replace:
                args[replace[0]] = replace[1]
            result = subprocess.run([binary, *args], capture_output=True, text=True, timeout=10)
            output = result.stdout if expected == 0 else result.stderr
            if result.returncode != expected or text not in output:
                raise SystemExit(f"{name}: exit={result.returncode}\n{result.stdout}{result.stderr}")
            print(f"SNP {name}: pass")

        check("authentic report", 0, "SEV-SNP report verified")
        check("mismatched challenge", 1, "unexpected challenge", (2, flipped(challenge, 0)))
        check("mismatched measurement", 1, "unexpected launch measurement", (3, flipped(measurement, 0)))
        check("changed signed bytes", 1, "invalid report signature", (1, flipped(report, 0x90)))
        check("changed endorsement signature", 1, "invalid report signature", (1, flipped(report, 0x2a0)))
        check("untrusted product root", 1, "untrusted AMD root", (4, other_chain))
        check("changed revocation list", 1, "invalid, expired or revoking AMD CRL", (6, flipped(crl, -1)))
        check("trailing bytes after CRL", 1, "invalid, expired or revoking AMD CRL",
              (6, write("extra-crl.der", crl.read_bytes() + b"\0")))
        check("wrong privilege level", 1, "unexpected challenge or VMPL", (7, "1"))
        check("minimum TCB not met", 1, "below the configured minimum", (10, "30"))
        check("malformed endorsement", 1, "malformed endorsement certificates", (5, flipped(leaf, 0)))
        check("trailing bytes after endorsement", 1, "malformed endorsement certificates",
              (5, write("extra-endorsement.der", leaf.read_bytes() + b"\0")))
        check("extra certificate in chain", 1, "malformed endorsement certificates",
              (4, write("extra-chain.pem", chain.read_bytes() * 2)))
        if debug:
            old_report, old_leaf = debug
            old = old_report.read_bytes()
            if (hashlib.sha256(old).hexdigest() != DEBUG_REPORT_SHA256 or
                    hashlib.sha256(old_leaf.read_bytes()).hexdigest() != DEBUG_VCEK_SHA256):
                raise SystemExit("unexpected public debug-enabled report or certificate")
            # Replay this signed report to exercise the policy rejection.
            old_challenge = write("debug-challenge", old[0x50:0x90])
            old_measurement = write("debug-measurement", old[0x90:0xc0])
            args = ["Milan", old_report, old_challenge, old_measurement, chain, old_leaf, crl,
                    "0", "0", "0", "0", "0"]
            check("authentic debug-enabled report", 1, "guest policy allows debugging", source=args)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("binary", type=Path)
    cli.add_argument("evidence", type=Path, help="published GCP evidence ZIP")
    cli.add_argument("milan_chain", type=Path, help="Milan CA chain from AMD KDS")
    cli.add_argument("genoa_chain", type=Path, help="Genoa CA chain from AMD KDS")
    cli.add_argument("milan_crl", type=Path, help="current Milan CRL from AMD KDS")
    cli.add_argument("--debug", type=Path, nargs=2, metavar=("REPORT", "VCEK"),
                     help="published version 2 debug-enabled report and its certificate")
    args = cli.parse_args()
    replay(args.binary.resolve(strict=True), args.evidence, args.milan_chain, args.genoa_chain,
           args.milan_crl, args.debug)


if __name__ == "__main__":
    main()
