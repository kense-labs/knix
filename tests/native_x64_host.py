"""Identify the computer running a suite, including x86 Python under Rosetta."""
import hashlib
import platform
import subprocess


def identify(binary):
    machine = platform.machine().lower()
    if platform.system() == "Darwin":
        # A translated Python can itself report x86_64 on an Apple Silicon Mac.
        translated = subprocess.run(["/usr/sbin/sysctl", "-in", "sysctl.proc_translated"],
                                    capture_output=True, text=True, check=False)
        probe = subprocess.run(["/usr/sbin/sysctl", "-n", "hw.optional.arm64"],
                               capture_output=True, text=True, check=False)
        if translated.stdout.strip() == "1" or probe.stdout.strip() == "1":
            machine = "arm64"
        elif probe.returncode or probe.stdout.strip() != "0":
            # Some Intel releases have no hw.optional.arm64 key.
            vendor = subprocess.run(["/usr/sbin/sysctl", "-n", "machdep.cpu.vendor"],
                                    capture_output=True, text=True, check=False)
            if vendor.stdout.strip() != "GenuineIntel":
                machine = "unknown"
    result = {"host_arch": "x86_64" if machine == "amd64" else machine}
    if binary:
        result["knix_sha256"] = hashlib.sha256(binary.read_bytes()).hexdigest()
    return result
