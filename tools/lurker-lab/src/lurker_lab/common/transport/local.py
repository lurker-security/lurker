"""Local native identity and machine lock commands for Build and QA."""

import subprocess


class LocalTransport:
    def run(self, argv):
        result = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
        if result.returncode:
            raise RuntimeError(result.stderr.decode(errors="replace"))
        return result
