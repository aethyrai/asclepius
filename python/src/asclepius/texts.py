"""Fixed sentences that go into signed evidence and scan results.

They are in one module so that the code that WRITES a report (cli.py) and the code that RECOGNISES
the tool's own reports (ownreports.py) use the same text. A report whose sentence differs from these
is not one of ours, and it is scanned like any other file."""
from __future__ import annotations

READINESS_CRITERION = (
    "no Shor-breakable (RSA/ECC/DH/DSA) cryptography in the scanned scope (see coverage); "
    "Grover-weakened/legacy crypto is reported but non-blocking; an unreadable path, an unclassified "
    "SSH/TLS settings name, a settings value that a template fills in, an unparsed part of a settings "
    "file or a finding that a pq-allow marker sets aside blocks the claim (see coverage.suppressed_lines)")

COVERAGE_NOTE = ("readiness covers source UNDER the path only; excluded dirs and archives "
                 "(.whl/.jar/.tar) are NOT examined — vendored crypto there is not reflected")

SETTINGS_NOTE = ("a settings directive that is ABSENT gives no finding: the defaults of the server "
                 "are not known to a file scan")

EXCLUDED_CLASSES = ("archive contents", "compiled binaries", "excluded directories",
                    "paths deeper than max_depth", "unreadable paths", "dynamic or FFI crypto use")
SCANS = ("source patterns", "certificates/keys", "SSH/TLS settings", "declared dependencies")
