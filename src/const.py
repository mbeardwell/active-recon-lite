from typing import Final, List

VERSION: str = "1.0.1"

MAX_SIMUL_SCANS: Final[int] = 8
BANNER_LEN: Final[int] = 1024  # bytes
SCAN_TIMEOUT: Final[int] = 3  # seconds
DEFAULT_TCP_PORTS: Final[List[int]] = [20, 21, 22, 23, 25, 80, 443]

PORT_MAX: Final[int] = 2**16 - 1
PORT_MIN: Final[int] = 1
