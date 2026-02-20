"""
scanner.py
Simple TCP Connect port scanner
"""

import multiprocessing as mp
import socket
from typing import Dict, List, Set

import const


class Scanner:
    # Asynchronous port scan - allows multiple simultaneous scans.
    @staticmethod
    def scan_port_async(ipv4_address: str, port: str, verbose: bool):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(const.SCAN_TIMEOUT)

            try:
                sock.connect((ipv4_address, port))
            except ConnectionRefusedError:
                return None
            except Exception as e:
                if verbose:
                    print(f"Error: {e}")
                return None

            try:
                banner = sock.recv(const.BANNER_LEN).decode(errors="ignore").strip()
            except TimeoutError:
                banner = None

            sock.close()

            return (port, banner)

    @staticmethod
    def is_reachable_async(ipv4_address: str, port: str):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(const.SCAN_TIMEOUT)
            try:
                sock.connect((ipv4_address, port))
                return True
            except socket.timeout:
                return False
            except ConnectionRefusedError:
                return False

    # May trigger false negatives as a firewall may filter these packets even when the host is reachable via other ports.
    @staticmethod
    def is_reachable(ipv4_address: str, ports: List[int] = const.DEFAULT_TCP_PORTS):
        with mp.Pool(processes=const.MAX_SIMUL_SCANS) as pool:
            successes = pool.starmap(
                Scanner.is_reachable_async, [(ipv4_address, port) for port in ports]
            )
            return True in successes

    ## Asynchronous port scanning.
    @staticmethod
    def scan_port_range(
        ipv4_address: str, port_from: int, port_to: int, verbose=False
    ) -> Dict:
        with mp.Pool(processes=const.MAX_SIMUL_SCANS) as pool:
            open_ports_unprocessed: Set = set(
                pool.starmap(
                    Scanner.scan_port_async,
                    [
                        (ipv4_address, port, verbose)
                        for port in range(port_from, port_to + 1)
                    ],
                )
            )
            open_ports_unprocessed.remove(None)
            open_ports_unprocessed_sorted: List = sorted(
                open_ports_unprocessed, key=lambda t: t[0]
            )

            open_ports: Dict = {}
            for port, banner in open_ports_unprocessed_sorted:
                open_ports[port] = banner

        return open_ports
