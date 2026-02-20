"""
controller.py
Main program logic. Controls interaction between the CLI and scanner.
"""

import sys

from cli import CLI
import const
from src.scanner import Scanner


class Controller:
    def __init__(self):
        print(f"TCP port scanner version {const.VERSION}")
        print("Author: Matthew Beardwell")
        print("Performs a basic TCP connect scan and grabs banners where they exist.")
        self.__ui: CLI = CLI()
        self.__verbose = self.__ui.get_verbose()
        self.__ipv4_address: str = self.__ui.get_ipv4_address()
        self.__port_from: int = self.__ui.get_port_from()
        self.__port_to: int = self.__ui.get_port_to()

    def run(self):
        ## Check host is reachable.
        if not Scanner.is_reachable(self.__ipv4_address):
            print(
                f"Host {self.__ipv4_address} appears to be unreachable. The scan may not show valid results."
            )
            if self.__ui.get_prompts_yes():
                print("Would you like to continue scan? (Y/n) >>> Y")
            else:
                if not self.__ui.get_user_response(
                    "Would you like to continue scan? (Y/n) >>> "
                ):
                    sys.exit()

        if self.__verbose:
            if self.__ui.get_port_from() == self.__ui.get_port_to():
                print(
                    f"Running TCP Connect scans for IPv4 address {self.__ipv4_address} for TCP port {self.__port_from}"
                )
            else:
                print(
                    f"Running TCP Connect scans for IPv4 address {self.__ipv4_address} for TCP port range {self.__port_from}-{self.__port_to}"
                )
        else:
            print("Scanning TCP ports")

        open_ports = Scanner.scan_port_range(
            self.__ipv4_address, self.__port_from, self.__port_to
        )

        ## Print results.
        if len(open_ports.keys()) == 0:
            if self.__port_from == self.__port_to:
                print(f"TCP Port {self.__port_from} is not open at {self.__ipv4_address}")
            else:
                print(
                    f"No open TCP ports in the range {self.__port_from}-{self.__port_to} at {self.__ipv4_address}"
                )
        else:
            # Print ports and banner if found.
            print("Open TCP ports: ")
            banner: bytes | None = None
            for port in sorted(open_ports.keys()):
                banner = open_ports.get(port)
                if banner is not None:
                    print(f"{port} | Banner: {banner}")
                else:
                    print(f"{port} | No banner received")

        # Output results to a file.
        output_file: str | None = self.__ui.get_output_file()
        if output_file is not None:
            try:
                with open(output_file, "w", encoding="utf-8") as file:
                    print(f"Writing results to '{output_file}'")

                    file.write(
                        f"TCP Connect scan results for IPv4 address {self.__ipv4_address} with TCP port range {self.__port_from} to {self.__port_to}\n"
                    )

                    if len(open_ports.keys()) == 0:
                        file.write(
                            f"No open TCP ports in range {self.__port_from} to {self.__port_to}\n"
                        )
                    else:
                        file.write(
                            f"Open TCP ports in range {self.__port_from} to {self.__port_to}:\n"
                        )
                        banner: bytes | None = None
                        for port in sorted(open_ports.keys()):
                            banner = open_ports.get(port)

                            if banner is not None:
                                file.write(f"{port} | Banner: {banner}\n")
                            else:
                                file.write(f"{port} | No banner recieved\n")

            except IOError:
                print(f"Failed to write to '{output_file}'")
