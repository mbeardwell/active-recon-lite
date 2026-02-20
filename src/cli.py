"""
interface.py
Coordinates interaction with user by initially parsing arguments then prompting for responses.
"""

import argparse
import re
import sys
from typing import Final, Tuple

import const


class CLI:
    # Setup Argparse to parse input strings.
    def __init__(self):
        self.__parser: argparse.ArgumentParser = argparse.ArgumentParser(
            prog="activereconlite.py",
            description="Scans an IPv4 address for open TCP ports with a TCP Connect scan.",
        )
        self.__parser.add_argument("ipv4_address", help="IPv4 address to scan")
        self.__parser.add_argument(
            "-p", "--ports", help="Range of TCP Ports to scan (e.g. 123, 1-65536)"
        )
        self.__parser.add_argument("-v", "--verbose", action="store_true")
        self.__parser.add_argument("-o", "--output", help="Filename to write output to")
        self.__parser.add_argument(
            "-y", "--yes", action="store_true", help="Replies yes to any prompts"
        )
        self.__parse_args()

    def __parse_args(self) -> None:
        try:
            args: argparse.Namespace = self.__parser.parse_args()

            self.__ipv4_address: str = self.__parse_ipv4_address(args.ipv4_address)
            self.__port_from: int
            self.__port_to: int
            (self.__port_from, self.__port_to) = self.__parse_port_range(args.ports)

            self.__verbose: bool = args.verbose
            self.__output_file: str = args.output
            self.__prompts_yes: bool = args.yes
        except argparse.ArgumentTypeError as e:
            print(f"{e}")
            sys.exit(1)

    def get_user_response(self, prompt: str) -> bool:
        if self.__prompts_yes:
            print(prompt + "y")
            return True

        response: str | None = None
        while response not in ["y", "n"]:
            response = input(prompt)
            if len(response) == 0:
                continue
            response = response.lower()[0]

        return response == "y"

    def get_ipv4_address(self) -> str:
        return self.__ipv4_address

    def get_port_from(self) -> int:
        return self.__port_from

    def get_port_to(self) -> int:
        return self.__port_to

    def get_prompts_yes(self) -> bool:
        return self.__prompts_yes

    def get_output_file(self) -> str | None:
        return self.__output_file

    def get_verbose(self) -> bool:
        return self.__verbose

    # Validates the input argument IPv4 address.
    def __parse_ipv4_address(self, input_str: str | None) -> str:
        if input_str is None:
            raise argparse.ArgumentError(None, "Must enter IPv4 address")

        REGEX = r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$"
        IPV4_NUM_ARGS: int = 4

        regex_match: re.Match[str] | None = re.match(REGEX, input_str)

        err_invalid_ip = argparse.ArgumentTypeError(
            None, f"Invalid format for IPv4 address: {input_str}"
        )

        if regex_match is None:
            raise err_invalid_ip

        try:
            values = [int(regex_match.group(i)) for i in range(1, IPV4_NUM_ARGS + 1)]
            for v in values:
                if not (0 <= v <= 255):
                    raise ValueError(v)
        except ValueError as e:
            raise err_invalid_ip from e

        return input_str

    # Validates the input argument port range.
    def __parse_port_range(self, ports: str | None) -> Tuple[int, int]:
        if ports is None:
            return (const.PORT_MIN, const.PORT_MAX)

        REGEX: Final = r"^(\d{0,5})(\-(\d{0,5}))?$"
        PORT_MIN_CAPT_GRP: Final[int] = 1
        PORT_MAX_CAPT_GRP: Final[int] = 3

        err_invalid_range = argparse.ArgumentTypeError(f"Invalid port range: {ports}")

        regex_match = re.match(REGEX, ports)
        if regex_match is None:
            raise err_invalid_range

        try:
            port_from: int = int(regex_match.group(PORT_MIN_CAPT_GRP))
            port_to: int = (
                int(regex_match.group(PORT_MAX_CAPT_GRP))
                if regex_match.group(PORT_MAX_CAPT_GRP) is not None
                else port_from
            )

            if not (const.PORT_MIN <= port_from <= const.PORT_MAX) or not (
                const.PORT_MIN <= port_to <= const.PORT_MAX
            ):
                raise err_invalid_range

        except ValueError as e:
            raise err_invalid_range from e

        return (port_from, port_to)
