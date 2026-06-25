"""Protocol parsers for IPv4, TCP, and UDP frames."""

from __future__ import annotations

import socket
import struct
from typing import Dict


class IPv4Packet:
    """Parse and expose fields from an IPv4 packet header."""

    def __init__(self, raw_data: bytes) -> None:
        """Parse the supplied IPv4 packet bytes.

        Args:
            raw_data: A packet buffer beginning with an IPv4 header.

        Raises:
            struct.error: If the packet buffer is too short for IPv4 parsing.
        """

        header = struct.unpack("!BBHHHBBH4s4s", raw_data[:20])
        version_ihl = header[0]
        self.version = version_ihl >> 4
        self.ihl = version_ihl & 0x0F
        self.header_length = self.ihl * 4
        self.dscp_ecn = header[1]
        self.total_length = header[2]
        self.identification = header[3]
        self.flags_fragment_offset = header[4]
        self.ttl = header[5]
        self.protocol = header[6]
        self.header_checksum = header[7]
        self.source_ip = socket.inet_ntoa(header[8])
        self.destination_ip = socket.inet_ntoa(header[9])
        self.payload_offset = self.header_length
        self.payload = raw_data[self.payload_offset:]


class TCPHeader:
    """Parse and expose fields from a TCP segment header."""

    def __init__(self, raw_data: bytes) -> None:
        """Parse the supplied TCP segment bytes.

        Args:
            raw_data: A packet payload beginning with a TCP header.

        Raises:
            struct.error: If the TCP header is too short to unpack safely.
        """

        header = struct.unpack("!HHLLHHHH", raw_data[:20])
        offset_reserved_flags = header[4]
        self.source_port = header[0]
        self.destination_port = header[1]
        self.sequence_number = header[2]
        self.acknowledgement_number = header[3]
        self.data_offset = (offset_reserved_flags >> 12) * 4
        self.window_size = header[5]
        self.checksum = header[6]
        self.urgent_pointer = header[7]
        self.flags = self._parse_flags(offset_reserved_flags)
        self.payload = raw_data[self.data_offset:]

    def _parse_flags(self, offset_reserved_flags: int) -> Dict[str, bool]:
        """Map TCP control flags to booleans using bitwise masks."""

        # The lower nine bits carry the control flags in modern TCP headers.
        return {
            "URG": bool(offset_reserved_flags & 0x20),
            "ACK": bool(offset_reserved_flags & 0x10),
            "PSH": bool(offset_reserved_flags & 0x08),
            "RST": bool(offset_reserved_flags & 0x04),
            "SYN": bool(offset_reserved_flags & 0x02),
            "FIN": bool(offset_reserved_flags & 0x01),
        }


class UDPHeader:
    """Parse and expose fields from a UDP datagram header."""

    def __init__(self, raw_data: bytes) -> None:
        """Parse the supplied UDP datagram bytes.

        Args:
            raw_data: A packet payload beginning with a UDP header.

        Raises:
            struct.error: If the UDP header is too short to unpack safely.
        """

        header = struct.unpack("!HHHH", raw_data[:8])
        self.source_port = header[0]
        self.destination_port = header[1]
        self.length = header[2]
        self.checksum = header[3]
        self.payload = raw_data[8:]