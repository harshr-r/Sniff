"""Core raw-socket engine for packet capture and protocol dispatch."""

from __future__ import annotations

import logging
import os
import socket
import struct
from typing import Optional

from exceptions import PacketParseError, PrivilegeError, SocketCreationError
from parsers import IPv4Packet, TCPHeader, UDPHeader
from utils import HexDumper


class SnifferEngine:
    """Manage privileged raw socket capture and packet decoding."""

    def __init__(self, interface: Optional[str] = None, count: int = 0) -> None:
        """Initialize the sniffer engine.

        Args:
            interface: Optional interface name for best-effort socket binding.
            count: Maximum number of packets to capture. Zero means unlimited.

        Raises:
            PrivilegeError: If the process is not running as root.
        """

        if os.getuid() != 0:
            raise PrivilegeError(
                "Root privileges are required to open raw packet sockets."
            )

        self.interface = interface
        self.count = count
        self.logger = logging.getLogger(self.__class__.__name__)
        self.socket: Optional[socket.socket] = None

    def start(self) -> None:
        """Start the capture loop and decode packets until stopped."""

        try:
            self.socket = self._create_socket()
            self._apply_interface_binding(self.socket)

            captured = 0
            while self.count <= 0 or captured < self.count:
                try:
                    packet, _ = self.socket.recvfrom(65535)
                    self._handle_packet(packet)
                    captured += 1
                except PacketParseError as exc:
                    self.logger.error("Malformed packet encountered: %s", exc)
                except struct.error as exc:
                    self.logger.error("Malformed packet encountered: %s", exc)
        except KeyboardInterrupt:
            self.logger.info("Capture interrupted by user.")
        finally:
            self._close_socket()

    def _create_socket(self) -> socket.socket:
        """Create the first raw socket that the local platform accepts.

        Returns:
            A configured raw socket.

        Raises:
            SocketCreationError: If no raw-socket protocol succeeds.
        """

        protocol_candidates = [
            socket.IPPROTO_IP,
            socket.IPPROTO_TCP,
            socket.IPPROTO_UDP,
            socket.IPPROTO_ICMP,
        ]

        last_error: Optional[OSError] = None
        for protocol in protocol_candidates:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, protocol)
                self.logger.info("Created raw socket with protocol %s", protocol)
                return sock
            except OSError as exc:
                last_error = exc
                self.logger.warning(
                    "Raw socket creation failed for protocol %s: %s",
                    protocol,
                    exc,
                )

        raise SocketCreationError(
            "Unable to create a raw socket on this platform."
        ) from last_error

    def _apply_interface_binding(self, sock: socket.socket) -> None:
        """Bind the socket to a specific interface when the OS supports it."""

        if not self.interface:
            return

        # Linux exposes SO_BINDTODEVICE, while macOS often exposes IP_BOUND_IF.
        if hasattr(socket, "SO_BINDTODEVICE"):
            try:
                sock.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_BINDTODEVICE,
                    self.interface.encode("utf-8"),
                )
                self.logger.info("Bound capture socket to interface %s", self.interface)
                return
            except OSError as exc:
                self.logger.warning(
                    "SO_BINDTODEVICE failed for interface %s: %s",
                    self.interface,
                    exc,
                )

        if hasattr(socket, "IP_BOUND_IF") and hasattr(socket, "if_nametoindex"):
            try:
                interface_index = socket.if_nametoindex(self.interface)
                sock.setsockopt(
                    socket.IPPROTO_IP,
                    socket.IP_BOUND_IF,
                    interface_index,
                )
                self.logger.info("Bound capture socket to interface %s", self.interface)
                return
            except OSError as exc:
                self.logger.warning(
                    "IP_BOUND_IF failed for interface %s: %s",
                    self.interface,
                    exc,
                )

        self.logger.warning(
            "Interface binding is not supported on this platform; continuing unbound."
        )

    def _handle_packet(self, packet: bytes) -> None:
        """Decode a captured packet and emit a structured log summary."""

        try:
            ipv4_packet = IPv4Packet(packet)
        except struct.error as exc:
            raise PacketParseError("Failed to parse IPv4 header.") from exc

        protocol_name = self._protocol_name(ipv4_packet.protocol)
        self.logger.info(
            "IPv4 %s -> %s proto=%s ttl=%s ihl=%s",
            ipv4_packet.source_ip,
            ipv4_packet.destination_ip,
            protocol_name,
            ipv4_packet.ttl,
            ipv4_packet.ihl,
        )

        transport_payload = ipv4_packet.payload
        if ipv4_packet.protocol == socket.IPPROTO_TCP:
            self._log_tcp_packet(transport_payload)
        elif ipv4_packet.protocol == socket.IPPROTO_UDP:
            self._log_udp_packet(transport_payload)
        else:
            self.logger.info("Payload hex dump:\n%s", HexDumper.dump(transport_payload))

    def _log_tcp_packet(self, payload: bytes) -> None:
        """Parse and log TCP metadata and flags."""

        tcp_header = TCPHeader(payload)
        active_flags = ", ".join(
            flag for flag, enabled in tcp_header.flags.items() if enabled
        ) or "none"
        self.logger.info(
            "TCP %s -> %s flags=%s payload=%s bytes",
            tcp_header.source_port,
            tcp_header.destination_port,
            active_flags,
            len(tcp_header.payload),
        )
        if tcp_header.payload:
            self.logger.info("TCP payload hex dump:\n%s", HexDumper.dump(tcp_header.payload))

    def _log_udp_packet(self, payload: bytes) -> None:
        """Parse and log UDP metadata and payload size."""

        udp_header = UDPHeader(payload)
        self.logger.info(
            "UDP %s -> %s payload=%s bytes",
            udp_header.source_port,
            udp_header.destination_port,
            len(udp_header.payload),
        )
        if udp_header.payload:
            self.logger.info("UDP payload hex dump:\n%s", HexDumper.dump(udp_header.payload))

    def _protocol_name(self, protocol_number: int) -> str:
        """Translate IP protocol numbers to readable labels."""

        if protocol_number == socket.IPPROTO_TCP:
            return "TCP"
        if protocol_number == socket.IPPROTO_UDP:
            return "UDP"
        if protocol_number == socket.IPPROTO_ICMP:
            return "ICMP"
        return f"UNKNOWN({protocol_number})"

    def _close_socket(self) -> None:
        """Close the active raw socket if one was created."""

        if self.socket is not None:
            self.socket.close()
            self.socket = None