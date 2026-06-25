"""Custom exception hierarchy for the sniff package."""


class SniffError(Exception):
    """Base exception for all sniff package errors."""


class PrivilegeError(SniffError):
    """Raised when the process is not running with root privileges."""


class SocketCreationError(SniffError):
    """Raised when a raw socket cannot be created on the current platform."""


class PacketParseError(SniffError):
    """Raised when packet bytes cannot be parsed into a protocol header."""