"""Utility helpers for packet formatting and presentation."""

from __future__ import annotations


class HexDumper:
    """Render binary payloads in a canonical hex and ASCII layout."""

    @staticmethod
    def dump(data: bytes, width: int = 16) -> str:
        """Return a canonical hex/ASCII dump of the supplied bytes.

        Args:
            data: The raw packet or payload bytes to render.
            width: Number of bytes displayed per row.

        Returns:
            A multi-line string matching the familiar hexdump -C style.
        """

        lines = []
        for offset in range(0, len(data), width):
            chunk = data[offset:offset + width]
            hex_bytes = HexDumper._format_hex_bytes(chunk, width)
            ascii_bytes = HexDumper._format_ascii_bytes(chunk)
            lines.append(f"{offset:08x}  {hex_bytes}  |{ascii_bytes}|")
        return "\n".join(lines)

    @staticmethod
    def _format_hex_bytes(chunk: bytes, width: int) -> str:
        """Format one row of bytes into grouped hexadecimal pairs."""

        byte_columns = ["  "] * width
        for index, value in enumerate(chunk):
            byte_columns[index] = f"{value:02x}"

        left_half = " ".join(byte_columns[:8])
        right_half = " ".join(byte_columns[8:])
        return f"{left_half}  {right_half}"

    @staticmethod
    def _format_ascii_bytes(chunk: bytes) -> str:
        """Convert printable bytes to characters and other bytes to dots."""

        characters = []
        for value in chunk:
            if 32 <= value <= 126:
                characters.append(chr(value))
            else:
                characters.append(".")
        return "".join(characters)