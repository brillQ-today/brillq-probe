"""brillQ Probe: test an MCP server the way an agent experiences it."""

from .checks import definitions, scan_text
from .client import Client, HttpTransport, ProtocolError, Session, StdioTransport, Transport
from .probe import (
    Report,
    compare_lock,
    cross_server,
    lint,
    load_config,
    looks_read_only,
    make_lock,
    probe,
)
from .tokens import TokenCounter, token_counter
from .words import Finding

__version__ = "0.1.0"

__all__ = [
    "Client",
    "Finding",
    "HttpTransport",
    "ProtocolError",
    "Report",
    "Session",
    "StdioTransport",
    "TokenCounter",
    "Transport",
    "__version__",
    "compare_lock",
    "cross_server",
    "definitions",
    "lint",
    "load_config",
    "looks_read_only",
    "make_lock",
    "probe",
    "scan_text",
    "token_counter",
]
