"""Exceptions used by xray2socks."""

from __future__ import annotations


class Xray2SocksError(Exception):
    """Base class for all errors raised by this package."""


class SubscriptionError(Xray2SocksError):
    """The subscription could not be downloaded or decoded."""


class SourceError(SubscriptionError):
    """A saved source collection could not be changed or read."""


class NodeError(Xray2SocksError):
    """A proxy link could not be parsed."""


class CoreError(Xray2SocksError):
    """Xray-core is missing, broken or could not be downloaded."""


class ProcessError(Xray2SocksError):
    """Xray could not be started or stopped."""


class ProbeError(Xray2SocksError):
    """A SOCKS5 endpoint did not answer."""
