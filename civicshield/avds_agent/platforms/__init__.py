"""Platform adapters for the AVDS agent (Linux, Windows and simulated)."""

from .base import BasePlatform, PrivilegedHelper
from .linux import LinuxPlatform
from .windows import WindowsPlatform
from .simulated import SimulatedPlatform

__all__ = ["BasePlatform", "PrivilegedHelper", "LinuxPlatform", "WindowsPlatform", "SimulatedPlatform"]
