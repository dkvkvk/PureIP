"""Compatibility imports for callers using the former tabs module."""

from .pages.diagnostics import DiagnosticsTab
from .pages.scanner import ScannerTab
from .pages.guard import GuardTab
from .pages.history import HistoryTab
from .pages.settings import SettingsTab
from .pages.claude import ClaudeTab

__all__ = ('DiagnosticsTab', 'ScannerTab', 'GuardTab', 'HistoryTab', 'SettingsTab', 'ClaudeTab')
