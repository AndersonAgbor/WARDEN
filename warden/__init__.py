"""WARDEN — outbound link interception, analysis, and verdict popup agent.

A background endpoint agent that observes URL links leaving a machine, submits
them to an analysis endpoint, and surfaces the verdict as a popup.

Reference: SRS-WARDEN-001 (see SRS-Warden.md in the project root).
"""

__version__ = "0.1.0"
CONTRACT_VERSION = "1.0"

__all__ = ["__version__", "CONTRACT_VERSION"]
