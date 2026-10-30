"""WARDEN Analysis Endpoint (reference implementation).

Run with::

    python3 -m endpoint.server --port 8787 --secret devsecret
"""

from .analyzer import ANALYZER_VERSION, analyze

__all__ = ["ANALYZER_VERSION", "analyze"]
