"""SIME endpoint agent — lightweight cross-platform log shipper.

The package is **standard-library only** on purpose: installing an agent on a
machine in the SOC network must not require pip, a virtualenv, or network
access to a package index. Linux ships Python; Windows installers either find
Python or fetch the official embeddable runtime.

Public entry point::

    python -m sime_agent run --config /etc/sime-agent/agent.json
"""

from __future__ import annotations

__version__ = "1.0.0"
AGENT_NAME = "SIME-Agent"

__all__ = ["AGENT_NAME", "__version__"]
