"""AVDS - Adaptive Vulnerability Defense System.

Milestone 1 scope: data models, signed policy envelopes, and the
controller/agent communication skeleton (registration, heartbeat,
policy distribution).

Design invariant
----------------
AVDS applies *compensating controls*. It never claims to remove the root
cause of a vulnerability: installing the vendor patch (or removing the
vulnerable component) is the only complete fix. This invariant is encoded
in the policy data model, where ``remediation.patch_required`` is a
constant ``true``, and is surfaced in every report the system produces.

Nothing in this package exploits, scans, or attacks a target. Agents
enforce declarative controls received from the controller.
"""

__version__ = "0.1.0"

#: Version of the on-the-wire data model (policy, heartbeat, agent records).
SCHEMA_VERSION = "1.0"

__all__ = ["__version__", "SCHEMA_VERSION"]
