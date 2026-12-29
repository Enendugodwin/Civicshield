"""Test package.

Quiet the library down during tests: the agent client logs expected failures
on purpose, and those lines should not pollute test output. Setting the level
on the parent logger keeps child loggers silent because they inherit it.
"""

import logging

logging.getLogger("avds").setLevel(logging.CRITICAL)
