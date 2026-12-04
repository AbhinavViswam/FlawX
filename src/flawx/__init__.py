"""FlawX - local-first security scanner for web apps."""

import logging

__version__ = "0.0.1"

# Library code must stay silent unless the CLI (or the embedding app) configures logging.
logging.getLogger(__name__).addHandler(logging.NullHandler())
