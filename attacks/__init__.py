"""
Attacks package for Byzantine behavior simulation.
"""

from malicious_share import MaliciousShareAttacker
from invalid_signature import InvalidSignatureAttacker
from node_failure import NodeFailureSimulator

__all__ = ['MaliciousShareAttacker', 'InvalidSignatureAttacker', 'NodeFailureSimulator']
