"""
Attacks package for Byzantine behavior simulation.
"""

from attacks.malicious_share import MaliciousShareAttacker
from attacks.invalid_signature import InvalidSignatureAttacker
from attacks.node_failure import NodeFailureSimulator

__all__ = ['MaliciousShareAttacker', 'InvalidSignatureAttacker', 'NodeFailureSimulator']
