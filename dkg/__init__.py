"""
DKG package for Distributed Key Generation.
"""

import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dkg.polynomial import ShamirSecretSharing, Polynomial
from dkg.key_generation import DistributedKeyGeneration, DKGShare, DKGCommitment, DKGResult

__all__ = ['ShamirSecretSharing', 'Polynomial', 'DistributedKeyGeneration', 'DKGShare', 'DKGCommitment', 'DKGResult']
