import json
import hashlib
import hmac
import secrets
import logging
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Optional, Any, Tuple, Callable
from dataclasses import dataclass, field, asdict
from enum import Enum
from functools import wraps
import threading
import copy

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False

from app.services.config_center_service import (
    DynamicConfigCenter,
    ConfigChangeEvent,
    config_center
)

logger = logging.getLogger(__name__)


class SecAggPhase(Enum):
    IDLE = 'idle'
    KEY_EXCHANGE = 'key_exchange'
    MASK_GENERATION = 'mask_generation'
    UPDATE_SUBMISSION = 'update_submission'
    AGGREGATION = 'aggregation'
    COMPLETED = 'completed'
    ABORTED = 'aborted'


class SecAggStatus(Enum):
    PENDING = 'pending'
    READY = 'ready'
    SUBMITTED = 'submitted'
    DROPOUT = 'dropout'
    CORRUPT = 'corrupt'


@dataclass
class SecAggKeyPair:
    key_id: str
    public_key: bytes
    private_key: bytes
    partner_id: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'key_id': self.key_id,
            'public_key_hex': self.public_key.hex(),
            'partner_id': self.partner_id,
            'created_at': self.created_at.isoformat()
        }


@dataclass
class SecAggMask:
    mask_id: str
    target_partner_id: str
    mask_value: Any
    is_positive: bool
    round_id: int
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'mask_id': self.mask_id,
            'target_partner_id': self.target_partner_id,
            'is_positive': self.is_positive,
            'round_id': self.round_id,
            'created_at': self.created_at.isoformat()
        }


@dataclass
class SecAggUpdate:
    update_id: str
    partner_id: str
    round_id: int
    
    masked_weights: Dict[str, Any]
    sample_count: int
    
    signature: str = ''
    submitted_at: datetime = field(default_factory=datetime.utcnow)
    
    verification_status: SecAggStatus = SecAggStatus.PENDING
    verification_message: str = ''
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'update_id': self.update_id,
            'partner_id': self.partner_id,
            'round_id': self.round_id,
            'sample_count': self.sample_count,
            'verification_status': self.verification_status.value,
            'verification_message': self.verification_message,
            'submitted_at': self.submitted_at.isoformat()
        }


@dataclass
class SecAggRound:
    round_id: int
    round_name: str
    
    phase: SecAggPhase = SecAggPhase.IDLE
    status: SecAggStatus = SecAggStatus.PENDING
    
    participating_partners: List[str] = field(default_factory=list)
    partner_status: Dict[str, SecAggStatus] = field(default_factory=dict)
    
    key_pairs: Dict[str, SecAggKeyPair] = field(default_factory=dict)
    exchanged_keys: Dict[str, Dict[str, bytes]] = field(default_factory=dict)
    
    masks: Dict[str, List[SecAggMask]] = field(default_factory=dict)
    
    updates: Dict[str, SecAggUpdate] = field(default_factory=dict)
    
    aggregated_weights: Dict[str, Any] = field(default_factory=dict)
    final_accuracy: Optional[float] = None
    
    dropout_threshold: float = 0.3
    required_partners: int = 2
    
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    aborted_at: Optional[datetime] = None
    abort_reason: str = ''
    
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    _lock: threading.RLock = field(default_factory=threading.RLock)
    
    def get_active_partners(self) -> List[str]:
        return [
            p for p in self.participating_partners
            if self.partner_status.get(p) not in [SecAggStatus.DROPOUT, SecAggStatus.CORRUPT]
        ]
    
    def get_submitted_updates(self) -> List[SecAggUpdate]:
        return [
            u for u in self.updates.values()
            if u.verification_status == SecAggStatus.SUBMITTED
        ]
    
    def can_aggregate(self) -> bool:
        submitted = len(self.get_submitted_updates())
        total = len(self.participating_partners)
        
        if total == 0:
            return False
        
        dropout_rate = 1 - (submitted / total)
        return submitted >= self.required_partners and dropout_rate <= self.dropout_threshold
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'round_id': self.round_id,
            'round_name': self.round_name,
            'phase': self.phase.value,
            'status': self.status.value,
            'participating_partners': self.participating_partners,
            'partner_status': {k: v.value for k, v in self.partner_status.items()},
            'submitted_updates_count': len(self.get_submitted_updates()),
            'dropout_threshold': self.dropout_threshold,
            'required_partners': self.required_partners,
            'can_aggregate': self.can_aggregate(),
            'final_accuracy': self.final_accuracy,
            'started_at': self.started_at.isoformat() if self.started_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'aborted_at': self.aborted_at.isoformat() if self.aborted_at else None,
            'abort_reason': self.abort_reason,
            'metadata': self.metadata
        }


class SecureAggregationProtocol:
    _instance = None
    _lock = threading.RLock()
    
    SECRET_SIZE = 32
    KEY_SIZE = 256
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance
    
    def __init__(self):
        if self._initialized:
            return
        
        with self._lock:
            if self._initialized:
                return
            
            self._initialized = True
            self.config_center = config_center
            
            self.rounds: Dict[int, SecAggRound] = {}
            self.current_round_id: int = 0
            
            self._global_lock = threading.RLock()
            
            self._load_config()
            self._initialized_at = datetime.utcnow()
            
            logger.info('SecureAggregationProtocol initialized')
    
    def _load_config(self):
        self.enabled = self.config_center.get('SECAGG_ENABLED', True)
        self.dropout_threshold = self.config_center.get('SECAGG_DROPOUT_THRESHOLD', 0.3)
        self.required_partners = self.config_center.get('SECAGG_REQUIRED_PARTNERS', 2)
        self.verification_enabled = self.config_center.get('SECAGG_VERIFICATION_ENABLED', True)
        self.mask_scale = self.config_center.get('SECAGG_MASK_SCALE', 1e6)
    
    def _generate_key_id(self) -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        random_suffix = secrets.token_hex(8)
        return f'SK_{timestamp}_{random_suffix}'
    
    def _generate_mask_id(self) -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        random_suffix = secrets.token_hex(6)
        return f'MK_{timestamp}_{random_suffix}'
    
    def _generate_update_id(self) -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        random_suffix = secrets.token_hex(6)
        return f'UP_{timestamp}_{random_suffix}'
    
    def _generate_key_pair(self) -> Tuple[bytes, bytes]:
        private_key = secrets.token_bytes(self.SECRET_SIZE)
        public_key = hashlib.sha256(private_key).digest()
        return public_key, private_key
    
    def _derive_shared_secret(self, private_key: bytes, public_key: bytes) -> bytes:
        combined = private_key + public_key
        shared_secret = hashlib.sha256(combined).digest()
        return shared_secret
    
    def _generate_mask_from_secret(
        self,
        shared_secret: bytes,
        weight_shape: Any,
        is_positive: bool
    ) -> Any:
        seed = int.from_bytes(shared_secret[:8], 'big')
        
        if isinstance(weight_shape, (int, float)):
            rng = np.random.default_rng(seed) if HAS_NUMPY else None
            if rng:
                mask = float(rng.normal(0, self.mask_scale))
            else:
                mask = float(hash(shared_secret) % int(self.mask_scale * 2) - self.mask_scale)
            return mask if is_positive else -mask
        
        elif isinstance(weight_shape, list):
            length = len(weight_shape)
            rng = np.random.default_rng(seed) if HAS_NUMPY else None
            
            if rng:
                mask_array = rng.normal(0, self.mask_scale, length)
            else:
                mask_array = [
                    float(hash(shared_secret + bytes([i])) % int(self.mask_scale * 2) - self.mask_scale)
                    for i in range(length)
                ]
            
            if not is_positive:
                if HAS_NUMPY:
                    mask_array = -mask_array
                else:
                    mask_array = [-x for x in mask_array]
            
            return mask_array.tolist() if HAS_NUMPY else mask_array
        
        return weight_shape
    
    def _apply_masks(
        self,
        weights: Dict[str, Any],
        masks: List[SecAggMask]
    ) -> Dict[str, Any]:
        if not HAS_NUMPY:
            return weights
        
        masked = copy.deepcopy(weights)
        
        for mask in masks:
            mask_value = mask.mask_value
            sign = 1.0 if mask.is_positive else -1.0
            
            for key in masked:
                if isinstance(masked[key], (int, float)):
                    if isinstance(mask_value, (int, float)):
                        masked[key] += sign * mask_value
                elif isinstance(masked[key], list) and isinstance(mask_value, list):
                    if len(masked[key]) == len(mask_value):
                        for i in range(len(masked[key])):
                            if isinstance(masked[key][i], (int, float)):
                                masked[key][i] += sign * mask_value[i]
        
        return masked
    
    def _aggregate_masked_updates(
        self,
        updates: List[SecAggUpdate]
    ) -> Tuple[Dict[str, Any], int]:
        if not updates:
            return {}, 0
        
        total_samples = sum(u.sample_count for u in updates)
        
        if total_samples == 0:
            return {}, 0
        
        aggregated = {}
        weight_shapes = {}
        
        first_update = updates[0]
        for key, value in first_update.masked_weights.items():
            weight_shapes[key] = value
            if isinstance(value, (int, float)):
                aggregated[key] = 0.0
            elif isinstance(value, list):
                aggregated[key] = [0.0] * len(value)
            else:
                aggregated[key] = value
        
        for update in updates:
            weight = update.sample_count / total_samples
            
            for key in aggregated:
                value = update.masked_weights.get(key)
                if value is None:
                    continue
                
                if isinstance(value, (int, float)) and isinstance(aggregated[key], float):
                    aggregated[key] += value * weight
                elif isinstance(value, list) and isinstance(aggregated[key], list):
                    if len(value) == len(aggregated[key]):
                        for i in range(len(value)):
                            if isinstance(value[i], (int, float)):
                                aggregated[key][i] += value[i] * weight
        
        return aggregated, total_samples
    
    def _verify_update_signature(
        self,
        update: SecAggUpdate,
        public_key: bytes
    ) -> bool:
        if not self.verification_enabled:
            return True
        
        if not update.signature:
            return False
        
        data = f"{update.update_id}:{update.round_id}:{update.partner_id}:{update.sample_count}"
        data_bytes = data.encode()
        
        expected_signature = hmac.new(
            public_key,
            data_bytes,
            hashlib.sha256
        ).hexdigest()
        
        return hmac.compare_digest(update.signature, expected_signature)
    
    def start_secagg_round(
        self,
        round_name: str,
        participating_partners: List[str],
        metadata: Optional[Dict[str, Any]] = None
    ) -> Optional[SecAggRound]:
        if not self.enabled:
            logger.warning('Secure Aggregation is disabled')
            return None
        
        if len(participating_partners) < self.required_partners:
            logger.warning(
                f'Not enough partners for SecAgg. Need {self.required_partners}, have {len(participating_partners)}'
            )
            return None
        
        with self._global_lock:
            self.current_round_id += 1
            round_id = self.current_round_id
            
            round_obj = SecAggRound(
                round_id=round_id,
                round_name=round_name or f'SecAgg_Round_{round_id}',
                phase=SecAggPhase.KEY_EXCHANGE,
                participating_partners=list(participating_partners),
                partner_status={p: SecAggStatus.PENDING for p in participating_partners},
                dropout_threshold=self.dropout_threshold,
                required_partners=self.required_partners,
                started_at=datetime.utcnow(),
                metadata=metadata or {}
            )
            
            self.rounds[round_id] = round_obj
            
            logger.info(
                f'SecAgg round {round_id} started with {len(participating_partners)} partners'
            )
            
            return round_obj
    
    def generate_key_pair_for_round(
        self,
        round_id: int,
        partner_id: str
    ) -> Optional[SecAggKeyPair]:
        with self._global_lock:
            round_obj = self.rounds.get(round_id)
            if not round_obj:
                logger.error(f'Round {round_id} not found')
                return None
            
            if round_obj.phase != SecAggPhase.KEY_EXCHANGE:
                logger.error(f'Invalid phase for key exchange: {round_obj.phase}')
                return None
            
            public_key, private_key = self._generate_key_pair()
            
            key_pair = SecAggKeyPair(
                key_id=self._generate_key_id(),
                public_key=public_key,
                private_key=private_key,
                partner_id=partner_id
            )
            
            round_obj.key_pairs[partner_id] = key_pair
            round_obj.partner_status[partner_id] = SecAggStatus.READY
            
            logger.info(f'Key pair generated for partner {partner_id} in round {round_id}')
            
            return key_pair
    
    def get_exchanged_keys(
        self,
        round_id: int,
        requesting_partner_id: str
    ) -> Dict[str, bytes]:
        with self._global_lock:
            round_obj = self.rounds.get(round_id)
            if not round_obj:
                return {}
            
            public_keys = {}
            for partner_id, key_pair in round_obj.key_pairs.items():
                if partner_id != requesting_partner_id:
                    public_keys[partner_id] = key_pair.public_key
            
            return public_keys
    
    def advance_to_mask_generation(self, round_id: int) -> bool:
        with self._global_lock:
            round_obj = self.rounds.get(round_id)
            if not round_obj:
                return False
            
            if round_obj.phase != SecAggPhase.KEY_EXCHANGE:
                return False
            
            ready_count = sum(
                1 for s in round_obj.partner_status.values()
                if s == SecAggStatus.READY
            )
            
            if ready_count < round_obj.required_partners:
                logger.warning(f'Not enough partners ready: {ready_count}/{round_obj.required_partners}')
                return False
            
            round_obj.phase = SecAggPhase.MASK_GENERATION
            
            logger.info(f'Round {round_id} advanced to MASK_GENERATION phase')
            return True
    
    def generate_masks_for_partner(
        self,
        round_id: int,
        partner_id: str,
        other_partners: List[str],
        key_pair: SecAggKeyPair,
        other_public_keys: Dict[str, bytes],
        weight_template: Dict[str, Any]
    ) -> List[SecAggMask]:
        with self._global_lock:
            round_obj = self.rounds.get(round_id)
            if not round_obj:
                return []
            
            if round_obj.phase != SecAggPhase.MASK_GENERATION:
                logger.error(f'Invalid phase for mask generation: {round_obj.phase}')
                return []
            
            masks = []
            
            for other_partner in other_partners:
                if other_partner == partner_id:
                    continue
                
                other_public_key = other_public_keys.get(other_partner)
                if other_public_key is None:
                    logger.warning(f'No public key for partner {other_partner}')
                    continue
                
                shared_secret = self._derive_shared_secret(
                    key_pair.private_key,
                    other_public_key
                )
                
                is_positive = partner_id < other_partner
                
                mask_value = {}
                for key, shape in weight_template.items():
                    mask_value[key] = self._generate_mask_from_secret(
                        shared_secret + key.encode(),
                        shape,
                        is_positive
                    )
                
                mask = SecAggMask(
                    mask_id=self._generate_mask_id(),
                    target_partner_id=other_partner,
                    mask_value=mask_value,
                    is_positive=is_positive,
                    round_id=round_id
                )
                
                masks.append(mask)
            
            round_obj.masks[partner_id] = masks
            round_obj.partner_status[partner_id] = SecAggStatus.READY
            
            logger.info(f'Generated {len(masks)} masks for partner {partner_id} in round {round_id}')
            
            return masks
    
    def advance_to_update_submission(self, round_id: int) -> bool:
        with self._global_lock:
            round_obj = self.rounds.get(round_id)
            if not round_obj:
                return False
            
            if round_obj.phase != SecAggPhase.MASK_GENERATION:
                return False
            
            round_obj.phase = SecAggPhase.UPDATE_SUBMISSION
            
            logger.info(f'Round {round_id} advanced to UPDATE_SUBMISSION phase')
            return True
    
    def submit_masked_update(
        self,
        round_id: int,
        partner_id: str,
        model_weights: Dict[str, Any],
        sample_count: int,
        masks: List[SecAggMask],
        signature: str = ''
    ) -> Tuple[bool, str]:
        with self._global_lock:
            round_obj = self.rounds.get(round_id)
            if not round_obj:
                return False, f'Round {round_id} not found'
            
            if round_obj.phase != SecAggPhase.UPDATE_SUBMISSION:
                return False, f'Invalid phase: {round_obj.phase}'
            
            masked_weights = self._apply_masks(model_weights, masks)
            
            update_id = self._generate_update_id()
            
            update = SecAggUpdate(
                update_id=update_id,
                partner_id=partner_id,
                round_id=round_id,
                masked_weights=masked_weights,
                sample_count=sample_count,
                signature=signature,
                verification_status=SecAggStatus.PENDING
            )
            
            key_pair = round_obj.key_pairs.get(partner_id)
            if key_pair and signature:
                if self._verify_update_signature(update, key_pair.public_key):
                    update.verification_status = SecAggStatus.SUBMITTED
                    update.verification_message = 'Signature verified'
                else:
                    update.verification_status = SecAggStatus.CORRUPT
                    update.verification_message = 'Invalid signature'
            else:
                update.verification_status = SecAggStatus.SUBMITTED
                update.verification_message = 'No verification required'
            
            round_obj.updates[partner_id] = update
            round_obj.partner_status[partner_id] = update.verification_status
            
            logger.info(
                f'Masked update submitted from {partner_id} for round {round_id}. Status: {update.verification_status.value}'
            )
            
            return True, update_id
    
    def perform_secure_aggregation(
        self,
        round_id: int
    ) -> Tuple[bool, Dict[str, Any]]:
        with self._global_lock:
            round_obj = self.rounds.get(round_id)
            if not round_obj:
                return False, {'error': f'Round {round_id} not found'}
            
            if round_obj.phase != SecAggPhase.UPDATE_SUBMISSION:
                return False, {'error': f'Invalid phase: {round_obj.phase}'}
            
            if not round_obj.can_aggregate():
                return False, {
                    'error': 'Cannot aggregate',
                    'submitted_count': len(round_obj.get_submitted_updates()),
                    'required': round_obj.required_partners
                }
            
            round_obj.phase = SecAggPhase.AGGREGATION
            logger.info(f'Starting secure aggregation for round {round_id}')
            
            submitted_updates = round_obj.get_submitted_updates()
            
            aggregated_masked, total_samples = self._aggregate_masked_updates(submitted_updates)
            
            round_obj.aggregated_weights = aggregated_masked
            round_obj.phase = SecAggPhase.COMPLETED
            round_obj.status = SecAggStatus.READY
            round_obj.completed_at = datetime.utcnow()
            
            logger.info(
                f'SecAgg round {round_id} completed. Aggregated {len(submitted_updates)} updates, {total_samples} samples'
            )
            
            return True, {
                'round_id': round_id,
                'aggregated_weights': round_obj.aggregated_weights,
                'total_samples': total_samples,
                'partner_count': len(submitted_updates)
            }
    
    def get_round(self, round_id: int) -> Optional[SecAggRound]:
        with self._global_lock:
            return self.rounds.get(round_id)
    
    def get_latest_round(self) -> Optional[SecAggRound]:
        with self._global_lock:
            if not self.rounds:
                return None
            return self.rounds.get(self.current_round_id)
    
    def abort_round(self, round_id: int, reason: str) -> bool:
        with self._global_lock:
            round_obj = self.rounds.get(round_id)
            if not round_obj:
                return False
            
            round_obj.phase = SecAggPhase.ABORTED
            round_obj.aborted_at = datetime.utcnow()
            round_obj.abort_reason = reason
            
            logger.warning(f'SecAgg round {round_id} aborted: {reason}')
            return True
    
    def get_stats(self) -> Dict[str, Any]:
        with self._global_lock:
            total_rounds = len(self.rounds)
            completed_rounds = sum(
                1 for r in self.rounds.values()
                if r.phase == SecAggPhase.COMPLETED
            )
            aborted_rounds = sum(
                1 for r in self.rounds.values()
                if r.phase == SecAggPhase.ABORTED
            )
            
            return {
                'enabled': self.enabled,
                'verification_enabled': self.verification_enabled,
                'dropout_threshold': self.dropout_threshold,
                'required_partners': self.required_partners,
                'mask_scale': self.mask_scale,
                'total_rounds': total_rounds,
                'completed_rounds': completed_rounds,
                'aborted_rounds': aborted_rounds,
                'current_round_id': self.current_round_id,
                'initialized_at': self._initialized_at.isoformat()
            }


secagg_protocol = SecureAggregationProtocol()


def start_secagg_round(
    round_name: str,
    partners: List[str]
) -> Optional[SecAggRound]:
    return secagg_protocol.start_secagg_round(round_name, partners)


def perform_secagg_aggregation(round_id: int) -> Tuple[bool, Dict[str, Any]]:
    return secagg_protocol.perform_secure_aggregation(round_id)
