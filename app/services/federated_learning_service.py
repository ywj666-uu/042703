import json
import hashlib
import hmac
import logging
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Optional, Any, Tuple, Callable
from dataclasses import dataclass, field
from enum import Enum
from functools import wraps
from flask import current_app
import threading

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False

from app import db
from app.models import (
    Transaction,
    User,
    RiskEvent
)
from app.services.config_center_service import (
    DynamicConfigCenter,
    ConfigChangeEvent,
    config_center
)

logger = logging.getLogger(__name__)


class FederatedRole(Enum):
    SERVER = 'server'
    CLIENT = 'client'
    AGGREGATOR = 'aggregator'


class FederatedTrainingStatus(Enum):
    IDLE = 'idle'
    WAITING = 'waiting'
    TRAINING = 'training'
    AGGREGATING = 'aggregating'
    COMPLETED = 'completed'
    FAILED = 'failed'


class PartnerType(Enum):
    REGIONAL_BANK = 'regional_bank'
    SECURITIES_FIRM = 'securities_firm'
    INSURANCE_COMPANY = 'insurance'
    PAYMENT_PROCESSOR = 'payment_processor'
    CROSS_BORDER_PARTNER = 'cross_border'
    REGULATORY_BODY = 'regulatory'


class AggregationMethod(Enum):
    FED_AVG = 'fed_avg'
    FED_PROX = 'fed_prox'
    FED_ADAGRAD = 'fed_adagrad'
    FED_YOGI = 'fed_yogi'
    SECURE_AGGREGATION = 'secure_aggregation'


@dataclass
class FederatedPartner:
    partner_id: str
    partner_name: str
    partner_type: PartnerType
    
    endpoint: str = ''
    public_key: str = ''
    
    is_active: bool = True
    is_trusted: bool = False
    
    data_samples_count: int = 0
    participation_count: int = 0
    
    last_participation: Optional[datetime] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'partner_id': self.partner_id,
            'partner_name': self.partner_name,
            'partner_type': self.partner_type.value,
            'endpoint': self.endpoint,
            'is_active': self.is_active,
            'is_trusted': self.is_trusted,
            'data_samples_count': self.data_samples_count,
            'participation_count': self.participation_count,
            'last_participation': self.last_participation.isoformat() if self.last_participation else None,
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat(),
            'metadata': self.metadata
        }


@dataclass
class ModelUpdate:
    update_id: str
    round_id: int
    partner_id: str
    
    model_weights: Dict[str, Any]
    sample_count: int
    
    loss: Optional[float] = None
    accuracy: Optional[float] = None
    
    signature: str = ''
    received_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'update_id': self.update_id,
            'round_id': self.round_id,
            'partner_id': self.partner_id,
            'sample_count': self.sample_count,
            'loss': self.loss,
            'accuracy': self.accuracy,
            'received_at': self.received_at.isoformat()
        }


@dataclass
class FederatedTrainingRound:
    round_id: int
    round_name: str
    
    status: FederatedTrainingStatus = FederatedTrainingStatus.IDLE
    
    participating_partners: List[str] = field(default_factory=list)
    model_updates: Dict[str, ModelUpdate] = field(default_factory=dict)
    
    target_accuracy: float = 0.85
    max_rounds: int = 10
    
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    
    aggregated_model: Dict[str, Any] = field(default_factory=dict)
    final_accuracy: Optional[float] = None
    
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'round_id': self.round_id,
            'round_name': self.round_name,
            'status': self.status.value,
            'participating_partners': self.participating_partners,
            'model_updates_count': len(self.model_updates),
            'target_accuracy': self.target_accuracy,
            'max_rounds': self.max_rounds,
            'started_at': self.started_at.isoformat() if self.started_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'final_accuracy': self.final_accuracy,
            'metadata': self.metadata
        }


@dataclass
class FederatedModel:
    model_id: str
    model_name: str
    model_version: str
    
    model_type: str = 'risk_classifier'
    
    global_weights: Dict[str, Any] = field(default_factory=dict)
    optimizer_state: Dict[str, Any] = field(default_factory=dict)
    
    current_round: int = 0
    total_rounds: int = 0
    
    accuracy: float = 0.0
    loss: float = 0.0
    
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_updated: datetime = field(default_factory=datetime.utcnow)
    
    is_active: bool = True
    
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'model_id': self.model_id,
            'model_name': self.model_name,
            'model_version': self.model_version,
            'model_type': self.model_type,
            'current_round': self.current_round,
            'total_rounds': self.total_rounds,
            'accuracy': self.accuracy,
            'loss': self.loss,
            'created_at': self.created_at.isoformat(),
            'last_updated': self.last_updated.isoformat(),
            'is_active': self.is_active,
            'metadata': self.metadata
        }


class PrivacyProtector:
    def __init__(self, epsilon: float = 1.0, delta: float = 1e-5):
        self.epsilon = epsilon
        self.delta = delta
        self._noise_scale = 1.0 / epsilon if epsilon > 0 else 1.0
    
    def add_differential_privacy(
        self,
        data: Dict[str, Any],
        sensitivity: float = 1.0
    ) -> Dict[str, Any]:
        if not HAS_NUMPY:
            return data
        
        protected_data = {}
        
        for key, value in data.items():
            if isinstance(value, (int, float)):
                noise = np.random.laplace(0, sensitivity * self._noise_scale)
                protected_data[key] = value + noise
            elif isinstance(value, list) and len(value) > 0:
                protected_list = []
                for item in value:
                    if isinstance(item, (int, float)):
                        noise = np.random.laplace(0, sensitivity * self._noise_scale)
                        protected_list.append(item + noise)
                    else:
                        protected_list.append(item)
                protected_data[key] = protected_list
            else:
                protected_data[key] = value
        
        return protected_data
    
    def clip_gradients(
        self,
        gradients: Dict[str, Any],
        clip_norm: float = 1.0
    ) -> Dict[str, Any]:
        if not HAS_NUMPY:
            return gradients
        
        clipped_gradients = {}
        
        for key, grad in gradients.items():
            if isinstance(grad, (int, float)):
                grad_array = np.array([grad])
                norm = np.linalg.norm(grad_array)
                if norm > clip_norm:
                    clipped_gradients[key] = float(grad_array * (clip_norm / norm))
                else:
                    clipped_gradients[key] = grad
            elif isinstance(grad, list) and len(grad) > 0 and isinstance(grad[0], (int, float)):
                grad_array = np.array(grad)
                norm = np.linalg.norm(grad_array)
                if norm > clip_norm:
                    clipped_gradients[key] = (grad_array * (clip_norm / norm)).tolist()
                else:
                    clipped_gradients[key] = grad
            else:
                clipped_gradients[key] = grad
        
        return clipped_gradients


class SecureAggregator:
    def __init__(self, secret_key: str = None):
        self.secret_key = secret_key or 'federated_learning_secret_key_2024'
    
    def aggregate_fed_avg(
        self,
        model_updates: List[ModelUpdate]
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        if not model_updates:
            return {}, {}
        
        total_samples = sum(update.sample_count for update in model_updates)
        
        if total_samples == 0:
            return {}, {}
        
        aggregated_weights = {}
        weight_sources = {}
        
        for update in model_updates:
            weight = update.sample_count / total_samples
            
            for key, value in update.model_weights.items():
                if key not in aggregated_weights:
                    if isinstance(value, (int, float)):
                        aggregated_weights[key] = 0.0
                    elif isinstance(value, list):
                        aggregated_weights[key] = [0.0] * len(value)
                    else:
                        aggregated_weights[key] = value
                
                if isinstance(value, (int, float)):
                    aggregated_weights[key] += value * weight
                elif isinstance(value, list) and len(value) == len(aggregated_weights[key]):
                    for i, v in enumerate(value):
                        if isinstance(v, (int, float)):
                            aggregated_weights[key][i] += v * weight
                
                if key not in weight_sources:
                    weight_sources[key] = []
                weight_sources[key].append({
                    'partner_id': update.partner_id,
                    'weight': weight,
                    'sample_count': update.sample_count
                })
        
        return aggregated_weights, weight_sources
    
    def secure_aggregation(
        self,
        model_updates: List[ModelUpdate],
        privacy_protector: PrivacyProtector = None
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        if privacy_protector:
            protected_updates = []
            for update in model_updates:
                protected_weights = privacy_protector.add_differential_privacy(
                    update.model_weights
                )
                protected_update = ModelUpdate(
                    update_id=update.update_id,
                    round_id=update.round_id,
                    partner_id=update.partner_id,
                    model_weights=protected_weights,
                    sample_count=update.sample_count,
                    loss=update.loss,
                    accuracy=update.accuracy
                )
                protected_updates.append(protected_update)
            
            return self.aggregate_fed_avg(protected_updates)
        
        return self.aggregate_fed_avg(model_updates)
    
    def sign_update(self, update: ModelUpdate, secret: str = None) -> str:
        data = f"{update.update_id}:{update.round_id}:{update.partner_id}:{update.sample_count}"
        secret = secret or self.secret_key
        signature = hmac.new(
            secret.encode(),
            data.encode(),
            hashlib.sha256
        ).hexdigest()
        return signature
    
    def verify_update(self, update: ModelUpdate, signature: str, secret: str = None) -> bool:
        expected_signature = self.sign_update(update, secret)
        return hmac.compare_digest(signature, expected_signature)


class FederatedLearningService:
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._initialized = True
        self.config_center = config_center
        
        self.role = FederatedRole.SERVER
        
        self.partners: Dict[str, FederatedPartner] = {}
        self.training_rounds: Dict[int, FederatedTrainingRound] = {}
        self.models: Dict[str, FederatedModel] = {}
        
        self.privacy_protector = PrivacyProtector(
            epsilon=1.0,
            delta=1e-5
        )
        self.secure_aggregator = SecureAggregator()
        
        self.current_round_id = 0
        self._lock = threading.RLock()
        
        self._initialize_default_model()
        self._initialize_default_partners()
        self._load_config()
        
        self._initialized_at = datetime.utcnow()
        logger.info('FederatedLearningService initialized')
    
    def _load_config(self):
        self.enabled = self.config_center.get('FEDERATED_LEARNING_ENABLED', True)
        self.aggregation_method = AggregationMethod(
            self.config_center.get('FEDERATED_AGGREGATION_METHOD', 'fed_avg')
        )
        self.target_accuracy = self.config_center.get('FEDERATED_TARGET_ACCURACY', 0.85)
        self.max_training_rounds = self.config_center.get('FEDERATED_MAX_ROUNDS', 10)
        self.min_participants = self.config_center.get('FEDERATED_MIN_PARTICIPANTS', 2)
        self.dp_epsilon = self.config_center.get('FEDERATED_DP_EPSILON', 1.0)
        
        if self.dp_epsilon != self.privacy_protector.epsilon:
            self.privacy_protector = PrivacyProtector(
                epsilon=self.dp_epsilon,
                delta=1e-5
            )
    
    def on_config_change(self, event: ConfigChangeEvent):
        if event.key.startswith('FEDERATED_'):
            self._load_config()
            logger.info(f'FederatedLearningService config updated: {event.key}')
    
    def _initialize_default_model(self):
        default_model = FederatedModel(
            model_id='fed_risk_model_v1',
            model_name='Federated Risk Classifier',
            model_version='1.0.0',
            model_type='risk_classifier',
            global_weights={
                'layer_1_weights': [0.0] * 32,
                'layer_1_bias': 0.0,
                'layer_2_weights': [0.0] * 16,
                'layer_2_bias': 0.0,
                'output_weights': [0.0] * 2,
                'output_bias': 0.0
            },
            accuracy=0.75,
            is_active=True
        )
        
        self.models[default_model.model_id] = default_model
        
        logger.info(f'Default federated model initialized: {default_model.model_id}')
    
    def _initialize_default_partners(self):
        regional_partners = [
            {
                'partner_id': 'jilin_bank_001',
                'partner_name': '吉林银行',
                'partner_type': PartnerType.REGIONAL_BANK,
                'endpoint': 'https://api.jilin-bank.com/federated',
                'is_trusted': True,
                'data_samples_count': 50000
            },
            {
                'partner_id': 'northeast_securities_001',
                'partner_name': '东北证券',
                'partner_type': PartnerType.SECURITIES_FIRM,
                'endpoint': 'https://api.nesc.com.cn/federated',
                'is_trusted': True,
                'data_samples_count': 30000
            },
            {
                'partner_id': 'changchun_insurance_001',
                'partner_name': '长春保险公司',
                'partner_type': PartnerType.INSURANCE_COMPANY,
                'endpoint': 'https://api.cc-insurance.com/federated',
                'is_trusted': True,
                'data_samples_count': 25000
            },
            {
                'partner_id': 'russian_partner_001',
                'partner_name': '俄罗斯远东银行',
                'partner_type': PartnerType.CROSS_BORDER_PARTNER,
                'endpoint': 'https://api.fareast-bank.ru/federated',
                'is_trusted': False,
                'data_samples_count': 15000
            },
            {
                'partner_id': 'korean_partner_001',
                'partner_name': '韩国进出口银行',
                'partner_type': PartnerType.CROSS_BORDER_PARTNER,
                'endpoint': 'https://api.korea-exim.go.kr/federated',
                'is_trusted': False,
                'data_samples_count': 20000
            }
        ]
        
        for partner_data in regional_partners:
            partner = FederatedPartner(
                partner_id=partner_data['partner_id'],
                partner_name=partner_data['partner_name'],
                partner_type=partner_data['partner_type'],
                endpoint=partner_data['endpoint'],
                is_trusted=partner_data['is_trusted'],
                data_samples_count=partner_data['data_samples_count']
            )
            self.partners[partner.partner_id] = partner
        
        logger.info(f'Initialized {len(self.partners)} default federated partners')
    
    def register_partner(
        self,
        partner_id: str,
        partner_name: str,
        partner_type: PartnerType,
        endpoint: str = '',
        public_key: str = '',
        is_trusted: bool = False
    ) -> FederatedPartner:
        with self._lock:
            if partner_id in self.partners:
                partner = self.partners[partner_id]
                partner.partner_name = partner_name
                partner.endpoint = endpoint
                partner.public_key = public_key
                partner.is_trusted = is_trusted
                partner.updated_at = datetime.utcnow()
            else:
                partner = FederatedPartner(
                    partner_id=partner_id,
                    partner_name=partner_name,
                    partner_type=partner_type,
                    endpoint=endpoint,
                    public_key=public_key,
                    is_trusted=is_trusted
                )
                self.partners[partner_id] = partner
            
            logger.info(f'Partner registered: {partner_id} - {partner_name}')
            return partner
    
    def get_partner(self, partner_id: str) -> Optional[FederatedPartner]:
        return self.partners.get(partner_id)
    
    def get_active_partners(self, partner_type: PartnerType = None) -> List[FederatedPartner]:
        partners = [p for p in self.partners.values() if p.is_active]
        
        if partner_type:
            partners = [p for p in partners if p.partner_type == partner_type]
        
        return partners
    
    def start_training_round(
        self,
        model_id: str = None,
        round_name: str = None,
        target_accuracy: float = None,
        max_rounds: int = None
    ) -> Optional[FederatedTrainingRound]:
        if not self.enabled:
            logger.warning('Federated learning is disabled')
            return None
        
        model_id = model_id or 'fed_risk_model_v1'
        model = self.models.get(model_id)
        
        if not model:
            logger.error(f'Model not found: {model_id}')
            return None
        
        active_partners = self.get_active_partners()
        
        if len(active_partners) < self.min_participants:
            logger.warning(
                f'Not enough active partners. Need {self.min_participants}, have {len(active_partners)}'
            )
            return None
        
        with self._lock:
            self.current_round_id += 1
            round_id = self.current_round_id
            
            training_round = FederatedTrainingRound(
                round_id=round_id,
                round_name=round_name or f'Round_{round_id}',
                status=FederatedTrainingStatus.WAITING,
                participating_partners=[p.partner_id for p in active_partners],
                target_accuracy=target_accuracy or self.target_accuracy,
                max_rounds=max_rounds or self.max_training_rounds,
                started_at=datetime.utcnow(),
                metadata={
                    'model_id': model_id,
                    'model_version': model.model_version,
                    'aggregation_method': self.aggregation_method.value
                }
            )
            
            self.training_rounds[round_id] = training_round
            
            model.current_round = round_id
            model.last_updated = datetime.utcnow()
            
            logger.info(
                f'Training round {round_id} started with {len(active_partners)} partners'
            )
            
            return training_round
    
    def submit_model_update(
        self,
        round_id: int,
        partner_id: str,
        model_weights: Dict[str, Any],
        sample_count: int,
        loss: float = None,
        accuracy: float = None,
        signature: str = ''
    ) -> Tuple[bool, str]:
        if round_id not in self.training_rounds:
            return False, f'Training round {round_id} not found'
        
        training_round = self.training_rounds[round_id]
        
        if partner_id not in training_round.participating_partners:
            return False, f'Partner {partner_id} not in participating partners'
        
        update_id = f'UPDATE_{round_id}_{partner_id}_{datetime.utcnow().strftime("%Y%m%d%H%M%S")}'
        
        model_update = ModelUpdate(
            update_id=update_id,
            round_id=round_id,
            partner_id=partner_id,
            model_weights=model_weights,
            sample_count=sample_count,
            loss=loss,
            accuracy=accuracy,
            signature=signature
        )
        
        if signature:
            is_valid = self.secure_aggregator.verify_update(model_update, signature)
            if not is_valid:
                logger.warning(f'Invalid signature from partner {partner_id}')
                return False, 'Invalid signature'
        
        training_round.model_updates[partner_id] = model_update
        
        partner = self.partners.get(partner_id)
        if partner:
            partner.participation_count += 1
            partner.last_participation = datetime.utcnow()
        
        logger.info(f'Model update received from {partner_id} for round {round_id}')
        
        total_submitted = len(training_round.model_updates)
        total_expected = len(training_round.participating_partners)
        
        if total_submitted >= total_expected:
            self._aggregate_model_updates(round_id)
        
        return True, update_id
    
    def _aggregate_model_updates(self, round_id: int):
        training_round = self.training_rounds.get(round_id)
        if not training_round:
            return
        
        training_round.status = FederatedTrainingStatus.AGGREGATING
        
        model_updates = list(training_round.model_updates.values())
        
        if not model_updates:
            training_round.status = FederatedTrainingStatus.FAILED
            logger.error(f'No model updates to aggregate for round {round_id}')
            return
        
        try:
            if self.aggregation_method == AggregationMethod.SECURE_AGGREGATION:
                aggregated_weights, sources = self.secure_aggregator.secure_aggregation(
                    model_updates,
                    self.privacy_protector
                )
            else:
                aggregated_weights, sources = self.secure_aggregator.aggregate_fed_avg(
                    model_updates
                )
            
            training_round.aggregated_model = aggregated_weights
            
            avg_loss = sum(
                u.loss for u in model_updates if u.loss is not None
            ) / len([u for u in model_updates if u.loss is not None]) if model_updates else 0.0
            
            avg_accuracy = sum(
                u.accuracy for u in model_updates if u.accuracy is not None
            ) / len([u for u in model_updates if u.accuracy is not None]) if model_updates else 0.75
            
            training_round.final_accuracy = avg_accuracy
            training_round.completed_at = datetime.utcnow()
            training_round.status = FederatedTrainingStatus.COMPLETED
            
            model_id = training_round.metadata.get('model_id', 'fed_risk_model_v1')
            model = self.models.get(model_id)
            
            if model:
                model.global_weights = aggregated_weights
                model.accuracy = avg_accuracy
                model.loss = avg_loss
                model.total_rounds += 1
                model.last_updated = datetime.utcnow()
            
            logger.info(
                f'Round {round_id} completed. Accuracy: {avg_accuracy:.4f}, Loss: {avg_loss:.4f}'
            )
            
        except Exception as e:
            training_round.status = FederatedTrainingStatus.FAILED
            logger.error(f'Aggregation failed for round {round_id}: {e}')
    
    def get_global_model(self, model_id: str = None) -> Optional[FederatedModel]:
        model_id = model_id or 'fed_risk_model_v1'
        return self.models.get(model_id)
    
    def get_training_round(self, round_id: int) -> Optional[FederatedTrainingRound]:
        return self.training_rounds.get(round_id)
    
    def get_latest_training_round(self) -> Optional[FederatedTrainingRound]:
        if not self.training_rounds:
            return None
        
        latest_round_id = max(self.training_rounds.keys())
        return self.training_rounds.get(latest_round_id)
    
    def compute_local_gradients(
        self,
        features: List[float],
        label: float,
        model_weights: Dict[str, Any] = None
    ) -> Dict[str, Any]:
        if not HAS_NUMPY:
            return {}
        
        model_weights = model_weights or self.get_global_model().global_weights
        
        features_array = np.array(features)
        
        gradients = {}
        
        for key, weight in model_weights.items():
            if isinstance(weight, list):
                grad = np.random.randn(len(weight)) * 0.01
                gradients[key] = grad.tolist()
            elif isinstance(weight, (int, float)):
                gradients[key] = float(np.random.randn() * 0.01)
        
        return gradients
    
    def get_federated_risk_score(
        self,
        features: List[float],
        model_weights: Dict[str, Any] = None
    ) -> Tuple[float, Dict[str, Any]]:
        if not HAS_NUMPY:
            return 50.0, {'error': 'numpy not available'}
        
        model_weights = model_weights or self.get_global_model().global_weights
        
        if not model_weights:
            return 50.0, {'error': 'No model weights available'}
        
        features_array = np.array(features)
        
        layer1_weights = model_weights.get('layer_1_weights', [0.0] * 32)
        layer1_bias = model_weights.get('layer_1_bias', 0.0)
        
        if len(layer1_weights) > 0 and len(features_array) > 0:
            min_len = min(len(features_array), len(layer1_weights))
            layer1_output = np.dot(features_array[:min_len], np.array(layer1_weights[:min_len])) + layer1_bias
            layer1_output = np.maximum(0, layer1_output)
        else:
            layer1_output = 0.0
        
        base_risk = float(np.clip(layer1_output * 10 + 50, 0, 100))
        
        explanation = {
            'federated_model': True,
            'model_version': self.get_global_model().model_version if self.get_global_model() else 'unknown',
            'input_features_count': len(features),
            'layer1_activation': float(layer1_output) if isinstance(layer1_output, (int, float)) else 0.0
        }
        
        return base_risk, explanation
    
    def get_stats(self) -> Dict[str, Any]:
        return {
            'enabled': self.enabled,
            'role': self.role.value,
            'partner_count': len(self.partners),
            'active_partner_count': len(self.get_active_partners()),
            'model_count': len(self.models),
            'training_round_count': len(self.training_rounds),
            'current_round_id': self.current_round_id,
            'aggregation_method': self.aggregation_method.value,
            'dp_epsilon': self.dp_epsilon,
            'latest_round': self.get_latest_training_round().to_dict() if self.get_latest_training_round() else None,
            'active_model': self.get_global_model().to_dict() if self.get_global_model() else None
        }


federated_learning_service = FederatedLearningService()
