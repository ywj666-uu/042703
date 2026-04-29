import json
import hashlib
import logging
import threading
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, Any, Optional, List, Tuple, Callable
from dataclasses import dataclass, field, asdict
from enum import Enum
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from flask import current_app

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False


logger = logging.getLogger(__name__)


class DeviationType(Enum):
    RISK_SCORE_DIFF = 'risk_score_diff'
    DECISION_OUTCOME_DIFF = 'decision_outcome_diff'
    FEATURE_CONTRIBUTION_DIFF = 'feature_contribution_diff'
    MODEL_VERSION_DIFF = 'model_version_diff'
    FALLBACK_USAGE_DIFF = 'fallback_usage_diff'


class DeviationSeverity(Enum):
    CRITICAL = 'critical'
    HIGH = 'high'
    MEDIUM = 'medium'
    LOW = 'low'


class ShadowModeStatus(Enum):
    DISABLED = 'disabled'
    PASSIVE = 'passive'
    ACTIVE = 'active'
    SYNC = 'sync'


@dataclass
class ShadowTrafficRecord:
    shadow_id: str
    trace_id: str
    transaction_id: Optional[str]
    user_id: Optional[int]
    transaction_data_hash: str
    created_at: datetime
    processed: bool = False
    processed_at: Optional[datetime] = None
    error_message: Optional[str] = None


@dataclass
class ComparisonResult:
    comparison_id: str
    trace_id: str
    transaction_id: Optional[str]
    
    shadow_risk_score: float
    shadow_risk_level: str
    shadow_decision_outcome: str
    shadow_model_name: str
    shadow_model_version: str
    shadow_fallback_used: bool
    
    actual_risk_score: float
    actual_risk_level: str
    actual_decision_outcome: str
    actual_model_name: str
    actual_model_version: str
    actual_fallback_used: bool
    
    has_deviation: bool
    deviation_types: List[str]
    deviation_severity: DeviationSeverity
    deviation_details: Dict[str, Any]
    
    created_at: datetime
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'comparison_id': self.comparison_id,
            'trace_id': self.trace_id,
            'transaction_id': self.transaction_id,
            'shadow': {
                'risk_score': self.shadow_risk_score,
                'risk_level': self.shadow_risk_level,
                'decision_outcome': self.shadow_decision_outcome,
                'model_name': self.shadow_model_name,
                'model_version': self.shadow_model_version,
                'fallback_used': self.shadow_fallback_used
            },
            'actual': {
                'risk_score': self.actual_risk_score,
                'risk_level': self.actual_risk_level,
                'decision_outcome': self.actual_decision_outcome,
                'model_name': self.actual_model_name,
                'model_version': self.actual_model_version,
                'fallback_used': self.actual_fallback_used
            },
            'deviation': {
                'has_deviation': self.has_deviation,
                'types': self.deviation_types,
                'severity': self.deviation_severity.value,
                'details': self.deviation_details
            },
            'created_at': self.created_at.isoformat()
        }


@dataclass
class DeviationAlert:
    alert_id: str
    comparison_id: str
    trace_id: str
    transaction_id: Optional[str]
    deviation_type: DeviationType
    severity: DeviationSeverity
    title: str
    description: str
    shadow_value: Any
    actual_value: Any
    threshold_used: Any
    acknowledged: bool = False
    acknowledged_by: Optional[str] = None
    acknowledged_at: Optional[datetime] = None
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'alert_id': self.alert_id,
            'comparison_id': self.comparison_id,
            'trace_id': self.trace_id,
            'transaction_id': self.transaction_id,
            'deviation_type': self.deviation_type.value,
            'severity': self.severity.value,
            'title': self.title,
            'description': self.description,
            'shadow_value': self.shadow_value,
            'actual_value': self.actual_value,
            'threshold_used': self.threshold_used,
            'acknowledged': self.acknowledged,
            'acknowledged_by': self.acknowledged_by,
            'acknowledged_at': self.acknowledged_at.isoformat() if self.acknowledged_at else None,
            'created_at': self.created_at.isoformat()
        }


@dataclass
class ShadowModeConfig:
    status: ShadowModeStatus = ShadowModeStatus.PASSIVE
    risk_score_threshold_delta: float = 10.0
    risk_level_mismatch_alert: bool = True
    decision_outcome_mismatch_alert: bool = True
    feature_contribution_delta_threshold: float = 15.0
    alert_on_fallback_mismatch: bool = True
    shadow_traffic_sampling_rate: float = 1.0
    max_pending_shadow_records: int = 10000
    alert_cooldown_seconds: int = 300
    auto_acknowledge_low_severity: bool = True


class IndependentRuleEngine:
    
    def __init__(self, config_center: Any):
        self.config_center = config_center
        self.engine_id = self._generate_engine_id()
        self._load_rules()
    
    def _generate_engine_id(self) -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.ascii_uppercase + string.digits, k=6))
        return f'RE{timestamp}{random_suffix}'
    
    def _load_rules(self):
        self.rules = {
            'amount_rules': self._get_amount_rules(),
            'frequency_rules': self._get_frequency_rules(),
            'location_rules': self._get_location_rules(),
            'device_rules': self._get_device_rules(),
            'temporal_rules': self._get_temporal_rules(),
            'payee_rules': self._get_payee_rules(),
            'cross_border_rules': self._get_cross_border_rules(),
        }
    
    def _get_amount_rules(self) -> Dict[str, Any]:
        return {
            'critical_threshold': float(self.config_center.get('RISK_CRITICAL_AMOUNT_THRESHOLD', Decimal('200000'))),
            'high_threshold': float(self.config_center.get('RISK_HIGH_AMOUNT_THRESHOLD', Decimal('50000'))),
            'critical_score': self.config_center.get('RISK_AMOUNT_SCORE_CRITICAL', 35),
            'high_score': self.config_center.get('RISK_AMOUNT_SCORE_HIGH', 20),
        }
    
    def _get_frequency_rules(self) -> Dict[str, Any]:
        return {
            'high_threshold': self.config_center.get('RISK_HIGH_FREQUENCY_THRESHOLD', 10),
            'moderate_threshold': self.config_center.get('RISK_MODERATE_FREQUENCY_THRESHOLD', 5),
            'high_score': self.config_center.get('RISK_HIGH_FREQUENCY_SCORE', 25),
            'moderate_score': self.config_center.get('RISK_MODERATE_FREQUENCY_SCORE', 15),
        }
    
    def _get_location_rules(self) -> Dict[str, Any]:
        return {
            'new_location_score': self.config_center.get('RISK_NEW_LOCATION_SCORE', 25),
        }
    
    def _get_device_rules(self) -> Dict[str, Any]:
        return {
            'new_device_score': self.config_center.get('RISK_NEW_DEVICE_SCORE', 15),
        }
    
    def _get_temporal_rules(self) -> Dict[str, Any]:
        return {
            'unusual_time_score': self.config_center.get('RISK_UNUSUAL_TIME_SCORE', 15),
            'unusual_hours_start': 6,
            'unusual_hours_end': 23,
        }
    
    def _get_payee_rules(self) -> Dict[str, Any]:
        return {
            'new_payee_score': self.config_center.get('RISK_NEW_PAYEE_SCORE', 15),
        }
    
    def _get_cross_border_rules(self) -> Dict[str, Any]:
        return {
            'cross_border_score': self.config_center.get('RISK_CROSS_BORDER_SCORE', 30),
        }
    
    def evaluate(self, features: List[float], transaction_data: Dict[str, Any]) -> Dict[str, Any]:
        risk_score = 0.0
        risk_details = []
        
        if len(features) < 10:
            return {
                'risk_score': 0.0,
                'risk_level': 'low',
                'risk_details': [],
                'model_name': 'independent_rule_engine',
                'model_version': '1.0.0',
                'engine_id': self.engine_id
            }
        
        amount = features[0]
        amount_rules = self.rules['amount_rules']
        if amount > amount_rules['critical_threshold']:
            risk_score += amount_rules['critical_score']
            risk_details.append({
                'type': 'critical_amount',
                'severity': 'critical',
                'score': amount_rules['critical_score'],
                'message': f'极高金额: {amount}'
            })
        elif amount > amount_rules['high_threshold']:
            risk_score += amount_rules['high_score']
            risk_details.append({
                'type': 'high_amount',
                'severity': 'high',
                'score': amount_rules['high_score'],
                'message': f'大额: {amount}'
            })
        
        frequency = features[1]
        freq_rules = self.rules['frequency_rules']
        if frequency >= freq_rules['high_threshold']:
            risk_score += freq_rules['high_score']
            risk_details.append({
                'type': 'high_frequency',
                'severity': 'high',
                'score': freq_rules['high_score'],
                'message': f'高频交易: {frequency}笔'
            })
        elif frequency >= freq_rules['moderate_threshold']:
            risk_score += freq_rules['moderate_score']
            risk_details.append({
                'type': 'moderate_frequency',
                'severity': 'medium',
                'score': freq_rules['moderate_score'],
                'message': f'中频交易: {frequency}笔'
            })
        
        if features[2] == 1:
            risk_score += self.rules['payee_rules']['new_payee_score']
            risk_details.append({
                'type': 'new_payee',
                'severity': 'medium',
                'score': self.rules['payee_rules']['new_payee_score'],
                'message': '新收款人'
            })
        
        hour = int(features[3]) if features[3] >= 0 else 0
        temporal_rules = self.rules['temporal_rules']
        if hour < temporal_rules['unusual_hours_start'] or hour >= temporal_rules['unusual_hours_end']:
            risk_score += temporal_rules['unusual_time_score']
            risk_details.append({
                'type': 'unusual_time',
                'severity': 'medium',
                'score': temporal_rules['unusual_time_score'],
                'message': f'非常规时间: {hour}点'
            })
        
        if features[4] == 1:
            risk_score += self.rules['location_rules']['new_location_score']
            risk_details.append({
                'type': 'new_location',
                'severity': 'high',
                'score': self.rules['location_rules']['new_location_score'],
                'message': '新地点'
            })
        
        if features[5] == 1:
            risk_score += self.rules['device_rules']['new_device_score']
            risk_details.append({
                'type': 'new_device',
                'severity': 'medium',
                'score': self.rules['device_rules']['new_device_score'],
                'message': '新设备'
            })
        
        if features[6] == 1:
            risk_score += temporal_rules['unusual_time_score']
        
        zscore_threshold = self.config_center.get('RISK_ZSCORE_UNUSUAL_THRESHOLD', 2.0)
        if features[8] > zscore_threshold:
            anomaly_score = min(features[8] * 5, 20)
            risk_score += anomaly_score
            risk_details.append({
                'type': 'zscore_anomaly',
                'severity': 'medium',
                'score': anomaly_score,
                'message': f'Z-score异常: {features[8]:.2f}'
            })
        
        if features[9] == 1:
            risk_score += self.rules['cross_border_rules']['cross_border_score']
            risk_details.append({
                'type': 'cross_border',
                'severity': 'high',
                'score': self.rules['cross_border_rules']['cross_border_score'],
                'message': '跨境交易'
            })
        
        risk_score = min(risk_score, 100.0)
        
        block_threshold = self.config_center.get('RISK_BLOCK_THRESHOLD', 70)
        approval_threshold = self.config_center.get('RISK_APPROVAL_THRESHOLD', 50)
        verify_threshold = self.config_center.get('RISK_VERIFICATION_THRESHOLD', 30)
        
        if risk_score >= block_threshold:
            risk_level = 'critical'
        elif risk_score >= approval_threshold:
            risk_level = 'high'
        elif risk_score >= verify_threshold:
            risk_level = 'medium'
        else:
            risk_level = 'low'
        
        decision_outcome = self._determine_decision_outcome(risk_score, risk_level)
        
        return {
            'risk_score': risk_score,
            'risk_level': risk_level,
            'decision_outcome': decision_outcome,
            'risk_details': risk_details,
            'model_name': 'independent_rule_engine',
            'model_version': '1.0.0',
            'engine_id': self.engine_id,
            'fallback_used': False,
            'needs_verification': risk_score >= verify_threshold,
            'needs_approval': risk_score >= approval_threshold,
            'should_block': risk_score >= block_threshold,
            'thresholds_used': {
                'block': block_threshold,
                'approval': approval_threshold,
                'verify': verify_threshold
            }
        }
    
    def _determine_decision_outcome(self, risk_score: float, risk_level: str) -> str:
        block_threshold = self.config_center.get('RISK_BLOCK_THRESHOLD', 70)
        approval_threshold = self.config_center.get('RISK_APPROVAL_THRESHOLD', 50)
        verify_threshold = self.config_center.get('RISK_VERIFICATION_THRESHOLD', 30)
        
        if risk_score >= block_threshold:
            return 'block'
        elif risk_score >= approval_threshold:
            return 'approval'
        elif risk_score >= verify_threshold:
            return 'verify'
        else:
            return 'allow'


class ShadowModeService:
    _instance = None
    _lock = threading.RLock()
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self, config_center: Any = None):
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._initialized = True
        self.config_center = config_center
        
        self.config = ShadowModeConfig()
        
        self.independent_engine = IndependentRuleEngine(config_center) if config_center else None
        
        self._shadow_traffic_queue: deque = deque(maxlen=self.config.max_pending_shadow_records)
        self._comparison_results: deque = deque(maxlen=10000)
        self._alerts: deque = deque(maxlen=1000)
        
        self._last_alert_time: Dict[str, datetime] = {}
        
        self._executor = ThreadPoolExecutor(max_workers=2)
        
        self._stats = {
            'total_shadow_evaluations': 0,
            'total_comparisons': 0,
            'deviation_count': 0,
            'alert_count': 0,
            'shadow_queue_dropped': 0
        }
        
        self._deviation_callbacks: List[Callable] = []
        self._alert_callbacks: List[Callable] = []
    
    def enable(self, mode: ShadowModeStatus = ShadowModeStatus.ACTIVE):
        self.config.status = mode
        logger.info(f'Shadow mode enabled: {mode.value}')
    
    def disable(self):
        self.config.status = ShadowModeStatus.DISABLED
        logger.info('Shadow mode disabled')
    
    def submit_shadow_traffic(
        self,
        transaction_data: Dict[str, Any],
        features: List[float],
        trace_id: str,
        transaction_id: Optional[str] = None
    ) -> Optional[str]:
        if self.config.status == ShadowModeStatus.DISABLED:
            return None
        
        import random
        if random.random() > self.config.shadow_traffic_sampling_rate:
            return None
        
        transaction_data_hash = self._hash_transaction_data(transaction_data, features)
        
        record = ShadowTrafficRecord(
            shadow_id=self._generate_shadow_id(),
            trace_id=trace_id,
            transaction_id=transaction_id,
            transaction_data_hash=transaction_data_hash,
            created_at=datetime.utcnow()
        )
        
        try:
            if len(self._shadow_traffic_queue) >= self.config.max_pending_shadow_records:
                self._stats['shadow_queue_dropped'] += 1
                logger.warning('Shadow traffic queue full, dropping record')
                return None
            
            self._shadow_traffic_queue.append(record)
            
            if self.config.status in [ShadowModeStatus.ACTIVE, ShadowModeStatus.SYNC]:
                self._executor.submit(self._process_shadow_record, record, transaction_data, features)
            
            return record.shadow_id
            
        except Exception as e:
            logger.error(f'Failed to submit shadow traffic: {e}')
            return None
    
    def _process_shadow_record(
        self,
        record: ShadowTrafficRecord,
        transaction_data: Dict[str, Any],
        features: List[float]
    ):
        try:
            if not self.independent_engine:
                from app.services.config_center_service import config_center
                self.independent_engine = IndependentRuleEngine(config_center)
            
            shadow_result = self.independent_engine.evaluate(features, transaction_data)
            
            record.processed = True
            record.processed_at = datetime.utcnow()
            self._stats['total_shadow_evaluations'] += 1
            
            return shadow_result
            
        except Exception as e:
            record.error_message = str(e)
            logger.error(f'Failed to process shadow record: {e}')
            return None
    
    def compare_results(
        self,
        trace_id: str,
        shadow_result: Dict[str, Any],
        actual_result: Dict[str, Any],
        transaction_data: Optional[Dict[str, Any]] = None
    ) -> ComparisonResult:
        self._stats['total_comparisons'] += 1
        
        has_deviation = False
        deviation_types: List[str] = []
        deviation_details: Dict[str, Any] = {}
        
        shadow_score = shadow_result.get('risk_score', 0.0)
        actual_score = actual_result.get('risk_score', 0.0)
        score_delta = abs(shadow_score - actual_score)
        
        if score_delta > self.config.risk_score_threshold_delta:
            has_deviation = True
            deviation_types.append(DeviationType.RISK_SCORE_DIFF.value)
            deviation_details['risk_score'] = {
                'shadow': shadow_score,
                'actual': actual_score,
                'delta': score_delta,
                'threshold': self.config.risk_score_threshold_delta
            }
        
        shadow_level = shadow_result.get('risk_level', 'low')
        actual_level = actual_result.get('risk_level', 'low')
        
        if self.config.risk_level_mismatch_alert and shadow_level != actual_level:
            has_deviation = True
            deviation_types.append('risk_level_diff')
            deviation_details['risk_level'] = {
                'shadow': shadow_level,
                'actual': actual_level
            }
        
        shadow_outcome = shadow_result.get('decision_outcome', 'allow')
        actual_outcome = self._get_decision_outcome(actual_result)
        
        if self.config.decision_outcome_mismatch_alert and shadow_outcome != actual_outcome:
            has_deviation = True
            deviation_types.append(DeviationType.DECISION_OUTCOME_DIFF.value)
            deviation_details['decision_outcome'] = {
                'shadow': shadow_outcome,
                'actual': actual_outcome
            }
        
        shadow_fallback = shadow_result.get('fallback_used', False)
        actual_fallback = actual_result.get('fallback_used', False)
        
        if self.config.alert_on_fallback_mismatch and shadow_fallback != actual_fallback:
            has_deviation = True
            deviation_types.append(DeviationType.FALLBACK_USAGE_DIFF.value)
            deviation_details['fallback_usage'] = {
                'shadow': shadow_fallback,
                'actual': actual_fallback
            }
        
        severity = self._determine_deviation_severity(deviation_details)
        
        comparison = ComparisonResult(
            comparison_id=self._generate_comparison_id(),
            trace_id=trace_id,
            transaction_id=actual_result.get('transaction_id') or transaction_data.get('transaction_id') if transaction_data else None,
            shadow_risk_score=shadow_score,
            shadow_risk_level=shadow_level,
            shadow_decision_outcome=shadow_outcome,
            shadow_model_name=shadow_result.get('model_name', 'unknown'),
            shadow_model_version=shadow_result.get('model_version', 'unknown'),
            shadow_fallback_used=shadow_fallback,
            actual_risk_score=actual_score,
            actual_risk_level=actual_level,
            actual_decision_outcome=actual_outcome,
            actual_model_name=actual_result.get('model_name', 'unknown'),
            actual_model_version=actual_result.get('model_version', 'unknown'),
            actual_fallback_used=actual_fallback,
            has_deviation=has_deviation,
            deviation_types=deviation_types,
            deviation_severity=severity,
            deviation_details=deviation_details,
            created_at=datetime.utcnow()
        )
        
        self._comparison_results.append(comparison)
        
        if has_deviation:
            self._stats['deviation_count'] += 1
            self._notify_deviation_callbacks(comparison)
            
            if severity in [DeviationSeverity.CRITICAL, DeviationSeverity.HIGH]:
                self._create_alert(comparison)
        
        return comparison
    
    def _get_decision_outcome(self, result: Dict[str, Any]) -> str:
        if result.get('should_block'):
            return 'block'
        elif result.get('needs_approval'):
            return 'approval'
        elif result.get('needs_verification'):
            return 'verify'
        else:
            return 'allow'
    
    def _determine_deviation_severity(self, details: Dict[str, Any]) -> DeviationSeverity:
        if 'decision_outcome' in details:
            shadow = details['decision_outcome']['shadow']
            actual = details['decision_outcome']['actual']
            
            if ('block' in [shadow, actual]) and (shadow != actual):
                return DeviationSeverity.CRITICAL
            if ('approval' in [shadow, actual]) and (shadow != actual):
                return DeviationSeverity.HIGH
        
        if 'risk_score' in details:
            delta = details['risk_score']['delta']
            if delta >= 30:
                return DeviationSeverity.CRITICAL
            elif delta >= 20:
                return DeviationSeverity.HIGH
            elif delta >= 10:
                return DeviationSeverity.MEDIUM
        
        if 'risk_level' in details:
            shadow = details['risk_level']['shadow']
            actual = details['risk_level']['actual']
            
            level_order = {'low': 0, 'medium': 1, 'high': 2, 'critical': 3}
            level_diff = abs(level_order.get(shadow, 0) - level_order.get(actual, 0))
            
            if level_diff >= 2:
                return DeviationSeverity.HIGH
            elif level_diff == 1:
                return DeviationSeverity.MEDIUM
        
        if details:
            return DeviationSeverity.LOW
        
        return DeviationSeverity.LOW
    
    def _create_alert(self, comparison: ComparisonResult) -> DeviationAlert:
        alert_type = self._get_primary_deviation_type(comparison)
        
        cooldown_key = f"{alert_type.value}_{comparison.trace_id[:8]}"
        now = datetime.utcnow()
        
        if cooldown_key in self._last_alert_time:
            last_time = self._last_alert_time[cooldown_key]
            if (now - last_time).total_seconds() < self.config.alert_cooldown_seconds:
                logger.debug(f'Alert cooldown active for {alert_type.value}')
                return None
        
        self._last_alert_time[cooldown_key] = now
        
        title, description = self._generate_alert_message(comparison)
        
        alert = DeviationAlert(
            alert_id=self._generate_alert_id(),
            comparison_id=comparison.comparison_id,
            trace_id=comparison.trace_id,
            transaction_id=comparison.transaction_id,
            deviation_type=alert_type,
            severity=comparison.deviation_severity,
            title=title,
            description=description,
            shadow_value=comparison.to_dict()['shadow'],
            actual_value=comparison.to_dict()['actual'],
            threshold_used={
                'risk_score_delta': self.config.risk_score_threshold_delta
            }
        )
        
        if self.config.auto_acknowledge_low_severity and comparison.deviation_severity == DeviationSeverity.LOW:
            alert.acknowledged = True
            alert.acknowledged_by = 'system_auto_acknowledge'
            alert.acknowledged_at = now
        
        self._alerts.append(alert)
        self._stats['alert_count'] += 1
        
        self._notify_alert_callbacks(alert)
        
        logger.warning(
            f'Deviation alert created: {alert.alert_id}, '
            f'type: {alert_type.value}, '
            f'severity: {comparison.deviation_severity.value}'
        )
        
        return alert
    
    def _get_primary_deviation_type(self, comparison: ComparisonResult) -> DeviationType:
        if DeviationType.DECISION_OUTCOME_DIFF.value in comparison.deviation_types:
            return DeviationType.DECISION_OUTCOME_DIFF
        elif DeviationType.RISK_SCORE_DIFF.value in comparison.deviation_types:
            return DeviationType.RISK_SCORE_DIFF
        elif comparison.deviation_types:
            try:
                return DeviationType(comparison.deviation_types[0])
            except:
                return DeviationType.RISK_SCORE_DIFF
        return DeviationType.RISK_SCORE_DIFF
    
    def _generate_alert_message(self, comparison: ComparisonResult) -> Tuple[str, str]:
        if DeviationType.DECISION_OUTCOME_DIFF.value in comparison.deviation_types:
            shadow = comparison.shadow_decision_outcome
            actual = comparison.actual_decision_outcome
            title = '决策结果偏差警报'
            description = f'影子引擎决策: {shadow}, 实际引擎决策: {actual}, trace_id: {comparison.trace_id}'
            return title, description
        
        if DeviationType.RISK_SCORE_DIFF.value in comparison.deviation_types:
            delta = comparison.deviation_details.get('risk_score', {}).get('delta', 0)
            title = '风险分数偏差警报'
            description = (
                f'影子分数: {comparison.shadow_risk_score}, '
                f'实际分数: {comparison.actual_risk_score}, '
                f'差值: {delta}, trace_id: {comparison.trace_id}'
            )
            return title, description
        
        title = '风控评估偏差警报'
        description = (
            f'检测到偏差类型: {comparison.deviation_types}, '
            f'trace_id: {comparison.trace_id}'
        )
        return title, description
    
    def _hash_transaction_data(self, transaction_data: Dict[str, Any], features: List[float]) -> str:
        hash_input = json.dumps({
            'transaction_data': {k: v for k, v in transaction_data.items() 
                               if k not in ['ip_address', 'device_id', 'user_agent']},
            'features': features
        }, sort_keys=True, default=str)
        
        return hashlib.sha256(hash_input.encode()).hexdigest()[:16]
    
    def _generate_shadow_id(self) -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'SH{timestamp}{random_suffix}'
    
    def _generate_comparison_id(self) -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'CP{timestamp}{random_suffix}'
    
    def _generate_alert_id(self) -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'AL{timestamp}{random_suffix}'
    
    def add_deviation_callback(self, callback: Callable):
        self._deviation_callbacks.append(callback)
    
    def add_alert_callback(self, callback: Callable):
        self._alert_callbacks.append(callback)
    
    def _notify_deviation_callbacks(self, comparison: ComparisonResult):
        for callback in self._deviation_callbacks:
            try:
                callback(comparison)
            except Exception as e:
                logger.error(f'Deviation callback error: {e}')
    
    def _notify_alert_callbacks(self, alert: DeviationAlert):
        for callback in self._alert_callbacks:
            try:
                callback(alert)
            except Exception as e:
                logger.error(f'Alert callback error: {e}')
    
    def get_stats(self) -> Dict[str, Any]:
        return {
            **self._stats,
            'queue_size': len(self._shadow_traffic_queue),
            'pending_comparisons': len(self._comparison_results),
            'pending_alerts': len(self._alerts),
            'status': self.config.status.value,
            'sampling_rate': self.config.shadow_traffic_sampling_rate,
            'engine_id': self.independent_engine.engine_id if self.independent_engine else None
        }
    
    def get_recent_comparisons(self, limit: int = 100, only_deviations: bool = False) -> List[Dict[str, Any]]:
        if only_deviations:
            filtered = [c for c in self._comparison_results if c.has_deviation]
        else:
            filtered = list(self._comparison_results)
        
        return [c.to_dict() for c in filtered[-limit:]]
    
    def get_pending_alerts(
        self,
        acknowledged: Optional[bool] = None,
        min_severity: Optional[DeviationSeverity] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        filtered = list(self._alerts)
        
        if acknowledged is not None:
            filtered = [a for a in filtered if a.acknowledged == acknowledged]
        
        if min_severity:
            severity_order = {
                DeviationSeverity.LOW: 0,
                DeviationSeverity.MEDIUM: 1,
                DeviationSeverity.HIGH: 2,
                DeviationSeverity.CRITICAL: 3
            }
            min_level = severity_order.get(min_severity, 0)
            filtered = [
                a for a in filtered 
                if severity_order.get(a.severity, 0) >= min_level
            ]
        
        return [a.to_dict() for a in filtered[-limit:]]
    
    def acknowledge_alert(self, alert_id: str, acknowledged_by: str) -> bool:
        for alert in self._alerts:
            if alert.alert_id == alert_id:
                alert.acknowledged = True
                alert.acknowledged_by = acknowledged_by
                alert.acknowledged_at = datetime.utcnow()
                logger.info(f'Alert {alert_id} acknowledged by {acknowledged_by}')
                return True
        return False
    
    def evaluate_independent(
        self,
        transaction_data: Dict[str, Any],
        features: List[float]
    ) -> Dict[str, Any]:
        if not self.independent_engine:
            from app.services.config_center_service import config_center
            self.independent_engine = IndependentRuleEngine(config_center)
        
        return self.independent_engine.evaluate(features, transaction_data)


shadow_mode_service = ShadowModeService()
