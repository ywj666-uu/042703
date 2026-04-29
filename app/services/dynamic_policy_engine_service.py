import json
import hashlib
import logging
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Optional, Any, Tuple, Callable, Union
from dataclasses import dataclass, field, asdict
from enum import Enum
from functools import wraps
import threading
import operator

from app.services.config_center_service import (
    DynamicConfigCenter,
    ConfigChangeEvent,
    config_center
)
from app.services.streaming_feature_engine_service import (
    streaming_feature_engine,
    RealTimeFeatureSet,
    BaselineStatus,
    BaselineDeviationResult
)

logger = logging.getLogger(__name__)


class PolicyType(Enum):
    FREQUENCY_BASED = 'frequency_based'
    AMOUNT_BASED = 'amount_based'
    LOCATION_BASED = 'location_based'
    DEVICE_BASED = 'device_based'
    BEHAVIOR_BASED = 'behavior_based'
    COMPOSITE = 'composite'
    FEDERATED = 'federated'
    STGNN = 'stgnn'


class PolicyConditionOperator(Enum):
    GREATER_THAN = '>'
    GREATER_OR_EQUAL = '>='
    LESS_THAN = '<'
    LESS_OR_EQUAL = '<='
    EQUAL = '=='
    NOT_EQUAL = '!='
    IN = 'in'
    NOT_IN = 'not_in'
    CONTAINS = 'contains'
    MATCHES = 'matches'
    ZSCORE_ABOVE = 'zscore_above'
    ZSCORE_BELOW = 'zscore_below'
    DEVIATION_ABOVE = 'deviation_above'


class PolicyActionType(Enum):
    ADD_SCORE = 'add_score'
    MULTIPLY_SCORE = 'multiply_score'
    SET_SCORE = 'set_score'
    BLOCK_TRANSACTION = 'block'
    REQUIRE_VERIFICATION = 'require_verification'
    REQUIRE_APPROVAL = 'require_approval'
    FLAG_FOR_REVIEW = 'flag_for_review'
    TRIGGER_ALERT = 'trigger_alert'
    LOG_DETAILED = 'log_detailed'


class PolicyStatus(Enum):
    DRAFT = 'draft'
    ACTIVE = 'active'
    INACTIVE = 'inactive'
    DEPRECATED = 'deprecated'
    ARCHIVED = 'archived'


class RiskLevel(Enum):
    LOW = 'low'
    MEDIUM = 'medium'
    HIGH = 'high'
    CRITICAL = 'critical'


@dataclass
class PolicyCondition:
    condition_id: str
    feature_path: str
    operator: PolicyConditionOperator
    threshold_value: Any
    
    dynamic_baseline: bool = False
    baseline_window: str = '24hour'
    
    weight: float = 1.0
    description: str = ''
    
    def evaluate(self, feature_value: Any, baseline_stats: Optional[Dict[str, Any]] = None) -> Tuple[bool, float]:
        try:
            if self.dynamic_baseline and baseline_stats:
                baseline_mean = baseline_stats.get('mean', 0)
                baseline_std = baseline_stats.get('std_dev', 0)
                
                if self.operator == PolicyConditionOperator.ZSCORE_ABOVE:
                    if baseline_std > 0:
                        z_score = (feature_value - baseline_mean) / baseline_std
                        return z_score > self.threshold_value, z_score
                    return False, 0.0
                elif self.operator == PolicyConditionOperator.DEVIATION_ABOVE:
                    if baseline_mean > 0:
                        deviation_percent = (feature_value - baseline_mean) / baseline_mean
                        return deviation_percent > self.threshold_value, deviation_percent * 100
                    return False, 0.0
            
            op_func = self._get_operator_func()
            result = op_func(feature_value, self.threshold_value)
            
            score_contribution = self.weight if result else 0.0
            
            return result, score_contribution
            
        except Exception as e:
            logger.error(f'Error evaluating condition {self.condition_id}: {e}')
            return False, 0.0
    
    def _get_operator_func(self) -> Callable:
        operators = {
            PolicyConditionOperator.GREATER_THAN: operator.gt,
            PolicyConditionOperator.GREATER_OR_EQUAL: operator.ge,
            PolicyConditionOperator.LESS_THAN: operator.lt,
            PolicyConditionOperator.LESS_OR_EQUAL: operator.le,
            PolicyConditionOperator.EQUAL: operator.eq,
            PolicyConditionOperator.NOT_EQUAL: operator.ne,
            PolicyConditionOperator.IN: lambda x, y: x in y,
            PolicyConditionOperator.NOT_IN: lambda x, y: x not in y,
            PolicyConditionOperator.CONTAINS: lambda x, y: y in x if isinstance(x, (list, str)) else False,
        }
        return operators.get(self.operator, lambda x, y: False)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'condition_id': self.condition_id,
            'feature_path': self.feature_path,
            'operator': self.operator.value,
            'threshold_value': self.threshold_value,
            'dynamic_baseline': self.dynamic_baseline,
            'baseline_window': self.baseline_window,
            'weight': self.weight,
            'description': self.description
        }


@dataclass
class PolicyAction:
    action_id: str
    action_type: PolicyActionType
    value: Any = None
    
    condition_score_threshold: Optional[float] = None
    
    description: str = ''
    
    def execute(self, current_score: float, conditions_met_score: float) -> Tuple[float, Dict[str, Any]]:
        result_score = current_score
        action_result = {
            'action_id': self.action_id,
            'action_type': self.action_type.value,
            'executed': False
        }
        
        if self.condition_score_threshold and conditions_met_score < self.condition_score_threshold:
            return result_score, action_result
        
        action_result['executed'] = True
        
        if self.action_type == PolicyActionType.ADD_SCORE:
            result_score = current_score + float(self.value or 0)
            action_result['value_added'] = float(self.value or 0)
        elif self.action_type == PolicyActionType.MULTIPLY_SCORE:
            result_score = current_score * float(self.value or 1)
            action_result['multiplier'] = float(self.value or 1)
        elif self.action_type == PolicyActionType.SET_SCORE:
            result_score = float(self.value or 0)
            action_result['set_to'] = float(self.value or 0)
        
        return min(max(result_score, 0), 100), action_result
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'action_id': self.action_id,
            'action_type': self.action_type.value,
            'value': self.value,
            'condition_score_threshold': self.condition_score_threshold,
            'description': self.description
        }


@dataclass
class RiskPolicy:
    policy_id: str
    policy_name: str
    policy_type: PolicyType
    
    status: PolicyStatus = PolicyStatus.ACTIVE
    
    conditions: List[PolicyCondition] = field(default_factory=list)
    actions: List[PolicyAction] = field(default_factory=list)
    
    priority: int = 100
    weight: float = 1.0
    
    version: int = 1
    parent_policy_id: Optional[str] = None
    
    effective_start: Optional[datetime] = None
    effective_end: Optional[datetime] = None
    
    tags: List[str] = field(default_factory=list)
    description: str = ''
    
    created_by: str = 'system'
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    
    evaluation_count: int = 0
    trigger_count: int = 0
    
    _lock: threading.RLock = field(default_factory=threading.RLock)
    
    def is_effective(self, at_time: Optional[datetime] = None) -> bool:
        if self.status != PolicyStatus.ACTIVE:
            return False
        
        check_time = at_time or datetime.utcnow()
        
        if self.effective_start and check_time < self.effective_start:
            return False
        if self.effective_end and check_time > self.effective_end:
            return False
        
        return True
    
    def evaluate(
        self,
        transaction_data: Dict[str, Any],
        realtime_features: Optional[RealTimeFeatureSet] = None
    ) -> Tuple[float, List[Dict[str, Any]], Dict[str, Any]]:
        if not self.is_effective():
            return 0.0, [], {'policy_skipped': True, 'reason': 'policy_not_effective'}
        
        with self._lock:
            self.evaluation_count += 1
        
        conditions_met_score = 0.0
        conditions_results = []
        
        for condition in self.conditions:
            feature_value = self._extract_feature(condition.feature_path, transaction_data, realtime_features)
            
            baseline_stats = None
            if condition.dynamic_baseline and realtime_features:
                baseline_stats = self._get_baseline_stats(condition.baseline_window, realtime_features)
            
            met, score = condition.evaluate(feature_value, baseline_stats)
            
            conditions_results.append({
                'condition_id': condition.condition_id,
                'feature_path': condition.feature_path,
                'feature_value': feature_value,
                'operator': condition.operator.value,
                'threshold_value': condition.threshold_value,
                'dynamic_baseline': condition.dynamic_baseline,
                'met': met,
                'score_contribution': score
            })
            
            if met:
                conditions_met_score += score
        
        if conditions_met_score > 0:
            with self._lock:
                self.trigger_count += 1
        
        total_score = 0.0
        actions_results = []
        
        for action in self.actions:
            total_score, action_result = action.execute(total_score, conditions_met_score)
            if action_result.get('executed'):
                actions_results.append(action_result)
        
        weighted_score = total_score * self.weight
        
        policy_result = {
            'policy_id': self.policy_id,
            'policy_name': self.policy_name,
            'policy_type': self.policy_type.value,
            'conditions_met_score': conditions_met_score,
            'unweighted_score': total_score,
            'weighted_score': weighted_score,
            'evaluation_count': self.evaluation_count,
            'trigger_count': self.trigger_count
        }
        
        return weighted_score, conditions_results, policy_result
    
    def _extract_feature(
        self,
        path: str,
        transaction_data: Dict[str, Any],
        realtime_features: Optional[RealTimeFeatureSet]
    ) -> Any:
        parts = path.split('.')
        
        if parts[0] == 'transaction':
            value = transaction_data
            for part in parts[1:]:
                if isinstance(value, dict):
                    value = value.get(part)
                else:
                    return None
            return value
        
        elif parts[0] == 'features' and realtime_features:
            if len(parts) < 2:
                return None
            
            if parts[1] == 'frequency':
                window_name = parts[2] if len(parts) > 2 else '1hour'
                window_attr = f'frequency_{window_name}'
                window_stats = getattr(realtime_features, window_attr, None)
                if window_stats and len(parts) > 3:
                    return getattr(window_stats, parts[3], None)
                return window_stats.count if window_stats else 0
            
            elif parts[1] == 'amount_stats':
                window_name = parts[2] if len(parts) > 2 else '24hour'
                stats_attr = f'amount_stats_{window_name}'
                stats = getattr(realtime_features, stats_attr, None)
                if stats and len(parts) > 3:
                    return getattr(stats, parts[3], None)
                return stats
            
            elif parts[1] == 'location_clusters':
                return len(realtime_features.location_clusters)
            
            elif parts[1] == 'unique_locations':
                return realtime_features.unique_locations_24h
            
            elif parts[1] == 'device_count':
                return len(realtime_features.device_fingerprints_24h)
            
            elif parts[1] == 'new_payees_count':
                return len(realtime_features.new_payees_24h)
            
            elif parts[1] == 'deviations':
                return len(realtime_features.deviations)
        
        return None
    
    def _get_baseline_stats(
        self,
        window_name: str,
        realtime_features: RealTimeFeatureSet
    ) -> Dict[str, float]:
        stats_attr = f'frequency_{window_name}'
        stats = getattr(realtime_features, stats_attr, None)
        
        if stats:
            return {
                'mean': stats.mean,
                'std_dev': stats.std_dev,
                'variance': stats.variance,
                'count': stats.count
            }
        
        return {'mean': 0, 'std_dev': 1, 'variance': 1, 'count': 0}
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'policy_id': self.policy_id,
            'policy_name': self.policy_name,
            'policy_type': self.policy_type.value,
            'status': self.status.value,
            'conditions': [c.to_dict() for c in self.conditions],
            'actions': [a.to_dict() for a in self.actions],
            'priority': self.priority,
            'weight': self.weight,
            'version': self.version,
            'parent_policy_id': self.parent_policy_id,
            'effective_start': self.effective_start.isoformat() if self.effective_start else None,
            'effective_end': self.effective_end.isoformat() if self.effective_end else None,
            'tags': self.tags,
            'description': self.description,
            'created_by': self.created_by,
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat(),
            'evaluation_count': self.evaluation_count,
            'trigger_count': self.trigger_count
        }


@dataclass
class PolicyEvaluationResult:
    user_id: int
    transaction_id: Optional[str]
    
    total_risk_score: float
    risk_level: str
    
    policy_results: List[Dict[str, Any]] = field(default_factory=list)
    conditions_results: List[Dict[str, Any]] = field(default_factory=list)
    actions_results: List[Dict[str, Any]] = field(default_factory=list)
    
    dynamic_thresholds_used: Dict[str, Any] = field(default_factory=dict)
    
    evaluated_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'user_id': self.user_id,
            'transaction_id': self.transaction_id,
            'total_risk_score': self.total_risk_score,
            'risk_level': self.risk_level,
            'policy_results': self.policy_results,
            'conditions_results_count': len(self.conditions_results),
            'actions_results_count': len(self.actions_results),
            'dynamic_thresholds_used': self.dynamic_thresholds_used,
            'evaluated_at': self.evaluated_at.isoformat()
        }


class DynamicPolicyEngine:
    _instance = None
    _lock = threading.RLock()
    
    DEFAULT_POLICIES_DEFINED = False
    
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
            
            self.policies: Dict[str, RiskPolicy] = {}
            self.policy_versions: Dict[str, List[RiskPolicy]] = defaultdict(list)
            
            self._global_lock = threading.RLock()
            
            self._load_config()
            self._init_default_policies()
            
            self._initialized_at = datetime.utcnow()
            logger.info('DynamicPolicyEngine initialized')
    
    def _load_config(self):
        self.enabled = self.config_center.get('DYNAMIC_POLICY_ENGINE_ENABLED', True)
        self.use_dynamic_thresholds = self.config_center.get('USE_DYNAMIC_THRESHOLDS', True)
        self.max_policies_per_evaluation = self.config_center.get('MAX_POLICIES_PER_EVALUATION', 50)
    
    def _init_default_policies(self):
        if DynamicPolicyEngine.DEFAULT_POLICIES_DEFINED:
            return
        
        with self._global_lock:
            if DynamicPolicyEngine.DEFAULT_POLICIES_DEFINED:
                return
            
            self._create_default_frequency_policy()
            self._create_default_amount_policy()
            self._create_default_location_policy()
            self._create_default_device_policy()
            self._create_default_deviation_policy()
            self._create_high_risk_composite_policy()
            
            DynamicPolicyEngine.DEFAULT_POLICIES_DEFINED = True
            logger.info(f'Initialized {len(self.policies)} default policies')
    
    def _create_default_frequency_policy(self):
        policy = RiskPolicy(
            policy_id='POL_FREQ_001',
            policy_name='高频交易检测策略',
            policy_type=PolicyType.FREQUENCY_BASED,
            status=PolicyStatus.ACTIVE,
            priority=90,
            weight=1.0,
            description='检测异常高频交易，使用动态基线'
        )
        
        policy.conditions = [
            PolicyCondition(
                condition_id='COND_FREQ_001',
                feature_path='features.frequency.1hour.count',
                operator=PolicyConditionOperator.ZSCORE_ABOVE,
                threshold_value=2.0,
                dynamic_baseline=True,
                baseline_window='24hour',
                weight=15.0,
                description='1小时交易频率超过24小时基线2个标准差'
            ),
            PolicyCondition(
                condition_id='COND_FREQ_002',
                feature_path='features.frequency.15min.count',
                operator=PolicyConditionOperator.GREATER_THAN,
                threshold_value=10,
                dynamic_baseline=False,
                weight=10.0,
                description='15分钟内超过10笔交易'
            )
        ]
        
        policy.actions = [
            PolicyAction(
                action_id='ACT_FREQ_001',
                action_type=PolicyActionType.ADD_SCORE,
                value=25.0,
                condition_score_threshold=10.0,
                description='高频交易增加风险分数'
            ),
            PolicyAction(
                action_id='ACT_FREQ_002',
                action_type=PolicyActionType.REQUIRE_VERIFICATION,
                condition_score_threshold=15.0,
                description='高频交易需要验证'
            )
        ]
        
        self.add_policy(policy)
    
    def _create_default_amount_policy(self):
        policy = RiskPolicy(
            policy_id='POL_AMT_001',
            policy_name='异常金额检测策略',
            policy_type=PolicyType.AMOUNT_BASED,
            status=PolicyStatus.ACTIVE,
            priority=85,
            weight=1.2,
            description='检测异常大额交易，使用动态基线'
        )
        
        policy.conditions = [
            PolicyCondition(
                condition_id='COND_AMT_001',
                feature_path='transaction.amount',
                operator=PolicyConditionOperator.ZSCORE_ABOVE,
                threshold_value=3.0,
                dynamic_baseline=True,
                baseline_window='24hour',
                weight=20.0,
                description='交易金额超过24小时基线3个标准差'
            ),
            PolicyCondition(
                condition_id='COND_AMT_002',
                feature_path='features.amount_stats.1hour.mean',
                operator=PolicyConditionOperator.GREATER_THAN,
                threshold_value=50000,
                dynamic_baseline=False,
                weight=15.0,
                description='1小时内平均每笔交易超过5万'
            )
        ]
        
        policy.actions = [
            PolicyAction(
                action_id='ACT_AMT_001',
                action_type=PolicyActionType.ADD_SCORE,
                value=30.0,
                condition_score_threshold=15.0,
                description='大额交易增加风险分数'
            ),
            PolicyAction(
                action_id='ACT_AMT_002',
                action_type=PolicyActionType.REQUIRE_APPROVAL,
                condition_score_threshold=20.0,
                description='大额交易需要审批'
            )
        ]
        
        self.add_policy(policy)
    
    def _create_default_location_policy(self):
        policy = RiskPolicy(
            policy_id='POL_LOC_001',
            policy_name='异常地理位置检测策略',
            policy_type=PolicyType.LOCATION_BASED,
            status=PolicyStatus.ACTIVE,
            priority=95,
            weight=1.5,
            description='检测异常地理位置交易'
        )
        
        policy.conditions = [
            PolicyCondition(
                condition_id='COND_LOC_001',
                feature_path='features.unique_locations',
                operator=PolicyConditionOperator.GREATER_THAN,
                threshold_value=3,
                dynamic_baseline=False,
                weight=15.0,
                description='24小时内超过3个不同地理位置'
            ),
            PolicyCondition(
                condition_id='COND_LOC_002',
                feature_path='features.location_clusters',
                operator=PolicyConditionOperator.GREATER_THAN,
                threshold_value=5,
                dynamic_baseline=False,
                weight=10.0,
                description='用户位置聚类超过5个'
            )
        ]
        
        policy.actions = [
            PolicyAction(
                action_id='ACT_LOC_001',
                action_type=PolicyActionType.ADD_SCORE,
                value=20.0,
                condition_score_threshold=10.0,
                description='位置异常增加风险分数'
            )
        ]
        
        self.add_policy(policy)
    
    def _create_default_device_policy(self):
        policy = RiskPolicy(
            policy_id='POL_DEV_001',
            policy_name='异常设备检测策略',
            policy_type=PolicyType.DEVICE_BASED,
            status=PolicyStatus.ACTIVE,
            priority=80,
            weight=1.0,
            description='检测异常设备使用'
        )
        
        policy.conditions = [
            PolicyCondition(
                condition_id='COND_DEV_001',
                feature_path='features.device_count',
                operator=PolicyConditionOperator.GREATER_THAN,
                threshold_value=2,
                dynamic_baseline=False,
                weight=12.0,
                description='24小时内使用超过2个不同设备'
            ),
            PolicyCondition(
                condition_id='COND_DEV_002',
                feature_path='features.new_payees_count',
                operator=PolicyConditionOperator.GREATER_THAN,
                threshold_value=3,
                dynamic_baseline=False,
                weight=8.0,
                description='24小时内新增超过3个收款人'
            )
        ]
        
        policy.actions = [
            PolicyAction(
                action_id='ACT_DEV_001',
                action_type=PolicyActionType.ADD_SCORE,
                value=15.0,
                condition_score_threshold=8.0,
                description='设备/收款人异常增加风险分数'
            ),
            PolicyAction(
                action_id='ACT_DEV_002',
                action_type=PolicyActionType.REQUIRE_VERIFICATION,
                condition_score_threshold=12.0,
                description='设备异常需要验证'
            )
        ]
        
        self.add_policy(policy)
    
    def _create_default_deviation_policy(self):
        policy = RiskPolicy(
            policy_id='POL_DEV_002',
            policy_name='基线偏离检测策略',
            policy_type=PolicyType.BEHAVIOR_BASED,
            status=PolicyStatus.ACTIVE,
            priority=100,
            weight=1.3,
            description='检测与历史基线的显著偏离'
        )
        
        policy.conditions = [
            PolicyCondition(
                condition_id='COND_DEVIATION_001',
                feature_path='features.deviations',
                operator=PolicyConditionOperator.GREATER_THAN,
                threshold_value=0,
                dynamic_baseline=False,
                weight=20.0,
                description='存在基线偏离检测结果'
            )
        ]
        
        policy.actions = [
            PolicyAction(
                action_id='ACT_DEVIATION_001',
                action_type=PolicyActionType.ADD_SCORE,
                value=25.0,
                condition_score_threshold=10.0,
                description='基线偏离增加风险分数'
            ),
            PolicyAction(
                action_id='ACT_DEVIATION_002',
                action_type=PolicyActionType.FLAG_FOR_REVIEW,
                condition_score_threshold=15.0,
                description='基线偏离需要人工审核'
            )
        ]
        
        self.add_policy(policy)
    
    def _create_high_risk_composite_policy(self):
        policy = RiskPolicy(
            policy_id='POL_COMP_001',
            policy_name='高风险组合策略',
            policy_type=PolicyType.COMPOSITE,
            status=PolicyStatus.ACTIVE,
            priority=110,
            weight=2.0,
            description='多条件组合触发高风险'
        )
        
        policy.conditions = [
            PolicyCondition(
                condition_id='COND_COMP_001',
                feature_path='transaction.is_cross_border',
                operator=PolicyConditionOperator.EQUAL,
                threshold_value=True,
                dynamic_baseline=False,
                weight=15.0,
                description='跨境交易'
            ),
            PolicyCondition(
                condition_id='COND_COMP_002',
                feature_path='features.unique_locations',
                operator=PolicyConditionOperator.GREATER_THAN,
                threshold_value=2,
                dynamic_baseline=False,
                weight=10.0,
                description='多位置'
            )
        ]
        
        policy.actions = [
            PolicyAction(
                action_id='ACT_COMP_001',
                action_type=PolicyActionType.ADD_SCORE,
                value=40.0,
                condition_score_threshold=20.0,
                description='组合条件高风险'
            ),
            PolicyAction(
                action_id='ACT_COMP_002',
                action_type=PolicyActionType.BLOCK_TRANSACTION,
                condition_score_threshold=25.0,
                description='组合条件阻止交易'
            )
        ]
        
        self.add_policy(policy)
    
    def add_policy(self, policy: RiskPolicy) -> bool:
        with self._global_lock:
            if policy.policy_id in self.policies:
                existing = self.policies[policy.policy_id]
                policy.version = existing.version + 1
                policy.updated_at = datetime.utcnow()
                policy.evaluation_count = existing.evaluation_count
                policy.trigger_count = existing.trigger_count
                
                self.policy_versions[policy.policy_id].append(existing)
            
            self.policies[policy.policy_id] = policy
            
            logger.info(f'Policy {policy.policy_id} added/updated (version {policy.version})')
            return True
    
    def get_policy(self, policy_id: str) -> Optional[RiskPolicy]:
        with self._global_lock:
            return self.policies.get(policy_id)
    
    def get_active_policies(self) -> List[RiskPolicy]:
        with self._global_lock:
            active = [
                p for p in self.policies.values()
                if p.is_effective()
            ]
            active.sort(key=lambda x: x.priority, reverse=True)
            return active
    
    def evaluate_transaction(
        self,
        user_id: int,
        transaction_data: Dict[str, Any],
        realtime_features: Optional[RealTimeFeatureSet] = None
    ) -> PolicyEvaluationResult:
        if not self.enabled:
            return PolicyEvaluationResult(
                user_id=user_id,
                transaction_id=transaction_data.get('transaction_id'),
                total_risk_score=0.0,
                risk_level='low',
                dynamic_thresholds_used={'engine_disabled': True}
            )
        
        if realtime_features is None:
            realtime_features = streaming_feature_engine.get_user_features(user_id)
        
        active_policies = self.get_active_policies()[:self.max_policies_per_evaluation]
        
        total_score = 0.0
        all_policy_results = []
        all_conditions = []
        all_actions = []
        
        dynamic_thresholds = {}
        
        for policy in active_policies:
            score, conditions, policy_result = policy.evaluate(
                transaction_data,
                realtime_features
            )
            
            total_score += score
            all_policy_results.append(policy_result)
            all_conditions.extend(conditions)
            
            for cond in conditions:
                if cond.get('dynamic_baseline'):
                    dynamic_thresholds[cond['feature_path']] = {
                        'condition_id': cond['condition_id'],
                        'met': cond['met'],
                        'feature_value': cond['feature_value'],
                        'threshold': cond['threshold_value']
                    }
        
        total_score = min(max(total_score, 0), 100)
        
        risk_level = self._score_to_risk_level(total_score)
        
        result = PolicyEvaluationResult(
            user_id=user_id,
            transaction_id=transaction_data.get('transaction_id'),
            total_risk_score=total_score,
            risk_level=risk_level,
            policy_results=all_policy_results,
            conditions_results=all_conditions,
            actions_results=all_actions,
            dynamic_thresholds_used=dynamic_thresholds
        )
        
        return result
    
    def _score_to_risk_level(self, score: float) -> str:
        if score >= 70:
            return 'critical'
        elif score >= 50:
            return 'high'
        elif score >= 30:
            return 'medium'
        return 'low'
    
    def get_policy_statistics(self) -> Dict[str, Any]:
        with self._global_lock:
            active_count = sum(1 for p in self.policies.values() if p.status == PolicyStatus.ACTIVE)
            total_evaluations = sum(p.evaluation_count for p in self.policies.values())
            total_triggers = sum(p.trigger_count for p in self.policies.values())
            
            policy_types = {}
            for p in self.policies.values():
                pt = p.policy_type.value
                policy_types[pt] = policy_types.get(pt, 0) + 1
            
            return {
                'enabled': self.enabled,
                'use_dynamic_thresholds': self.use_dynamic_thresholds,
                'total_policies': len(self.policies),
                'active_policies': active_count,
                'policy_types': policy_types,
                'total_evaluations': total_evaluations,
                'total_triggers': total_triggers,
                'max_policies_per_evaluation': self.max_policies_per_evaluation,
                'initialized_at': self._initialized_at.isoformat()
            }
    
    def deactivate_policy(self, policy_id: str, reason: str = '') -> bool:
        with self._global_lock:
            policy = self.policies.get(policy_id)
            if policy:
                policy.status = PolicyStatus.INACTIVE
                policy.updated_at = datetime.utcnow()
                logger.info(f'Policy {policy_id} deactivated: {reason}')
                return True
            return False
    
    def create_new_version(
        self,
        policy_id: str,
        updates: Dict[str, Any]
    ) -> Optional[RiskPolicy]:
        with self._global_lock:
            existing = self.policies.get(policy_id)
            if not existing:
                return None
            
            new_policy = RiskPolicy(
                policy_id=existing.policy_id,
                policy_name=updates.get('policy_name', existing.policy_name),
                policy_type=updates.get('policy_type', existing.policy_type),
                status=updates.get('status', existing.status),
                conditions=updates.get('conditions', list(existing.conditions)),
                actions=updates.get('actions', list(existing.actions)),
                priority=updates.get('priority', existing.priority),
                weight=updates.get('weight', existing.weight),
                version=existing.version + 1,
                parent_policy_id=existing.policy_id,
                effective_start=updates.get('effective_start', existing.effective_start),
                effective_end=updates.get('effective_end', existing.effective_end),
                tags=updates.get('tags', list(existing.tags)),
                description=updates.get('description', existing.description),
                created_by=updates.get('created_by', existing.created_by),
                evaluation_count=existing.evaluation_count,
                trigger_count=existing.trigger_count
            )
            
            self.policy_versions[policy_id].append(existing)
            self.policies[policy_id] = new_policy
            
            logger.info(f'New version of policy {policy_id} created: version {new_policy.version}')
            return new_policy


dynamic_policy_engine = DynamicPolicyEngine()


def evaluate_with_dynamic_policies(
    user_id: int,
    transaction_data: Dict[str, Any]
) -> PolicyEvaluationResult:
    return dynamic_policy_engine.evaluate_transaction(
        user_id=user_id,
        transaction_data=transaction_data
    )


def get_dynamic_policy_risk_score(
    user_id: int,
    transaction_data: Dict[str, Any]
) -> float:
    result = dynamic_policy_engine.evaluate_transaction(
        user_id=user_id,
        transaction_data=transaction_data
    )
    return result.total_risk_score
