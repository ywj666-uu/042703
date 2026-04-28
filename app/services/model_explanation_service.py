import json
import hashlib
import logging
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, Any, Optional, List, Tuple
from dataclasses import dataclass, field, asdict
from enum import Enum
from collections import defaultdict
from flask import current_app

from app.services.feature_engine_service import PrivacyProtector
from app.services.dual_write_service import (
    DualWritePersistenceService,
    dual_write_service,
    WriteStatus
)
from app.services.config_center_service import config_center


logger = logging.getLogger(__name__)


class FeatureImportanceLevel(Enum):
    CRITICAL = 'critical'
    HIGH = 'high'
    MEDIUM = 'medium'
    LOW = 'low'
    NEGLIGIBLE = 'negligible'


class DecisionOutcome(Enum):
    ALLOW = 'allow'
    VERIFY = 'verify'
    APPROVAL = 'approval'
    BLOCK = 'block'


@dataclass
class FeatureContribution:
    feature_name: str
    feature_index: int
    original_value: Any
    normalized_value: float
    weight: float
    raw_contribution: float
    percentage_contribution: float
    importance_level: FeatureImportanceLevel
    description: str
    risk_factor_type: str
    
    def to_dict(self) -> Dict[str, Any]:
        result = asdict(self)
        result['importance_level'] = self.importance_level.value
        if isinstance(self.original_value, Decimal):
            result['original_value'] = str(self.original_value)
        return result


@dataclass
class ModelExplanation:
    explanation_id: str
    trace_id: str
    transaction_id: Optional[str]
    user_id: Optional[int]
    decision_outcome: DecisionOutcome
    risk_score: float
    risk_level: str
    feature_contributions: List[FeatureContribution]
    top_contributors: List[str]
    decision_rules: List[Dict[str, Any]]
    model_name: str
    model_version: str
    threshold_used: Dict[str, Any]
    fallback_used: bool
    fallback_reason: str
    created_at: datetime
    ip_address_hash: Optional[str]
    device_id_hash: Optional[str]
    
    def to_dict(self) -> Dict[str, Any]:
        result = {
            'explanation_id': self.explanation_id,
            'trace_id': self.trace_id,
            'transaction_id': self.transaction_id,
            'user_id': self.user_id,
            'decision_outcome': self.decision_outcome.value,
            'risk_score': self.risk_score,
            'risk_level': self.risk_level,
            'feature_contributions': [fc.to_dict() for fc in self.feature_contributions],
            'top_contributors': self.top_contributors,
            'decision_rules': self.decision_rules,
            'model_name': self.model_name,
            'model_version': self.model_version,
            'threshold_used': self.threshold_used,
            'fallback_used': self.fallback_used,
            'fallback_reason': self.fallback_reason,
            'created_at': self.created_at.isoformat(),
            'ip_address_hash': self.ip_address_hash,
            'device_id_hash': self.device_id_hash
        }
        return result


FEATURE_METADATA: Dict[str, Dict[str, Any]] = {
    'transaction_amount': {
        'index': 0,
        'description': 'Transaction amount in base currency',
        'risk_factor_type': 'amount',
        'high_threshold_key': 'RISK_HIGH_AMOUNT_THRESHOLD',
        'critical_threshold_key': 'RISK_CRITICAL_AMOUNT_THRESHOLD'
    },
    'frequency_last_hour': {
        'index': 1,
        'description': 'Number of transactions in the last hour',
        'risk_factor_type': 'frequency',
        'moderate_threshold_key': 'RISK_MODERATE_FREQUENCY_THRESHOLD',
        'high_threshold_key': 'RISK_HIGH_FREQUENCY_THRESHOLD'
    },
    'is_new_payee': {
        'index': 2,
        'description': 'First time transferring to this payee',
        'risk_factor_type': 'relationship',
        'score_key': 'RISK_NEW_PAYEE_SCORE'
    },
    'transaction_hour': {
        'index': 3,
        'description': 'Hour of day when transaction occurs',
        'risk_factor_type': 'temporal',
        'score_key': 'RISK_UNUSUAL_TIME_SCORE'
    },
    'is_new_location': {
        'index': 4,
        'description': 'Transaction from new IP/location',
        'risk_factor_type': 'location',
        'score_key': 'RISK_NEW_LOCATION_SCORE'
    },
    'is_new_device': {
        'index': 5,
        'description': 'Transaction from new device',
        'risk_factor_type': 'device',
        'score_key': 'RISK_NEW_DEVICE_SCORE'
    },
    'is_unusual_time': {
        'index': 6,
        'description': 'Transaction outside user normal hours',
        'risk_factor_type': 'temporal',
        'score_key': 'RISK_UNUSUAL_TIME_SCORE'
    },
    'days_since_last_transfer': {
        'index': 7,
        'description': 'Days since last transfer to this payee',
        'risk_factor_type': 'behavior',
        'threshold_key': 'RISK_DAYS_SINCE_LAST_TRANSFER_MAX'
    },
    'amount_z_score': {
        'index': 8,
        'description': 'Z-score of amount compared to user history',
        'risk_factor_type': 'statistical',
        'threshold_key': 'RISK_ZSCORE_UNUSUAL_THRESHOLD'
    },
    'is_cross_border': {
        'index': 9,
        'description': 'Cross-border/international transaction',
        'risk_factor_type': 'geographic',
        'score_key': 'RISK_CROSS_BORDER_SCORE'
    },
}


class FeatureContributionAnalyzer:
    
    def __init__(self):
        self._feature_weights: Dict[str, float] = {
            'transaction_amount': 1.5,
            'frequency_last_hour': 1.2,
            'is_new_payee': 1.0,
            'transaction_hour': 0.8,
            'is_new_location': 1.3,
            'is_new_device': 1.1,
            'is_unusual_time': 0.9,
            'days_since_last_transfer': 0.7,
            'amount_z_score': 1.4,
            'is_cross_border': 1.5,
        }
    
    def analyze_contributions(
        self,
        features: List[float],
        original_values: Dict[str, Any],
        risk_details: List[Dict[str, Any]],
        config_center_ref: Any
    ) -> Tuple[List[FeatureContribution], List[str]]:
        
        contributions = []
        total_contribution = 0.0
        
        feature_names = list(FEATURE_METADATA.keys())
        
        for i, feature_name in enumerate(feature_names):
            if i >= len(features):
                continue
            
            metadata = FEATURE_METADATA.get(feature_name, {})
            value = features[i]
            original_value = original_values.get(feature_name, value)
            weight = self._feature_weights.get(feature_name, 1.0)
            
            raw_contribution = self._calculate_raw_contribution(
                feature_name,
                value,
                original_value,
                risk_details,
                config_center_ref
            )
            
            total_contribution += abs(raw_contribution)
            
            percentage = 0.0
            importance_level = FeatureImportanceLevel.NEGLIGIBLE
            
            contribution = FeatureContribution(
                feature_name=feature_name,
                feature_index=i,
                original_value=original_value,
                normalized_value=value,
                weight=weight,
                raw_contribution=raw_contribution,
                percentage_contribution=percentage,
                importance_level=importance_level,
                description=metadata.get('description', feature_name),
                risk_factor_type=metadata.get('risk_factor_type', 'unknown')
            )
            
            contributions.append(contribution)
        
        if total_contribution > 0:
            for c in contributions:
                c.percentage_contribution = abs(c.raw_contribution) / total_contribution * 100
                c.importance_level = self._determine_importance_level(
                    c.percentage_contribution,
                    c.raw_contribution
                )
        
        sorted_contributions = sorted(
            contributions,
            key=lambda x: abs(x.raw_contribution),
            reverse=True
        )
        
        top_contributors = [
            c.feature_name for c in sorted_contributions
            if c.importance_level in (FeatureImportanceLevel.CRITICAL, FeatureImportanceLevel.HIGH)
        ][:5]
        
        return contributions, top_contributors
    
    def _calculate_raw_contribution(
        self,
        feature_name: str,
        normalized_value: float,
        original_value: Any,
        risk_details: List[Dict[str, Any]],
        config_center_ref: Any
    ) -> float:
        
        for detail in risk_details:
            detail_type = detail.get('type', '')
            
            if feature_name == 'transaction_amount':
                if detail_type in ('high_amount', 'critical_amount'):
                    return detail.get('score', 0)
            
            elif feature_name == 'frequency_last_hour':
                if detail_type in ('high_frequency', 'moderate_frequency'):
                    return detail.get('score', 0)
            
            elif feature_name == 'is_new_payee':
                if detail_type == 'new_payee':
                    return detail.get('score', 0)
            
            elif feature_name == 'is_new_location':
                if detail_type == 'new_location':
                    return detail.get('score', 0)
            
            elif feature_name == 'is_new_device':
                if detail_type == 'new_device':
                    return detail.get('score', 0)
            
            elif feature_name in ('is_unusual_time', 'transaction_hour'):
                if detail_type == 'unusual_time':
                    return detail.get('score', 0)
            
            elif feature_name == 'is_cross_border':
                if detail_type == 'cross_border':
                    return detail.get('score', 0)
            
            elif detail_type == 'anomaly':
                if feature_name in ('amount_z_score', 'days_since_last_transfer', 'frequency_last_hour'):
                    return detail.get('score', 0) * 0.3
        
        if feature_name == 'transaction_amount':
            from decimal import Decimal
            high_threshold = config_center_ref.get('RISK_HIGH_AMOUNT_THRESHOLD', Decimal('50000'))
            critical_threshold = config_center_ref.get('RISK_CRITICAL_AMOUNT_THRESHOLD', Decimal('200000'))
            
            if isinstance(original_value, (int, float, Decimal)):
                amount = Decimal(str(original_value))
                if amount > critical_threshold:
                    return config_center_ref.get('RISK_AMOUNT_SCORE_CRITICAL', 35)
                elif amount > high_threshold:
                    return config_center_ref.get('RISK_AMOUNT_SCORE_HIGH', 20)
        
        if feature_name == 'is_new_payee' and normalized_value > 0.5:
            return config_center_ref.get('RISK_NEW_PAYEE_SCORE', 15)
        
        if feature_name == 'is_new_location' and normalized_value > 0.5:
            return config_center_ref.get('RISK_NEW_LOCATION_SCORE', 25)
        
        if feature_name == 'is_new_device' and normalized_value > 0.5:
            return config_center_ref.get('RISK_NEW_DEVICE_SCORE', 15)
        
        if feature_name == 'is_cross_border' and normalized_value > 0.5:
            return config_center_ref.get('RISK_CROSS_BORDER_SCORE', 30)
        
        if feature_name == 'amount_z_score':
            z_threshold = config_center_ref.get('RISK_ZSCORE_UNUSUAL_THRESHOLD', 2.0)
            if abs(normalized_value) > z_threshold:
                return min(abs(normalized_value) * 5, 20)
        
        return 0.0
    
    def _determine_importance_level(
        self,
        percentage: float,
        raw_contribution: float
    ) -> FeatureImportanceLevel:
        
        if abs(raw_contribution) >= 25:
            return FeatureImportanceLevel.CRITICAL
        elif abs(raw_contribution) >= 15:
            return FeatureImportanceLevel.HIGH
        elif percentage >= 10:
            return FeatureImportanceLevel.MEDIUM
        elif percentage >= 5:
            return FeatureImportanceLevel.LOW
        else:
            return FeatureImportanceLevel.NEGLIGIBLE


class DecisionRuleExtractor:
    
    @staticmethod
    def extract_rules(
        risk_details: List[Dict[str, Any]],
        risk_score: float,
        risk_level: str,
        config_center_ref: Any
    ) -> List[Dict[str, Any]]:
        
        rules = []
        
        for detail in risk_details:
            rule = DecisionRuleExtractor._detail_to_rule(detail, config_center_ref)
            if rule:
                rules.append(rule)
        
        if risk_score >= config_center_ref.get('RISK_BLOCK_THRESHOLD', 70):
            rules.append({
                'rule_type': 'threshold',
                'condition': f'risk_score >= {config_center_ref.get("RISK_BLOCK_THRESHOLD", 70)}',
                'outcome': 'block',
                'actual_value': risk_score,
                'threshold_value': config_center_ref.get('RISK_BLOCK_THRESHOLD', 70)
            })
        elif risk_score >= config_center_ref.get('RISK_APPROVAL_THRESHOLD', 50):
            rules.append({
                'rule_type': 'threshold',
                'condition': f'risk_score >= {config_center_ref.get("RISK_APPROVAL_THRESHOLD", 50)}',
                'outcome': 'approval_required',
                'actual_value': risk_score,
                'threshold_value': config_center_ref.get('RISK_APPROVAL_THRESHOLD', 50)
            })
        elif risk_score >= config_center_ref.get('RISK_VERIFICATION_THRESHOLD', 30):
            rules.append({
                'rule_type': 'threshold',
                'condition': f'risk_score >= {config_center_ref.get("RISK_VERIFICATION_THRESHOLD", 30)}',
                'outcome': 'verification_required',
                'actual_value': risk_score,
                'threshold_value': config_center_ref.get('RISK_VERIFICATION_THRESHOLD', 30)
            })
        
        return rules
    
    @staticmethod
    def _detail_to_rule(
        detail: Dict[str, Any],
        config_center_ref: Any
    ) -> Optional[Dict[str, Any]]:
        
        detail_type = detail.get('type', '')
        severity = detail.get('severity', 'medium')
        score = detail.get('score', 0)
        message = detail.get('message', '')
        
        rule_map = {
            'high_amount': {
                'rule_type': 'amount_threshold',
                'condition': f'amount > {config_center_ref.get("RISK_HIGH_AMOUNT_THRESHOLD", Decimal("50000"))}',
                'outcome': 'risk_contribution'
            },
            'critical_amount': {
                'rule_type': 'amount_threshold',
                'condition': f'amount > {config_center_ref.get("RISK_CRITICAL_AMOUNT_THRESHOLD", Decimal("200000"))}',
                'outcome': 'high_risk'
            },
            'new_location': {
                'rule_type': 'location_check',
                'condition': 'ip_address not in trusted_locations',
                'outcome': 'risk_contribution'
            },
            'new_device': {
                'rule_type': 'device_check',
                'condition': 'device_id not in trusted_devices',
                'outcome': 'risk_contribution'
            },
            'unusual_time': {
                'rule_type': 'temporal_check',
                'condition': 'hour not in normal_operating_hours',
                'outcome': 'risk_contribution'
            },
            'new_payee': {
                'rule_type': 'payee_check',
                'condition': 'payee not in trusted_payees',
                'outcome': 'risk_contribution'
            },
            'high_frequency': {
                'rule_type': 'frequency_check',
                'condition': f'transactions_last_hour >= {config_center_ref.get("RISK_HIGH_FREQUENCY_THRESHOLD", 10)}',
                'outcome': 'risk_contribution'
            },
            'moderate_frequency': {
                'rule_type': 'frequency_check',
                'condition': f'transactions_last_hour >= {config_center_ref.get("RISK_MODERATE_FREQUENCY_THRESHOLD", 5)}',
                'outcome': 'risk_contribution'
            },
            'cross_border': {
                'rule_type': 'geographic_check',
                'condition': 'is_cross_border == True',
                'outcome': 'high_risk'
            },
            'anomaly': {
                'rule_type': 'model_based',
                'condition': 'anomaly_score >= anomaly_threshold',
                'outcome': 'risk_contribution'
            }
        }
        
        base_rule = rule_map.get(detail_type)
        if base_rule:
            return {
                **base_rule,
                'severity': severity,
                'score_contribution': score,
                'message': message,
                'detail_type': detail_type
            }
        
        return None


class ModelExplanationLogger:
    
    def __init__(self, config_center_ref: Any, persistence_service: Optional[DualWritePersistenceService] = None):
        self.config_center = config_center_ref
        self.analyzer = FeatureContributionAnalyzer()
        self.rule_extractor = DecisionRuleExtractor()
        self.persistence_service = persistence_service or dual_write_service
        
        self._initialized = False
        self._stats = {
            'total_explanations': 0,
            'database_writes': 0,
            'kafka_writes': 0,
            'write_failures': 0,
            'partial_writes': 0
        }
        
        logger.info('ModelExplanationLogger initialized with DualWrite persistence')
    
    def initialize(self) -> bool:
        if self._initialized:
            return True
        
        try:
            self.persistence_service.initialize()
            self._initialized = True
            logger.info('ModelExplanationLogger persistence initialized')
            return True
        except Exception as e:
            logger.error(f'Failed to initialize ModelExplanationLogger: {e}')
            return False
    
    def create_explanation(
        self,
        transaction_data: Dict[str, Any],
        risk_result: Dict[str, Any],
        features: List[float],
        feature_processing_report: Dict[str, Any],
        fallback_used: bool = False,
        fallback_reason: str = ''
    ) -> ModelExplanation:
        
        original_values = self._extract_original_values(
            transaction_data,
            feature_processing_report
        )
        
        risk_details = risk_result.get('risk_details', [])
        
        contributions, top_contributors = self.analyzer.analyze_contributions(
            features=features,
            original_values=original_values,
            risk_details=risk_details,
            config_center_ref=self.config_center
        )
        
        decision_outcome = self._determine_decision_outcome(risk_result)
        
        decision_rules = self.rule_extractor.extract_rules(
            risk_details=risk_details,
            risk_score=risk_result.get('risk_score', 0),
            risk_level=risk_result.get('risk_level', 'low'),
            config_center_ref=self.config_center
        )
        
        ip_address = transaction_data.get('ip_address', '')
        device_id = transaction_data.get('device_id', '')
        
        _, ip_hash = PrivacyProtector.mask_ip_address(ip_address)
        _, device_hash = PrivacyProtector.mask_device_id(device_id)
        
        explanation = ModelExplanation(
            explanation_id=self._generate_explanation_id(),
            trace_id=transaction_data.get('trace_id', ''),
            transaction_id=transaction_data.get('transaction_id'),
            user_id=transaction_data.get('user_id'),
            decision_outcome=decision_outcome,
            risk_score=risk_result.get('risk_score', 0),
            risk_level=risk_result.get('risk_level', 'low'),
            feature_contributions=contributions,
            top_contributors=top_contributors,
            decision_rules=decision_rules,
            model_name=risk_result.get('model_name', 'rule_based'),
            model_version=risk_result.get('model_version', '1.0.0'),
            threshold_used=self._get_thresholds_used(),
            fallback_used=fallback_used,
            fallback_reason=fallback_reason,
            created_at=datetime.utcnow(),
            ip_address_hash=ip_hash if ip_hash else None,
            device_id_hash=device_hash if device_hash else None
        )
        
        write_result = self._persist_explanation(explanation)
        
        self._stats['total_explanations'] += 1
        
        if write_result:
            if write_result.overall_status == WriteStatus.SUCCESS:
                self._stats['database_writes'] += 1
                self._stats['kafka_writes'] += 1
            elif write_result.overall_status == WriteStatus.PARTIAL_SUCCESS:
                self._stats['partial_writes'] += 1
                if write_result.database_result and write_result.database_result.status == WriteStatus.SUCCESS:
                    self._stats['database_writes'] += 1
                if write_result.kafka_result and write_result.kafka_result.status == WriteStatus.SUCCESS:
                    self._stats['kafka_writes'] += 1
            else:
                self._stats['write_failures'] += 1
        
        return explanation
    
    def _extract_original_values(
        self,
        transaction_data: Dict[str, Any],
        feature_processing_report: Dict[str, Any]
    ) -> Dict[str, Any]:
        
        values = {}
        
        original_features = feature_processing_report.get('original_features', [])
        feature_names = list(FEATURE_METADATA.keys())
        
        for i, name in enumerate(feature_names):
            if i < len(original_features):
                values[name] = original_features[i]
        
        values['transaction_amount'] = transaction_data.get('amount', 0)
        values['frequency_last_hour'] = transaction_data.get('frequency_last_hour', 0)
        values['is_new_payee'] = transaction_data.get('is_new_payee', False)
        values['transaction_hour'] = transaction_data.get('hour', datetime.utcnow().hour)
        values['is_new_location'] = transaction_data.get('is_new_location', False)
        values['is_new_device'] = transaction_data.get('is_new_device', False)
        values['is_unusual_time'] = transaction_data.get('is_unusual_time', False)
        values['days_since_last_transfer'] = transaction_data.get('days_since_last_transfer', 0)
        values['is_cross_border'] = transaction_data.get('is_cross_border', False)
        
        return values
    
    def _determine_decision_outcome(self, risk_result: Dict[str, Any]) -> DecisionOutcome:
        if risk_result.get('should_block'):
            return DecisionOutcome.BLOCK
        elif risk_result.get('needs_approval'):
            return DecisionOutcome.APPROVAL
        elif risk_result.get('needs_verification'):
            return DecisionOutcome.VERIFY
        else:
            return DecisionOutcome.ALLOW
    
    def _get_thresholds_used(self) -> Dict[str, Any]:
        return {
            'block_threshold': self.config_center.get('RISK_BLOCK_THRESHOLD', 70),
            'approval_threshold': self.config_center.get('RISK_APPROVAL_THRESHOLD', 50),
            'verification_threshold': self.config_center.get('RISK_VERIFICATION_THRESHOLD', 30),
            'high_amount_threshold': str(self.config_center.get('RISK_HIGH_AMOUNT_THRESHOLD', Decimal('50000'))),
            'critical_amount_threshold': str(self.config_center.get('RISK_CRITICAL_AMOUNT_THRESHOLD', Decimal('200000')))
        }
    
    def _generate_explanation_id(self) -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        import random
        import string
        random_suffix = ''.join(random.choices(string.ascii_uppercase + string.digits, k=8))
        return f'EXP{timestamp}{random_suffix}'
    
    def _persist_explanation(self, explanation: ModelExplanation):
        try:
            write_result = self.persistence_service.write_model_explanation(explanation, sync=True)
            return write_result
        except Exception as e:
            logger.error(f'Failed to persist explanation {explanation.explanation_id}: {e}')
            return None
    
    def get_explanation(self, explanation_id: str) -> Optional[Dict[str, Any]]:
        try:
            from app import db
            from app.models import RiskExplanationRecord
            
            record = RiskExplanationRecord.query.filter_by(
                record_id=explanation_id
            ).first()
            
            if record:
                payload = json.loads(record.payload)
                payload['_meta'] = {
                    'record_id': record.record_id,
                    'created_at': record.created_at.isoformat(),
                    'hash_valid': record.verify_signature(),
                    'kafka_offset': record.kafka_offset,
                    'kafka_partition': record.kafka_partition
                }
                return payload
            
            return None
            
        except Exception as e:
            logger.error(f'Failed to get explanation {explanation_id}: {e}')
            return None
    
    def get_recent_explanations(
        self,
        user_id: Optional[int] = None,
        decision_outcome: Optional[DecisionOutcome] = None,
        limit: int = 50
    ) -> List[Dict[str, Any]]:
        
        try:
            from app import db
            from app.models import RiskExplanationRecord
            
            query = RiskExplanationRecord.query
            
            if user_id is not None:
                query = query.filter_by(user_id=user_id)
            
            query = query.order_by(RiskExplanationRecord.created_at.desc())
            records = query.limit(limit).all()
            
            results = []
            for record in records:
                try:
                    payload = json.loads(record.payload)
                    payload['_meta'] = {
                        'record_id': record.record_id,
                        'record_type': record.record_type,
                        'created_at': record.created_at.isoformat(),
                        'hash_valid': record.verify_signature()
                    }
                    
                    if decision_outcome:
                        if payload.get('decision_outcome') == decision_outcome.value:
                            results.append(payload)
                    else:
                        results.append(payload)
                except json.JSONDecodeError:
                    continue
            
            return results
            
        except Exception as e:
            logger.error(f'Failed to get recent explanations: {e}')
            return []
    
    def get_contribution_summary(
        self,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None
    ) -> Dict[str, Any]:
        
        if start_time is None:
            start_time = datetime.utcnow() - timedelta(hours=24)
        if end_time is None:
            end_time = datetime.utcnow()
        
        try:
            from app import db
            from app.models import RiskExplanationRecord
            
            query = RiskExplanationRecord.query.filter(
                RiskExplanationRecord.created_at >= start_time,
                RiskExplanationRecord.created_at <= end_time
            )
            
            total_evaluations = query.count()
            
            records = query.all()
            
            feature_stats: Dict[str, Dict[str, Any]] = defaultdict(lambda: {
                'count': 0,
                'total_contribution': 0.0,
                'critical_count': 0,
                'high_count': 0,
                'block_count': 0
            })
            
            outcome_counts = {
                'allow': 0,
                'verify': 0,
                'approval': 0,
                'block': 0
            }
            
            for record in records:
                try:
                    payload = json.loads(record.payload)
                    
                    outcome = payload.get('decision_outcome', 'allow')
                    outcome_counts[outcome] = outcome_counts.get(outcome, 0) + 1
                    
                    for contrib in payload.get('feature_contributions', []):
                        stats = feature_stats[contrib.get('feature_name', 'unknown')]
                        stats['count'] += 1
                        stats['total_contribution'] += contrib.get('raw_contribution', 0)
                        
                        importance = contrib.get('importance_level', '')
                        if importance == 'critical':
                            stats['critical_count'] += 1
                        elif importance == 'high':
                            stats['high_count'] += 1
                        
                        if outcome == 'block':
                            stats['block_count'] += 1
                            
                except json.JSONDecodeError:
                    continue
            
            sorted_features = sorted(
                feature_stats.items(),
                key=lambda x: x[1]['total_contribution'],
                reverse=True
            )
            
            return {
                'period': {
                    'start': start_time.isoformat(),
                    'end': end_time.isoformat(),
                    'total_evaluations': total_evaluations
                },
                'outcome_distribution': outcome_counts,
                'top_risk_factors': [
                    {
                        'feature_name': name,
                        'stats': {
                            'occurrences': stats['count'],
                            'total_score_contribution': round(stats['total_contribution'], 2),
                            'critical_triggers': stats['critical_count'],
                            'high_triggers': stats['high_count'],
                            'blocked_transactions': stats['block_count']
                        }
                    }
                    for name, stats in sorted_features[:10]
                ]
            }
            
        except Exception as e:
            logger.error(f'Failed to get contribution summary: {e}')
            return {
                'period': {
                    'start': start_time.isoformat(),
                    'end': end_time.isoformat(),
                    'total_evaluations': 0
                },
                'outcome_distribution': {},
                'top_risk_factors': [],
                'error': str(e)
            }
    
    def get_stats(self) -> Dict[str, Any]:
        return {
            **self._stats,
            'persistence_stats': self.persistence_service.get_stats()
        }
    
    def process_failed_writes(self) -> int:
        return self.persistence_service.process_retries()


model_explanation_logger = ModelExplanationLogger(config_center)
