import json
import hashlib
import logging
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Optional, Any, Tuple
from dataclasses import dataclass, field
from flask import current_app

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False

try:
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.preprocessing import StandardScaler
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

from app import db
from app.models import (
    Transaction, 
    SecurityLog, 
    PayeeWhitelist,
    RiskEvent,
    Account
)
from app.utils.logger import SecurityLogger

from app.services.feature_engine_service import (
    FeatureEngine,
    PrivacyProtector,
    DataMaskingLevel,
    feature_engine,
    privacy_protector
)
from app.services.circuit_breaker_service import (
    CircuitBreakerManager,
    FallbackStrategy,
    with_circuit_breaker,
    circuit_manager
)
from app.services.config_center_service import (
    DynamicConfigCenter,
    ConfigChangeEvent,
    config_center,
    get_risk_threshold
)
from app.services.model_explanation_service import (
    ModelExplanationLogger,
    ModelExplanation,
    FEATURE_METADATA
)

logger = logging.getLogger(__name__)


class RiskModel:
    def __init__(self, config_center_ref: DynamicConfigCenter):
        self.model = None
        self.scaler = None
        self.is_trained = False
        self.config_center = config_center_ref
        self._load_thresholds()
        
        self.model_version = '2.0.0'
        self.model_name = 'ensemble_risk_model_v2'
    
    def _load_thresholds(self):
        self.threshold = self.config_center.get('RISK_MODEL_THRESHOLD', 0.7)
    
    def on_config_change(self, event: ConfigChangeEvent):
        if event.key == 'RISK_MODEL_THRESHOLD':
            self.threshold = event.new_value
            logger.info(f'RiskModel threshold updated: {event.old_value} -> {event.new_value}')
    
    def predict(self, features: List[float]) -> Tuple[float, str]:
        if not self.is_trained or not HAS_SKLEARN:
            return self._rule_based_predict(features)
        
        try:
            features_scaled = self.scaler.transform([features])
            risk_score = self.model.predict_proba(features_scaled)[0][1]
            risk_score = risk_score * 100
            
            return self._score_to_level(risk_score)
            
        except Exception as e:
            logger.error(f'ML model prediction error: {str(e)}')
            return self._rule_based_predict(features)
    
    def _rule_based_predict(self, features: List[float]) -> Tuple[float, str]:
        if len(features) < 10:
            return 0.0, 'low'
        
        risk_score = 0.0
        
        critical_amount_threshold = float(
            self.config_center.get('RISK_CRITICAL_AMOUNT_THRESHOLD', Decimal('200000'))
        )
        high_amount_threshold = float(
            self.config_center.get('RISK_HIGH_AMOUNT_THRESHOLD', Decimal('50000'))
        )
        
        critical_amount_score = self.config_center.get('RISK_AMOUNT_SCORE_CRITICAL', 35)
        high_amount_score = self.config_center.get('RISK_AMOUNT_SCORE_HIGH', 20)
        
        if features[0] > critical_amount_threshold:
            risk_score += critical_amount_score
        elif features[0] > high_amount_threshold:
            risk_score += high_amount_score
        
        high_freq_threshold = self.config_center.get('RISK_HIGH_FREQUENCY_THRESHOLD', 10)
        moderate_freq_threshold = self.config_center.get('RISK_MODERATE_FREQUENCY_THRESHOLD', 5)
        high_freq_score = self.config_center.get('RISK_HIGH_FREQUENCY_SCORE', 25)
        moderate_freq_score = self.config_center.get('RISK_MODERATE_FREQUENCY_SCORE', 15)
        
        if features[1] >= high_freq_threshold:
            risk_score += high_freq_score
        elif features[1] >= moderate_freq_threshold:
            risk_score += moderate_freq_score
        
        new_payee_score = self.config_center.get('RISK_NEW_PAYEE_SCORE', 15)
        if features[2] == 1:
            risk_score += new_payee_score
        
        unusual_time_score = self.config_center.get('RISK_UNUSUAL_TIME_SCORE', 15)
        hour = int(features[3]) if features[3] >= 0 else 0
        if hour < 6 or hour >= 23:
            risk_score += unusual_time_score
        
        new_location_score = self.config_center.get('RISK_NEW_LOCATION_SCORE', 25)
        if features[4] == 1:
            risk_score += new_location_score
        
        new_device_score = self.config_center.get('RISK_NEW_DEVICE_SCORE', 15)
        if features[5] == 1:
            risk_score += new_device_score
        
        if features[6] == 1:
            risk_score += unusual_time_score
        
        if features[7] > 30:
            risk_score += 10
        
        zscore_threshold = self.config_center.get('RISK_ZSCORE_UNUSUAL_THRESHOLD', 2.0)
        if features[8] > zscore_threshold:
            risk_score += min(features[8] * 5, 20)
        
        cross_border_score = self.config_center.get('RISK_CROSS_BORDER_SCORE', 30)
        if features[9] == 1:
            risk_score += cross_border_score
        
        risk_score = min(risk_score, 100)
        
        return self._score_to_level(risk_score)
    
    def _score_to_level(self, risk_score: float) -> Tuple[float, str]:
        block_threshold = self.config_center.get('RISK_BLOCK_THRESHOLD', 70)
        approval_threshold = self.config_center.get('RISK_APPROVAL_THRESHOLD', 50)
        verify_threshold = self.config_center.get('RISK_VERIFICATION_THRESHOLD', 30)
        
        if risk_score >= block_threshold:
            return risk_score, 'critical'
        elif risk_score >= approval_threshold:
            return risk_score, 'high'
        elif risk_score >= verify_threshold:
            return risk_score, 'medium'
        else:
            return risk_score, 'low'


class AnomalyDetector:
    def __init__(self, config_center_ref: DynamicConfigCenter):
        self.model = None
        self.is_trained = False
        self.config_center = config_center_ref
        self._load_config()
    
    def _load_config(self):
        self.contamination = self.config_center.get('RISK_ANOMALY_CONTAMINATION', 0.05)
    
    def on_config_change(self, event: ConfigChangeEvent):
        if event.key == 'RISK_ANOMALY_CONTAMINATION':
            self.contamination = event.new_value
            logger.info(f'AnomalyDetector contamination updated: {event.old_value} -> {event.new_value}')
    
    def detect(self, features: List[float]) -> Tuple[float, bool]:
        if not HAS_SKLEARN or not self.is_trained:
            return self._simple_anomaly_detect(features)
        
        try:
            features_array = np.array([features])
            anomaly_score = self.model.decision_function(features_array)[0]
            is_anomaly = anomaly_score < 0
            normalized_score = (1 - anomaly_score) * 50
            
            return normalized_score, is_anomaly
        except Exception as e:
            logger.error(f'Anomaly detection error: {str(e)}')
            return self._simple_anomaly_detect(features)
    
    def _simple_anomaly_detect(self, features: List[float]) -> Tuple[float, bool]:
        anomaly_score = 0.0
        
        if len(features) < 10:
            return 0.0, False
        
        critical_amount_threshold = float(
            self.config_center.get('RISK_CRITICAL_AMOUNT_THRESHOLD', Decimal('200000'))
        )
        high_freq_threshold = self.config_center.get('RISK_HIGH_FREQUENCY_THRESHOLD', 10)
        anomaly_score_add = self.config_center.get('RISK_ANOMALY_SCORE', 25)
        
        if features[0] > critical_amount_threshold:
            anomaly_score += 30
        
        if features[1] >= high_freq_threshold:
            anomaly_score += 25
        
        if features[4] == 1:
            anomaly_score += 20
        
        if features[5] == 1:
            anomaly_score += 15
        
        if features[9] == 1:
            anomaly_score += 25
        
        is_anomaly = anomaly_score >= 50
        
        return anomaly_score, is_anomaly


class UserBehaviorProfile:
    def __init__(self, user_id: int):
        self.user_id = user_id
        self.avg_transaction_amount = Decimal('0')
        self.std_transaction_amount = Decimal('0')
        self.transaction_frequency_hourly = 0.0
        self._common_locations_hashed: List[str] = []
        self._common_devices_hashed: List[str] = []
        self._trusted_payees_masked: List[str] = []
        self.peak_transaction_hours: List[int] = []
        self.total_transactions = 0
        self.last_updated = None
    
    def update_from_history(self, transactions: List[Transaction], security_logs: List[SecurityLog]):
        if not transactions:
            return
        
        amounts = [t.amount for t in transactions]
        if amounts:
            n = len(amounts)
            self.avg_transaction_amount = sum(amounts) / n
            
            if n > 1:
                variance = sum((x - self.avg_transaction_amount) ** 2 for x in amounts) / (n - 1)
                import math
                self.std_transaction_amount = Decimal(math.sqrt(float(variance)))
        
        hour_counts = {}
        for t in transactions:
            hour = t.created_at.hour if hasattr(t.created_at, 'hour') else 0
            hour_counts[hour] = hour_counts.get(hour, 0) + 1
        
        if hour_counts:
            max_count = max(hour_counts.values())
            self.peak_transaction_hours = [h for h, c in hour_counts.items() if c >= max_count * 0.5]
        
        self.total_transactions = len(transactions)
        
        if security_logs:
            locations_hashed = set()
            devices_hashed = set()
            for log in security_logs[:20]:
                if log.ip_address:
                    _, hashed = PrivacyProtector.mask_ip_address(log.ip_address)
                    locations_hashed.add(hashed)
                if log.device_id:
                    devices_hashed.add(log.device_id)
            
            self._common_locations_hashed = list(locations_hashed)[:5]
            self._common_devices_hashed = list(devices_hashed)[:5]
        
        payees_masked = set()
        for t in transactions[-30:]:
            if t.to_account_number:
                masked = self._mask_account(t.to_account_number)
                payees_masked.add(masked)
        self._trusted_payees_masked = list(payees_masked)[:20]
        
        self.last_updated = datetime.utcnow()
    
    def _mask_account(self, account: str) -> str:
        if len(account) >= 10:
            return f'{account[:4]}{"*" * (len(account) - 8)}{account[-4:]}'
        return account
    
    def is_unusual_amount(self, amount: Decimal) -> Tuple[bool, float]:
        if self.avg_transaction_amount == 0:
            return False, 0.0
        
        if self.std_transaction_amount == 0:
            if amount > self.avg_transaction_amount * 3:
                return True, 30.0
            return False, 0.0
        
        z_score = float((amount - self.avg_transaction_amount) / self.std_transaction_amount)
        is_unusual = abs(z_score) > 2.0
        risk_contribution = min(abs(z_score) * 10, 30.0)
        
        return is_unusual, risk_contribution
    
    def is_new_location(self, ip_address: str) -> bool:
        if not self._common_locations_hashed:
            return False
        
        _, hashed = PrivacyProtector.mask_ip_address(ip_address)
        return hashed not in self._common_locations_hashed
    
    def is_new_device(self, device_id: str) -> bool:
        if not self._common_devices_hashed:
            return False
        return device_id not in self._common_devices_hashed
    
    def is_new_payee(self, payee_account: str) -> bool:
        if not self._trusted_payees_masked:
            return False
        
        masked = self._mask_account(payee_account)
        return masked not in self._trusted_payees_masked
    
    def is_unusual_time(self, hour: int) -> bool:
        if not self.peak_transaction_hours:
            if hour < 6 or hour >= 23:
                return True
            return False
        return hour not in self.peak_transaction_hours and (hour < 6 or hour >= 22)
    
    @property
    def common_locations(self) -> List[str]:
        return ['[HASHED]' for _ in self._common_locations_hashed]
    
    @property
    def common_devices(self) -> List[str]:
        return ['[HASHED]' for _ in self._common_devices_hashed]
    
    @property
    def trusted_payees(self) -> List[str]:
        return self._trusted_payees_masked


class EnhancedRiskEngine:
    _instance = None
    _lock = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            import threading
            cls._lock = threading.RLock()
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._initialized = True
        
        self.config_center = config_center
        self.risk_model = RiskModel(self.config_center)
        self.anomaly_detector = AnomalyDetector(self.config_center)
        self.explanation_logger = ModelExplanationLogger(self.config_center)
        
        self.user_profiles: Dict[int, UserBehaviorProfile] = {}
        self._profile_cache_ttl_seconds = 3600
        
        self._register_config_listeners()
        self._enabled = self.config_center.get('RISK_ENGINE_ENABLED', True)
    
    def _register_config_listeners(self):
        @self.config_center.add_listener('RISK_ENGINE_ENABLED')
        def on_enabled_change(event: ConfigChangeEvent):
            self._enabled = event.new_value
            logger.info(f'Risk engine enabled: {event.new_value}')
        
        for key in ['RISK_MODEL_THRESHOLD', 'RISK_ANOMALY_CONTAMINATION']:
            self.config_center.add_listener(key, self.risk_model.on_config_change)
            self.config_center.add_listener(key, self.anomaly_detector.on_config_change)
    
    def _get_user_profile(self, user_id: int, force_refresh: bool = False) -> UserBehaviorProfile:
        if user_id in self.user_profiles and not force_refresh:
            profile = self.user_profiles[user_id]
            if profile.last_updated:
                age = datetime.utcnow() - profile.last_updated
                if age.total_seconds() < self._profile_cache_ttl_seconds:
                    return profile
        
        profile = UserBehaviorProfile(user_id)
        
        try:
            transactions = Transaction.query.filter(
                Transaction.from_account_id.in_(
                    db.session.query(Account.id).filter(Account.user_id == user_id)
                ),
                Transaction.transaction_status == 'completed'
            ).order_by(Transaction.created_at.desc()).limit(100).all()
            
            security_logs = SecurityLog.query.filter_by(
                user_id=user_id,
                event_type='login'
            ).order_by(SecurityLog.created_at.desc()).limit(20).all()
            
            profile.update_from_history(transactions, security_logs)
            self.user_profiles[user_id] = profile
        except Exception as e:
            logger.warning(f'Failed to load user profile for {user_id}: {e}')
        
        return profile
    
    @with_circuit_breaker('user_profile', FallbackStrategy.safe_default)
    def _safe_get_user_profile(self, user_id: int) -> UserBehaviorProfile:
        return self._get_user_profile(user_id)
    
    @with_circuit_breaker('ml_model', FallbackStrategy.rule_based_fallback)
    def _safe_model_predict(self, features: List[float]) -> Tuple[float, str]:
        return self.risk_model.predict(features)
    
    @with_circuit_breaker('anomaly_detector', FallbackStrategy.safe_default)
    def _safe_anomaly_detect(self, features: List[float]) -> Tuple[float, bool]:
        return self.anomaly_detector.detect(features)
    
    def _preprocess_transaction_data(self, transaction_data: Dict[str, Any]) -> Dict[str, Any]:
        sanitized = PrivacyProtector.protect_sensitive_data(
            transaction_data, 
            DataMaskingLevel.PARTIAL
        )
        return sanitized
    
    def _extract_enhanced_features(
        self, 
        transaction_data: Dict[str, Any], 
        user_profile: UserBehaviorProfile
    ) -> Tuple[Dict[str, Any], List[float], Dict[str, Any]]:
        
        hour = transaction_data.get('hour', datetime.utcnow().hour)
        ip_address = transaction_data.get('ip_address', '')
        user_agent = transaction_data.get('user_agent', '')
        device_id = transaction_data.get('device_id', '')
        user_id = transaction_data.get('user_id')
        
        if not device_id and user_agent:
            device_id = hashlib.sha256(user_agent.encode()).hexdigest()[:16]
        
        payee_account = transaction_data.get('to_account_number', '')
        
        enhanced_data = {
            **transaction_data,
            'hour': hour,
            'device_id': device_id,
            'is_new_location': user_profile.is_new_location(ip_address) if user_id else False,
            'is_new_device': user_profile.is_new_device(device_id) if user_id else False,
            'is_unusual_time': user_profile.is_unusual_time(hour) if user_id else (hour < 6 or hour >= 23),
            'is_new_payee': user_profile.is_new_payee(payee_account) if user_id else self._check_new_payee(transaction_data),
            'frequency_last_hour': self._get_transaction_frequency(transaction_data),
            'days_since_last_transfer': self._get_days_since_last_transfer(transaction_data),
            'is_cross_border': transaction_data.get('is_cross_border', False)
        }
        
        weighted_features, processing_report = feature_engine.process_transaction_features(
            enhanced_data,
            user_profile
        )
        
        return enhanced_data, weighted_features, processing_report
    
    @with_circuit_breaker('risk_engine', FallbackStrategy.rule_based_fallback)
    def evaluate_transaction_risk(self, transaction_data: Dict[str, Any]) -> Dict[str, Any]:
        if not self._enabled:
            return {
                'risk_score': 0,
                'risk_level': 'low',
                'risk_details': [],
                'needs_verification': False,
                'needs_approval': False,
                'should_block': False,
                'engine_disabled': True,
                'evaluated_at': datetime.utcnow().isoformat()
            }
        
        sanitized_data = self._preprocess_transaction_data(transaction_data)
        
        user_id = transaction_data.get('user_id')
        profile = self._safe_get_user_profile(user_id) if user_id else UserBehaviorProfile(0)
        
        enhanced_data, weighted_features, processing_report = self._extract_enhanced_features(
            sanitized_data, 
            profile
        )
        
        fallback_used = False
        fallback_reason = ''
        
        try:
            risk_score, risk_level = self._safe_model_predict(weighted_features)
        except Exception as e:
            logger.warning(f'Model predict failed, using rule-based fallback: {e}')
            fallback_result = FallbackStrategy.rule_based_fallback(
                'predict',
                transaction_data=transaction_data
            )
            risk_score = fallback_result.get('risk_score', 0)
            risk_level = fallback_result.get('risk_level', 'low')
            fallback_used = True
            fallback_reason = f'Model prediction failed: {str(e)}'
        
        try:
            anomaly_score, is_anomaly = self._safe_anomaly_detect(weighted_features)
        except Exception as e:
            logger.warning(f'Anomaly detection failed: {e}')
            anomaly_score = 0.0
            is_anomaly = False
        
        if is_anomaly:
            anomaly_score_add = self.config_center.get('RISK_ANOMALY_SCORE', 25)
            risk_score = min(risk_score + anomaly_score_add, 100)
            
            block_threshold = self.config_center.get('RISK_BLOCK_THRESHOLD', 70)
            approval_threshold = self.config_center.get('RISK_APPROVAL_THRESHOLD', 50)
            verify_threshold = self.config_center.get('RISK_VERIFICATION_THRESHOLD', 30)
            
            if risk_score >= block_threshold:
                risk_level = 'critical'
            elif risk_score >= approval_threshold:
                risk_level = 'high'
            elif risk_score >= verify_threshold:
                risk_level = 'medium'
        
        risk_details = self._generate_risk_details(enhanced_data, profile, is_anomaly)
        
        block_threshold = self.config_center.get('RISK_BLOCK_THRESHOLD', 70)
        verify_threshold = self.config_center.get('RISK_VERIFICATION_THRESHOLD', 30)
        approval_threshold = self.config_center.get('RISK_APPROVAL_THRESHOLD', 50)
        
        result = {
            'risk_score': int(risk_score),
            'risk_level': risk_level,
            'risk_details': risk_details,
            'anomaly_score': anomaly_score,
            'is_anomaly': is_anomaly,
            'model_version': self.risk_model.model_version,
            'model_name': self.risk_model.model_name,
            'needs_verification': risk_score >= verify_threshold,
            'needs_approval': risk_score >= approval_threshold,
            'should_block': risk_score >= block_threshold,
            'fallback_used': fallback_used,
            'fallback_reason': fallback_reason,
            'feature_validation': processing_report.get('validation', {}),
            'evaluated_at': datetime.utcnow().isoformat()
        }
        
        try:
            explanation = self.explanation_logger.create_explanation(
                transaction_data=transaction_data,
                risk_result=result,
                features=weighted_features,
                feature_processing_report=processing_report,
                fallback_used=fallback_used,
                fallback_reason=fallback_reason
            )
            result['explanation_id'] = explanation.explanation_id
        except Exception as e:
            logger.error(f'Failed to create explanation: {e}')
        
        self._log_risk_event(transaction_data, result, explanation if 'explanation' in dir() else None)
        
        return result
    
    def _check_new_payee(self, transaction_data: Dict[str, Any]) -> bool:
        from_account_id = transaction_data.get('from_account_id')
        to_account_number = transaction_data.get('to_account_number')
        
        if not from_account_id or not to_account_number:
            return False
        
        try:
            history = Transaction.query.filter(
                Transaction.from_account_id == from_account_id,
                Transaction.to_account_number == to_account_number,
                Transaction.transaction_status == 'completed'
            ).first()
            return history is None
        except Exception as e:
            logger.warning(f'Failed to check new payee: {e}')
            return False
    
    def _get_transaction_frequency(self, transaction_data: Dict[str, Any]) -> int:
        from_account_id = transaction_data.get('from_account_id')
        if not from_account_id:
            return 0
        
        try:
            one_hour_ago = datetime.utcnow() - timedelta(hours=1)
            
            return Transaction.query.filter(
                Transaction.from_account_id == from_account_id,
                Transaction.created_at >= one_hour_ago,
                Transaction.transaction_status.in_(['pending', 'completed', 'processing'])
            ).count()
        except Exception as e:
            logger.warning(f'Failed to get transaction frequency: {e}')
            return 0
    
    def _get_days_since_last_transfer(self, transaction_data: Dict[str, Any]) -> float:
        from_account_id = transaction_data.get('from_account_id')
        if not from_account_id:
            return 0
        
        try:
            last_transfer = Transaction.query.filter(
                Transaction.from_account_id == from_account_id,
                Transaction.to_account_number == transaction_data.get('to_account_number'),
                Transaction.transaction_status == 'completed'
            ).order_by(Transaction.created_at.desc()).first()
            
            if not last_transfer:
                return 999
            
            days = (datetime.utcnow() - last_transfer.created_at).total_seconds() / 86400
            return round(days, 2)
        except Exception as e:
            logger.warning(f'Failed to get days since last transfer: {e}')
            return 0
    
    def _generate_risk_details(
        self, 
        transaction_data: Dict[str, Any], 
        profile: UserBehaviorProfile,
        is_anomaly: bool
    ) -> List[Dict[str, Any]]:
        details = []
        
        amount = Decimal(str(transaction_data.get('amount', 0)))
        high_amount_threshold = self.config_center.get('RISK_HIGH_AMOUNT_THRESHOLD', Decimal('50000'))
        critical_amount_threshold = self.config_center.get('RISK_CRITICAL_AMOUNT_THRESHOLD', Decimal('200000'))
        critical_amount_score = self.config_center.get('RISK_AMOUNT_SCORE_CRITICAL', 35)
        high_amount_score = self.config_center.get('RISK_AMOUNT_SCORE_HIGH', 20)
        
        if amount > critical_amount_threshold:
            details.append({
                'type': 'critical_amount',
                'severity': 'critical',
                'message': f'极高金额转账: {amount}元',
                'score': critical_amount_score,
                'threshold_used': str(critical_amount_threshold)
            })
        elif amount > high_amount_threshold:
            details.append({
                'type': 'high_amount',
                'severity': 'high',
                'message': f'大额转账: {amount}元',
                'score': high_amount_score,
                'threshold_used': str(high_amount_threshold)
            })
        
        new_location_score = self.config_center.get('RISK_NEW_LOCATION_SCORE', 25)
        if transaction_data.get('is_new_location'):
            masked_ip, _ = PrivacyProtector.mask_ip_address(transaction_data.get('ip_address', ''))
            details.append({
                'type': 'new_location',
                'severity': 'high',
                'message': f'新IP地址登录: {masked_ip}',
                'score': new_location_score
            })
        
        new_device_score = self.config_center.get('RISK_NEW_DEVICE_SCORE', 15)
        if transaction_data.get('is_new_device'):
            details.append({
                'type': 'new_device',
                'severity': 'medium',
                'message': '新设备访问',
                'score': new_device_score
            })
        
        unusual_time_score = self.config_center.get('RISK_UNUSUAL_TIME_SCORE', 15)
        if transaction_data.get('is_unusual_time'):
            hour = transaction_data.get('hour', datetime.utcnow().hour)
            details.append({
                'type': 'unusual_time',
                'severity': 'medium',
                'message': f'非常规交易时间: {hour}点',
                'score': unusual_time_score
            })
        
        new_payee_score = self.config_center.get('RISK_NEW_PAYEE_SCORE', 15)
        if transaction_data.get('is_new_payee'):
            masked_account = PrivacyProtector._mask_account(
                PrivacyProtector, transaction_data.get('to_account_number', '')
            )
            details.append({
                'type': 'new_payee',
                'severity': 'medium',
                'message': f'首次转账给新收款人: {masked_account}',
                'score': new_payee_score
            })
        
        high_freq_threshold = self.config_center.get('RISK_HIGH_FREQUENCY_THRESHOLD', 10)
        moderate_freq_threshold = self.config_center.get('RISK_MODERATE_FREQUENCY_THRESHOLD', 5)
        high_freq_score = self.config_center.get('RISK_HIGH_FREQUENCY_SCORE', 25)
        moderate_freq_score = self.config_center.get('RISK_MODERATE_FREQUENCY_SCORE', 15)
        
        frequency = transaction_data.get('frequency_last_hour', 0)
        if frequency >= high_freq_threshold:
            details.append({
                'type': 'high_frequency',
                'severity': 'high',
                'message': f'高频交易: 1小时内{frequency}笔',
                'score': high_freq_score,
                'threshold_used': high_freq_threshold
            })
        elif frequency >= moderate_freq_threshold:
            details.append({
                'type': 'moderate_frequency',
                'severity': 'medium',
                'message': f'较为频繁交易: 1小时内{frequency}笔',
                'score': moderate_freq_score,
                'threshold_used': moderate_freq_threshold
            })
        
        cross_border_score = self.config_center.get('RISK_CROSS_BORDER_SCORE', 30)
        if transaction_data.get('is_cross_border'):
            details.append({
                'type': 'cross_border',
                'severity': 'high',
                'message': '跨境交易',
                'score': cross_border_score
            })
        
        anomaly_score_add = self.config_center.get('RISK_ANOMALY_SCORE', 25)
        if is_anomaly:
            details.append({
                'type': 'anomaly',
                'severity': 'high',
                'message': '检测到异常行为模式',
                'score': anomaly_score_add
            })
        
        return details
    
    def _log_risk_event(
        self, 
        transaction_data: Dict[str, Any], 
        result: Dict[str, Any],
        explanation: Optional[ModelExplanation] = None
    ) -> None:
        try:
            if result['risk_score'] >= 30:
                _, ip_hash = PrivacyProtector.mask_ip_address(transaction_data.get('ip_address', ''))
                
                event = RiskEvent(
                    risk_event_id=RiskEvent.generate_risk_event_id(),
                    user_id=transaction_data.get('user_id'),
                    account_id=transaction_data.get('from_account_id'),
                    transaction_id=transaction_data.get('transaction_id'),
                    event_type=self._determine_event_type(result),
                    severity=result['risk_level'],
                    risk_score=result['risk_score'],
                    status=RiskEvent.STATUS_PENDING,
                    detection_method='ml_model' if HAS_SKLEARN and not result.get('fallback_used') else 'rule_based',
                    model_name=result.get('model_name'),
                    model_version=result.get('model_version'),
                    anomaly_score=result.get('anomaly_score'),
                    event_details=json.dumps({
                        'risk_details': result['risk_details'],
                        'fallback_used': result.get('fallback_used'),
                        'explanation_id': result.get('explanation_id'),
                        'feature_validation': result.get('feature_validation', {})
                    }, ensure_ascii=False, default=str),
                    ip_address=ip_hash if ip_hash else None,
                    amount=transaction_data.get('amount'),
                    trace_id=transaction_data.get('trace_id')
                )
                db.session.add(event)
                db.session.commit()
                
                if result['should_block'] or result['risk_level'] == 'critical':
                    SecurityLogger.log_suspicious_transaction(
                        transaction=None,
                        risk_score=result['risk_score'],
                        risk_details=result['risk_details']
                    )
                    
        except Exception as e:
            logger.error(f'Failed to log risk event: {str(e)}')
            try:
                db.session.rollback()
            except:
                pass
    
    def _determine_event_type(self, result: Dict[str, Any]) -> str:
        details = result.get('risk_details', [])
        
        for detail in details:
            if detail['type'] == 'anomaly':
                return RiskEvent.EVENT_TYPE_ANOMALY
            elif detail['type'] in ['critical_amount', 'high_amount']:
                return RiskEvent.EVENT_TYPE_HIGH_AMOUNT
            elif detail['type'] == 'new_location':
                return RiskEvent.EVENT_TYPE_NEW_LOCATION
            elif detail['type'] == 'new_device':
                return RiskEvent.EVENT_TYPE_NEW_DEVICE
            elif detail['type'] == 'unusual_time':
                return RiskEvent.EVENT_TYPE_UNUSUAL_TIME
            elif detail['type'] == 'high_frequency':
                return RiskEvent.EVENT_TYPE_HIGH_FREQUENCY
            elif detail['type'] == 'new_payee':
                return RiskEvent.EVENT_TYPE_NEW_PAYEE
            elif detail['type'] == 'cross_border':
                return RiskEvent.EVENT_TYPE_CROSS_BORDER
        
        return RiskEvent.EVENT_TYPE_ANOMALY
    
    def review_risk_event(self, event_id: str, action: str, reviewer: str, notes: str = '') -> bool:
        event = RiskEvent.query.filter_by(risk_event_id=event_id).first()
        
        if not event:
            return False
        
        event.status = action
        event.reviewed_by = reviewer
        event.reviewed_at = datetime.utcnow()
        event.review_notes = notes
        event.action_taken = action
        
        db.session.commit()
        
        logger.info(
            f'Risk event {event_id} reviewed by {reviewer}: action={action}'
        )
        
        return True
    
    def get_pending_events(self, user_id: int = None, limit: int = 50) -> List[RiskEvent]:
        query = RiskEvent.query.filter_by(status=RiskEvent.STATUS_PENDING)
        
        if user_id:
            query = query.filter_by(user_id=user_id)
        
        return query.order_by(RiskEvent.created_at.desc()).limit(limit).all()
    
    def get_user_risk_summary(self, user_id: int) -> Dict[str, Any]:
        profile = self._safe_get_user_profile(user_id)
        
        recent_events = RiskEvent.query.filter_by(
            user_id=user_id
        ).order_by(RiskEvent.created_at.desc()).limit(10).all()
        
        pending_count = RiskEvent.query.filter_by(
            user_id=user_id,
            status=RiskEvent.STATUS_PENDING
        ).count()
        
        return {
            'user_id': user_id,
            'profile': {
                'avg_transaction_amount': str(profile.avg_transaction_amount),
                'total_transactions': profile.total_transactions,
                'trusted_payees_count': len(profile.trusted_payees),
                'common_locations_count': len(profile.common_locations)
            },
            'pending_risk_events': pending_count,
            'engine_enabled': self._enabled,
            'recent_events': [
                {
                    'event_id': e.risk_event_id,
                    'type': e.event_type,
                    'severity': e.severity,
                    'risk_score': e.risk_score,
                    'status': e.status,
                    'created_at': e.created_at.isoformat()
                }
                for e in recent_events
            ]
        }
    
    def get_circuit_status(self) -> Dict[str, Any]:
        return circuit_manager.get_all_status()
    
    def get_config_status(self) -> Dict[str, Any]:
        return self.config_center.get_status()
    
    def get_contribution_summary(
        self, 
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None
    ) -> Dict[str, Any]:
        return self.explanation_logger.get_contribution_summary(start_time, end_time)
    
    def get_recent_explanations(
        self,
        user_id: Optional[int] = None,
        limit: int = 50
    ) -> List[Dict[str, Any]]:
        return self.explanation_logger.get_recent_explanations(
            user_id=user_id,
            limit=limit
        )


enhanced_risk_engine = EnhancedRiskEngine()
