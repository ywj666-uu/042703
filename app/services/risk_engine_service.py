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
from app.services.shadow_mode_service import (
    shadow_mode_service,
    IndependentRuleEngine,
    ShadowModeStatus,
    ShadowTrafficRecord
)
from app.services.dual_write_service import (
    dual_write_service,
    WriteStatus,
    DualWriteResult
)
from app.services.st_gnn_service import (
    stgnn_service,
    GeoLocation,
    STGNNAnomalyResult,
    AnomalySeverity
)
from app.services.federated_learning_service import (
    federated_learning_service,
    FederatedPartner,
    FederatedModel
)
from app.services.xai_audit_service import (
    xai_service,
    XAIExplanation,
    RegulatoryAuditReport,
    AuditReportType,
    ExplainabilityMethod
)
from app.services.cross_border_hub_service import (
    cross_border_hub,
    MultilateralPayment,
    RegionalPartner,
    PaymentRoute,
    ComplianceCheck,
    PaymentDirection
)
from app.services.streaming_feature_engine_service import (
    streaming_feature_engine,
    RealTimeFeatureSet,
    BaselineDeviationResult,
    BaselineStatus
)
from app.services.dynamic_policy_engine_service import (
    dynamic_policy_engine,
    RiskPolicy,
    PolicyEvaluationResult,
    PolicyStatus
)
from app.services.secure_aggregation_service import (
    secagg_protocol,
    SecAggRound,
    SecAggPhase,
    SecAggStatus
)
from app.services.enhanced_spatio_temporal_service import (
    enhanced_spatio_temporal_service,
    GeoFencePolygon,
    GeoFenceType,
    GeoFenceStatus,
    TrajectoryPrediction,
    TrajectoryAnomalyResult,
    TimeZoneNormalizer,
    UserGeoFenceProfile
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
        
        self.shadow_service = shadow_mode_service
        self.dual_write_service = dual_write_service
        
        self.stgnn_service = stgnn_service
        self.federated_service = federated_learning_service
        self.xai_service = xai_service
        self.cross_border_hub = cross_border_hub
        
        self.streaming_feature_engine = streaming_feature_engine
        self.dynamic_policy_engine = dynamic_policy_engine
        self.secagg_protocol = secagg_protocol
        
        self.enhanced_st_service = enhanced_spatio_temporal_service
        
        self.shadow_enabled = self.config_center.get('SHADOW_MODE_ENABLED', False)
        self.shadow_mode = self.config_center.get('SHADOW_MODE_STATUS', ShadowModeStatus.PASSIVE.value)
        
        self.stgnn_enabled = self.config_center.get('STGNN_ENABLED', True)
        self.federated_enabled = self.config_center.get('FEDERATED_LEARNING_ENABLED', True)
        self.xai_enabled = self.config_center.get('XAI_ENABLED', True)
        self.cross_border_enabled = self.config_center.get('CROSS_BORDER_HUB_ENABLED', True)
        
        self.streaming_enabled = self.config_center.get('STREAMING_ENGINE_ENABLED', True)
        self.dynamic_policy_enabled = self.config_center.get('DYNAMIC_POLICY_ENGINE_ENABLED', True)
        self.secagg_enabled = self.config_center.get('SECAGG_ENABLED', True)
        
        self.use_dynamic_thresholds = self.config_center.get('USE_DYNAMIC_THRESHOLDS', True)
        
        self.enhanced_st_enabled = self.config_center.get('ENHANCED_ST_ENABLED', True)
        self.geofencing_enabled = self.config_center.get('GEOFENCING_ENABLED', True)
        self.trajectory_prediction_enabled = self.config_center.get('TRAJECTORY_PREDICTION_ENABLED', True)
        self.timezone_awareness_enabled = self.config_center.get('TIMEZONE_AWARENESS_ENABLED', True)
        
        self.user_profiles: Dict[int, UserBehaviorProfile] = {}
        self._profile_cache_ttl_seconds = 3600
        
        self._register_config_listeners()
        self._enabled = self.config_center.get('RISK_ENGINE_ENABLED', True)
        
        self._initialize_shadow_mode_callbacks()
        self._initialize_stgnn_callbacks()
        self._initialize_federated_callbacks()
        self._initialize_streaming_callbacks()
        self._initialize_dynamic_policy_callbacks()
        self._initialize_secagg_callbacks()
        self._initialize_enhanced_st_callbacks()
    
    def _register_config_listeners(self):
        @self.config_center.add_listener('RISK_ENGINE_ENABLED')
        def on_enabled_change(event: ConfigChangeEvent):
            self._enabled = event.new_value
            logger.info(f'Risk engine enabled: {event.new_value}')
        
        for key in ['RISK_MODEL_THRESHOLD', 'RISK_ANOMALY_CONTAMINATION']:
            self.config_center.add_listener(key, self.risk_model.on_config_change)
            self.config_center.add_listener(key, self.anomaly_detector.on_config_change)
        
        @self.config_center.add_listener('SHADOW_MODE_ENABLED')
        def on_shadow_enabled_change(event: ConfigChangeEvent):
            self.shadow_enabled = event.new_value
            logger.info(f'Shadow mode enabled: {event.new_value}')
        
        @self.config_center.add_listener('SHADOW_MODE_STATUS')
        def on_shadow_mode_change(event: ConfigChangeEvent):
            self.shadow_mode = event.new_value
            if self.shadow_service:
                try:
                    mode_enum = ShadowModeStatus(event.new_value)
                    self.shadow_service.enable(mode_enum)
                    logger.info(f'Shadow mode status changed: {event.new_value}')
                except ValueError:
                    logger.warning(f'Invalid shadow mode status: {event.new_value}')
        
        @self.config_center.add_listener('STGNN_ENABLED')
        def on_stgnn_enabled_change(event: ConfigChangeEvent):
            self.stgnn_enabled = event.new_value
            logger.info(f'ST-GNN enabled: {event.new_value}')
        
        @self.config_center.add_listener('FEDERATED_LEARNING_ENABLED')
        def on_federated_enabled_change(event: ConfigChangeEvent):
            self.federated_enabled = event.new_value
            logger.info(f'Federated learning enabled: {event.new_value}')
        
        @self.config_center.add_listener('XAI_ENABLED')
        def on_xai_enabled_change(event: ConfigChangeEvent):
            self.xai_enabled = event.new_value
            logger.info(f'XAI module enabled: {event.new_value}')
        
        @self.config_center.add_listener('CROSS_BORDER_HUB_ENABLED')
        def on_cross_border_enabled_change(event: ConfigChangeEvent):
            self.cross_border_enabled = event.new_value
            logger.info(f'Cross-border hub enabled: {event.new_value}')
        
        @self.config_center.add_listener('STREAMING_ENGINE_ENABLED')
        def on_streaming_enabled_change(event: ConfigChangeEvent):
            self.streaming_enabled = event.new_value
            logger.info(f'Streaming feature engine enabled: {event.new_value}')
        
        @self.config_center.add_listener('DYNAMIC_POLICY_ENGINE_ENABLED')
        def on_dynamic_policy_enabled_change(event: ConfigChangeEvent):
            self.dynamic_policy_enabled = event.new_value
            logger.info(f'Dynamic policy engine enabled: {event.new_value}')
        
        @self.config_center.add_listener('SECAGG_ENABLED')
        def on_secagg_enabled_change(event: ConfigChangeEvent):
            self.secagg_enabled = event.new_value
            logger.info(f'Secure Aggregation enabled: {event.new_value}')
        
        @self.config_center.add_listener('USE_DYNAMIC_THRESHOLDS')
        def on_dynamic_thresholds_change(event: ConfigChangeEvent):
            self.use_dynamic_thresholds = event.new_value
            logger.info(f'Use dynamic thresholds: {event.new_value}')
        
        @self.config_center.add_listener('ENHANCED_ST_ENABLED')
        def on_enhanced_st_enabled_change(event: ConfigChangeEvent):
            self.enhanced_st_enabled = event.new_value
            logger.info(f'Enhanced spatio-temporal service enabled: {event.new_value}')
        
        @self.config_center.add_listener('GEOFENCING_ENABLED')
        def on_geofencing_enabled_change(event: ConfigChangeEvent):
            self.geofencing_enabled = event.new_value
            logger.info(f'Geo-fencing enabled: {event.new_value}')
        
        @self.config_center.add_listener('TRAJECTORY_PREDICTION_ENABLED')
        def on_trajectory_prediction_enabled_change(event: ConfigChangeEvent):
            self.trajectory_prediction_enabled = event.new_value
            logger.info(f'Trajectory prediction enabled: {event.new_value}')
        
        @self.config_center.add_listener('TIMEZONE_AWARENESS_ENABLED')
        def on_timezone_awareness_enabled_change(event: ConfigChangeEvent):
            self.timezone_awareness_enabled = event.new_value
            logger.info(f'Timezone awareness enabled: {event.new_value}')
    
    def _initialize_shadow_mode_callbacks(self):
        if not self.shadow_service:
            return
        
        def on_deviation(comparison):
            try:
                self._persist_comparison_result(comparison)
                logger.warning(
                    f'Deviation detected in shadow mode comparison: {comparison.comparison_id}, '
                    f'types: {comparison.deviation_types}, severity: {comparison.deviation_severity.value}'
                )
            except Exception as e:
                logger.error(f'Error processing deviation callback: {e}')
        
        def on_alert(alert):
            try:
                self._persist_deviation_alert(alert)
                logger.critical(
                    f'Deviation alert triggered: {alert.alert_id}, '
                    f'severity: {alert.severity.value}, title: {alert.title}'
                )
            except Exception as e:
                logger.error(f'Error processing alert callback: {e}')
        
        self.shadow_service.add_deviation_callback(on_deviation)
        self.shadow_service.add_alert_callback(on_alert)
        
        logger.info('Shadow mode callbacks initialized')
    
    def _persist_comparison_result(self, comparison):
        try:
            from app import db
            from app.models import ShadowComparisonRecord
            
            record = ShadowComparisonRecord(
                comparison_id=comparison.comparison_id,
                trace_id=comparison.trace_id,
                transaction_id=comparison.transaction_id,
                shadow_risk_score=comparison.shadow_risk_score,
                shadow_risk_level=comparison.shadow_risk_level,
                shadow_decision=comparison.shadow_decision_outcome,
                shadow_model=comparison.shadow_model_name,
                shadow_fallback=comparison.shadow_fallback_used,
                actual_risk_score=comparison.actual_risk_score,
                actual_risk_level=comparison.actual_risk_level,
                actual_decision=comparison.actual_decision_outcome,
                actual_model=comparison.actual_model_name,
                actual_fallback=comparison.actual_fallback_used,
                has_deviation=comparison.has_deviation,
                deviation_types=comparison.deviation_types,
                deviation_severity=comparison.deviation_severity.value if comparison.deviation_severity else None,
                deviation_details=comparison.deviation_details,
                score_delta=abs(comparison.shadow_risk_score - comparison.actual_risk_score),
                level_mismatch=comparison.shadow_risk_level != comparison.actual_risk_level,
                decision_mismatch=comparison.shadow_decision_outcome != comparison.actual_decision_outcome,
                fallback_mismatch=comparison.shadow_fallback_used != comparison.actual_fallback_used
            )
            
            db.session.add(record)
            db.session.commit()
            
            if self.dual_write_service:
                try:
                    self.dual_write_service.write_comparison_result(comparison, sync=True)
                except Exception as e:
                    logger.warning(f'Failed to write comparison to Kafka: {e}')
            
            logger.debug(f'Comparison result persisted: {comparison.comparison_id}')
            
        except Exception as e:
            logger.error(f'Failed to persist comparison result: {e}')
            try:
                db.session.rollback()
            except:
                pass
    
    def _persist_deviation_alert(self, alert):
        try:
            from app import db
            from app.models import DeviationAlertRecord
            
            record = DeviationAlertRecord(
                alert_id=alert.alert_id,
                comparison_id=alert.comparison_id,
                trace_id=alert.trace_id,
                transaction_id=alert.transaction_id,
                deviation_type=alert.deviation_type.value if hasattr(alert.deviation_type, 'value') else str(alert.deviation_type),
                severity=alert.severity.value if hasattr(alert.severity, 'value') else str(alert.severity),
                title=alert.title,
                description=alert.description,
                shadow_value=alert.shadow_value,
                actual_value=alert.actual_value,
                threshold_used=alert.threshold_used,
                acknowledged=alert.acknowledged,
                acknowledged_by=alert.acknowledged_by,
                acknowledged_at=alert.acknowledged_at,
                auto_acknowledged=alert.auto_acknowledged
            )
            
            db.session.add(record)
            db.session.commit()
            
            if self.dual_write_service:
                try:
                    self.dual_write_service.write_deviation_alert(alert, sync=True)
                except Exception as e:
                    logger.warning(f'Failed to write alert to Kafka: {e}')
            
            logger.error(f'Deviation alert persisted: {alert.alert_id}')
            
        except Exception as e:
            logger.error(f'Failed to persist deviation alert: {e}')
            try:
                db.session.rollback()
            except:
                pass
    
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
        
        trace_id = transaction_data.get('trace_id', self._generate_trace_id())
        transaction_data['trace_id'] = trace_id
        
        shadow_result = None
        if self.shadow_enabled and self.shadow_service:
            try:
                shadow_result = self._evaluate_shadow_mode(
                    transaction_data, 
                    trace_id
                )
            except Exception as e:
                logger.error(f'Shadow mode evaluation failed: {e}')
        
        sanitized_data = self._preprocess_transaction_data(transaction_data)
        
        user_id = transaction_data.get('user_id')
        profile = self._safe_get_user_profile(user_id) if user_id else UserBehaviorProfile(0)
        
        enhanced_data, weighted_features, processing_report = self._extract_enhanced_features(
            sanitized_data, 
            profile
        )
        
        if self.shadow_enabled and self.shadow_service:
            try:
                self.shadow_service.submit_shadow_traffic(
                    transaction_data=transaction_data,
                    features=weighted_features,
                    trace_id=trace_id,
                    transaction_id=transaction_data.get('transaction_id')
                )
            except Exception as e:
                logger.warning(f'Failed to submit shadow traffic: {e}')
        
        realtime_features = None
        streaming_anomaly_score = 0.0
        if self.streaming_enabled and self.streaming_feature_engine and user_id:
            try:
                self.streaming_feature_engine.submit_transaction_event(
                    user_id=user_id,
                    amount=transaction_data.get('amount', Decimal('0')),
                    currency=transaction_data.get('currency', 'CNY'),
                    latitude=transaction_data.get('latitude'),
                    longitude=transaction_data.get('longitude'),
                    device_fingerprint=transaction_data.get('device_fingerprint'),
                    payee_id=transaction_data.get('payee_id'),
                    is_cross_border=transaction_data.get('is_cross_border', False),
                    metadata={'trace_id': trace_id}
                )
                
                realtime_features = self.streaming_feature_engine.get_user_features(user_id)
                
                if realtime_features and realtime_features.deviations:
                    streaming_anomaly_score = self.streaming_feature_engine.calculate_anomaly_score_from_deviations(
                        realtime_features.deviations
                    )
                
                logger.debug(
                    f'Streaming features submitted: user_id={user_id}, '
                    f'deviations={len(realtime_features.deviations) if realtime_features else 0}, '
                    f'anomaly_score={streaming_anomaly_score}'
                )
                
            except Exception as e:
                logger.error(f'Streaming feature processing failed: {e}')
        
        policy_evaluation = None
        policy_risk_score = 0.0
        if self.dynamic_policy_enabled and self.dynamic_policy_engine and user_id:
            try:
                policy_evaluation = self.dynamic_policy_engine.evaluate_transaction(
                    user_id=user_id,
                    transaction_data=transaction_data,
                    realtime_features=realtime_features
                )
                
                if policy_evaluation:
                    policy_risk_score = policy_evaluation.total_risk_score
                    
                    logger.debug(
                        f'Dynamic policy evaluation: user_id={user_id}, '
                        f'risk_score={policy_risk_score}, '
                        f'risk_level={policy_evaluation.risk_level}'
                    )
                    
            except Exception as e:
                logger.error(f'Dynamic policy evaluation failed: {e}')
        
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
        
        decision_outcome = self._determine_decision_outcome(
            risk_score, 
            block_threshold, 
            approval_threshold, 
            verify_threshold
        )
        
        result = {
            'risk_score': int(risk_score),
            'risk_level': risk_level,
            'decision_outcome': decision_outcome,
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
            'evaluated_at': datetime.utcnow().isoformat(),
            'trace_id': trace_id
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
        
        if shadow_result and self.shadow_service:
            try:
                actual_result_for_comparison = {
                    **result,
                    'decision_outcome': decision_outcome
                }
                
                comparison = self.shadow_service.compare_results(
                    trace_id=trace_id,
                    shadow_result=shadow_result,
                    actual_result=actual_result_for_comparison,
                    transaction_data=transaction_data
                )
                
                result['comparison'] = {
                    'comparison_id': comparison.comparison_id,
                    'has_deviation': comparison.has_deviation,
                    'deviation_types': comparison.deviation_types,
                    'deviation_severity': comparison.deviation_severity.value if comparison.deviation_severity else None
                }
                
            except Exception as e:
                logger.error(f'Failed to compare shadow results: {e}')
        
        stgnn_anomaly = None
        stgnn_anomaly_score = 0.0
        if self.stgnn_enabled and self.stgnn_service:
            try:
                ip_address = transaction_data.get('ip_address', '127.0.0.1')
                location = self.stgnn_service.parse_location_from_ip(ip_address)
                
                stgnn_anomaly = self.stgnn_service.detect_spatio_temporal_anomaly(
                    user_id=user_id,
                    transaction_data=transaction_data,
                    trace_id=trace_id,
                    current_location=location
                )
                
                if stgnn_anomaly:
                    stgnn_anomaly_score = stgnn_anomaly.anomaly_score
                    
                    if stgnn_anomaly_score > 0:
                        result['stgnn_anomaly'] = {
                            'anomaly_id': stgnn_anomaly.anomaly_id,
                            'anomaly_score': stgnn_anomaly_score,
                            'severity': stgnn_anomaly.severity.value,
                            'anomaly_types': stgnn_anomaly.anomaly_types,
                            'from_location': stgnn_anomaly.from_location.to_dict() if stgnn_anomaly.from_location else None,
                            'to_location': stgnn_anomaly.to_location.to_dict() if stgnn_anomaly.to_location else None,
                            'required_speed_kmh': stgnn_anomaly.required_speed_kmh,
                            'time_diff_hours': stgnn_anomaly.time_diff_hours,
                            'distance_km': stgnn_anomaly.distance_km
                        }
                        
                        if stgnn_anomaly_score >= 50:
                            risk_score = min(risk_score + (stgnn_anomaly_score * 0.5), 100)
                            
                            if risk_score >= block_threshold:
                                risk_level = 'critical'
                            elif risk_score >= approval_threshold:
                                risk_level = 'high'
                            elif risk_score >= verify_threshold:
                                risk_level = 'medium'
                            
                            result['risk_score'] = int(risk_score)
                            result['risk_level'] = risk_level
                            result['decision_outcome'] = self._determine_decision_outcome(
                                risk_score, block_threshold, approval_threshold, verify_threshold
                            )
                            result['needs_verification'] = risk_score >= verify_threshold
                            result['needs_approval'] = risk_score >= approval_threshold
                            result['should_block'] = risk_score >= block_threshold
                    
                    logger.info(
                        f'ST-GNN anomaly detection: trace_id={trace_id}, '
                        f'anomaly_score={stgnn_anomaly_score}, '
                        f'types={stgnn_anomaly.anomaly_types}'
                    )
                    
            except Exception as e:
                logger.error(f'ST-GNN anomaly detection failed: {e}')
        
        enhanced_st_result = None
        enhanced_st_score = 0.0
        if self.enhanced_st_enabled and self.enhanced_st_service:
            try:
                ip_address = transaction_data.get('ip_address', '127.0.0.1')
                location = self.stgnn_service.parse_location_from_ip(ip_address)
                
                enhanced_st_result = self.enhanced_st_service.process_transaction_with_enhanced_st(
                    user_id=user_id,
                    transaction_data=transaction_data,
                    current_location=location,
                    trace_id=trace_id
                )
                
                if enhanced_st_result and enhanced_st_result.get('enabled'):
                    enhanced_st_score = enhanced_st_result.get('anomaly_score', 0.0)
                    anomaly_types = enhanced_st_result.get('anomaly_types', [])
                    
                    if enhanced_st_score > 0:
                        result['enhanced_spatio_temporal'] = {
                            'enabled': True,
                            'anomaly_score': enhanced_st_score,
                            'severity': enhanced_st_result.get('severity'),
                            'anomaly_types': anomaly_types,
                            'analysis_details': enhanced_st_result.get('analysis_details')
                        }
                        
                        if enhanced_st_score >= 50:
                            risk_score = min(risk_score + (enhanced_st_score * 0.6), 100)
                            
                            if risk_score >= block_threshold:
                                risk_level = 'critical'
                            elif risk_score >= approval_threshold:
                                risk_level = 'high'
                            elif risk_score >= verify_threshold:
                                risk_level = 'medium'
                            
                            result['risk_score'] = int(risk_score)
                            result['risk_level'] = risk_level
                            result['decision_outcome'] = self._determine_decision_outcome(
                                risk_score, block_threshold, approval_threshold, verify_threshold
                            )
                            result['needs_verification'] = risk_score >= verify_threshold
                            result['needs_approval'] = risk_score >= approval_threshold
                            result['should_block'] = risk_score >= block_threshold
                    
                    logger.info(
                        f'Enhanced spatio-temporal detection: trace_id={trace_id}, '
                        f'anomaly_score={enhanced_st_score}, '
                        f'types={anomaly_types}'
                    )
                    
            except Exception as e:
                logger.error(f'Enhanced spatio-temporal detection failed: {e}')
        
        federated_score = 0.0
        if self.federated_enabled and self.federated_service:
            try:
                federated_score, federated_details = self.federated_service.get_federated_risk_score(
                    features=weighted_features
                )
                
                if federated_score > 0:
                    result['federated_risk'] = {
                        'score': federated_score,
                        'details': federated_details
                    }
                    
                    if federated_score >= 30:
                        risk_score = min(risk_score + (federated_score * 0.3), 100)
                        
                        if risk_score >= block_threshold:
                            risk_level = 'critical'
                        elif risk_score >= approval_threshold:
                            risk_level = 'high'
                        
                        result['risk_score'] = int(risk_score)
                        result['risk_level'] = risk_level
                        result['decision_outcome'] = self._determine_decision_outcome(
                            risk_score, block_threshold, approval_threshold, verify_threshold
                        )
                        result['needs_verification'] = risk_score >= verify_threshold
                        result['needs_approval'] = risk_score >= approval_threshold
                        result['should_block'] = risk_score >= block_threshold
                    
                    logger.debug(
                        f'Federated risk assessment: trace_id={trace_id}, score={federated_score}'
                    )
                    
            except Exception as e:
                logger.error(f'Federated risk assessment failed: {e}')
        
        if streaming_anomaly_score > 0:
            try:
                streaming_weight = self.config_center.get('STREAMING_SCORE_WEIGHT', 0.4)
                
                if streaming_anomaly_score >= 20:
                    result['streaming_anomaly'] = {
                        'anomaly_score': streaming_anomaly_score,
                        'deviation_count': len(realtime_features.deviations) if realtime_features else 0,
                        'weight_used': streaming_weight
                    }
                    
                    if realtime_features and realtime_features.deviations:
                        result['streaming_anomaly']['deviations'] = [
                            d.to_dict() for d in realtime_features.deviations
                        ]
                    
                    additional_score = streaming_anomaly_score * streaming_weight
                    risk_score = min(risk_score + additional_score, 100)
                    
                    if risk_score >= block_threshold:
                        risk_level = 'critical'
                    elif risk_score >= approval_threshold:
                        risk_level = 'high'
                    elif risk_score >= verify_threshold:
                        risk_level = 'medium'
                    
                    result['risk_score'] = int(risk_score)
                    result['risk_level'] = risk_level
                    result['decision_outcome'] = self._determine_decision_outcome(
                        risk_score, block_threshold, approval_threshold, verify_threshold
                    )
                    result['needs_verification'] = risk_score >= verify_threshold
                    result['needs_approval'] = risk_score >= approval_threshold
                    result['should_block'] = risk_score >= block_threshold
                
                logger.info(
                    f'Streaming anomaly detection: trace_id={trace_id}, '
                    f'anomaly_score={streaming_anomaly_score}, '
                    f'additional_score={additional_score}'
                )
                
            except Exception as e:
                logger.error(f'Streaming anomaly processing failed: {e}')
        
        if policy_risk_score > 0:
            try:
                policy_weight = self.config_center.get('DYNAMIC_POLICY_SCORE_WEIGHT', 0.6)
                
                if policy_risk_score >= 10:
                    result['dynamic_policy'] = {
                        'risk_score': policy_risk_score,
                        'risk_level': policy_evaluation.risk_level if policy_evaluation else 'unknown',
                        'weight_used': policy_weight
                    }
                    
                    if policy_evaluation:
                        result['dynamic_policy']['policy_results_count'] = len(policy_evaluation.policy_results)
                        result['dynamic_policy']['dynamic_thresholds_used'] = policy_evaluation.dynamic_thresholds_used
                    
                    additional_score = policy_risk_score * policy_weight
                    risk_score = min(risk_score + additional_score, 100)
                    
                    if risk_score >= block_threshold:
                        risk_level = 'critical'
                    elif risk_score >= approval_threshold:
                        risk_level = 'high'
                    elif risk_score >= verify_threshold:
                        risk_level = 'medium'
                    
                    result['risk_score'] = int(risk_score)
                    result['risk_level'] = risk_level
                    result['decision_outcome'] = self._determine_decision_outcome(
                        risk_score, block_threshold, approval_threshold, verify_threshold
                    )
                    result['needs_verification'] = risk_score >= verify_threshold
                    result['needs_approval'] = risk_score >= approval_threshold
                    result['should_block'] = risk_score >= block_threshold
                
                logger.info(
                    f'Dynamic policy evaluation: trace_id={trace_id}, '
                    f'risk_score={policy_risk_score}, '
                    f'additional_score={additional_score}'
                )
                
            except Exception as e:
                logger.error(f'Dynamic policy processing failed: {e}')
        
        xai_explanation = None
        if self.xai_enabled and self.xai_service:
            try:
                xai_explanation = self.xai_service.explain_risk_decision(
                    transaction_data=transaction_data,
                    risk_result=result,
                    features=weighted_features
                )
                
                if xai_explanation:
                    result['xai_explanation'] = {
                        'explanation_id': xai_explanation.explanation_id,
                        'method': xai_explanation.method.value,
                        'feature_contributions': [
                            fc.to_dict() for fc in xai_explanation.feature_contributions[:5]
                        ],
                        'mitigating_factors': xai_explanation.mitigating_factors,
                        'aggravating_factors': xai_explanation.aggravating_factors,
                        'confidence_score': xai_explanation.confidence_score,
                        'human_readable_summary': xai_explanation.generate_human_readable()[:1000]
                    }
                    
                    logger.debug(
                        f'XAI explanation generated: trace_id={trace_id}, '
                        f'explanation_id={xai_explanation.explanation_id}'
                    )
                    
            except Exception as e:
                logger.error(f'XAI explanation generation failed: {e}')
        
        if transaction_data.get('is_cross_border') and self.cross_border_enabled and self.cross_border_hub:
            try:
                cross_border_payment, cross_border_result = self.cross_border_hub.process_cross_border_payment(
                    transaction_data=transaction_data,
                    trace_id=trace_id
                )
                
                if cross_border_payment:
                    result['cross_border'] = {
                        'payment_id': cross_border_payment.payment_id,
                        'to_partner_id': cross_border_payment.to_partner_id,
                        'payment_direction': cross_border_payment.payment_direction.value,
                        'route_type': cross_border_payment.route_type.value,
                        'converted_amount': float(cross_border_payment.converted_amount),
                        'to_currency': cross_border_payment.to_currency,
                        'exchange_rate': float(cross_border_payment.exchange_rate),
                        'fee_amount': float(cross_border_payment.fee_amount),
                        'compliance_status': cross_border_payment.compliance_status.value,
                        'stgnn_anomaly_cross_border': (
                            cross_border_payment.stgnn_anomaly.to_dict() 
                            if cross_border_payment.stgnn_anomaly else None
                        )
                    }
                    
                    if cross_border_payment.compliance_status in ['flagged', 'held']:
                        compliance_risk_add = 20
                        risk_score = min(risk_score + compliance_risk_add, 100)
                        
                        if risk_score >= block_threshold:
                            risk_level = 'critical'
                        
                        result['risk_score'] = int(risk_score)
                        result['risk_level'] = risk_level
                        result['decision_outcome'] = self._determine_decision_outcome(
                            risk_score, block_threshold, approval_threshold, verify_threshold
                        )
                        result['needs_verification'] = risk_score >= verify_threshold
                        result['needs_approval'] = risk_score >= approval_threshold
                        result['should_block'] = risk_score >= block_threshold
                    
                    logger.info(
                        f'Cross-border payment processed: trace_id={trace_id}, '
                        f'payment_id={cross_border_payment.payment_id}, '
                        f'compliance_status={cross_border_payment.compliance_status.value}'
                    )
                    
            except Exception as e:
                logger.error(f'Cross-border payment processing failed: {e}')
        
        result['integrated_assessment'] = {
            'stgnn_enabled': self.stgnn_enabled,
            'federated_enabled': self.federated_enabled,
            'xai_enabled': self.xai_enabled,
            'cross_border_enabled': self.cross_border_enabled,
            'streaming_enabled': self.streaming_enabled,
            'dynamic_policy_enabled': self.dynamic_policy_enabled,
            'secagg_enabled': self.secagg_enabled,
            'enhanced_st_enabled': self.enhanced_st_enabled,
            'geofencing_enabled': self.geofencing_enabled,
            'trajectory_prediction_enabled': self.trajectory_prediction_enabled,
            'timezone_awareness_enabled': self.timezone_awareness_enabled,
            'use_dynamic_thresholds': self.use_dynamic_thresholds,
            'stgnn_anomaly_score': stgnn_anomaly_score,
            'enhanced_st_score': enhanced_st_score,
            'federated_score': federated_score,
            'streaming_anomaly_score': streaming_anomaly_score,
            'policy_risk_score': policy_risk_score,
            'total_risk_score': risk_score
        }
        
        self._log_risk_event(transaction_data, result, explanation if 'explanation' in dir() else None)
        
        return result
    
    def _generate_trace_id(self) -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        import random
        import string
        random_suffix = ''.join(random.choices(string.ascii_uppercase + string.digits, k=8))
        return f'TR{timestamp}{random_suffix}'
    
    def _determine_decision_outcome(
        self,
        risk_score: float,
        block_threshold: float,
        approval_threshold: float,
        verify_threshold: float
    ) -> str:
        if risk_score >= block_threshold:
            return 'block'
        elif risk_score >= approval_threshold:
            return 'approval'
        elif risk_score >= verify_threshold:
            return 'verify'
        else:
            return 'allow'
    
    def _evaluate_shadow_mode(
        self,
        transaction_data: Dict[str, Any],
        trace_id: str
    ) -> Dict[str, Any]:
        if not self.shadow_service:
            return None
        
        try:
            user_id = transaction_data.get('user_id')
            profile = self._safe_get_user_profile(user_id) if user_id else UserBehaviorProfile(0)
            
            sanitized_data = self._preprocess_transaction_data(transaction_data)
            enhanced_data, weighted_features, processing_report = self._extract_enhanced_features(
                sanitized_data, 
                profile
            )
            
            shadow_result = self.shadow_service.evaluate_independent(
                transaction_data=enhanced_data,
                features=weighted_features
            )
            
            return shadow_result
            
        except Exception as e:
            logger.error(f'Shadow mode evaluation error: {e}')
            return None
    
    def get_shadow_mode_status(self) -> Dict[str, Any]:
        if not self.shadow_service:
            return {
                'enabled': False,
                'mode': 'disabled',
                'stats': {}
            }
        
        return {
            'enabled': self.shadow_enabled,
            'mode': self.shadow_mode,
            'stats': self.shadow_service.get_stats()
        }
    
    def enable_shadow_mode(self, mode: str = 'active') -> bool:
        if not self.shadow_service:
            return False
        
        try:
            mode_enum = ShadowModeStatus(mode)
            self.shadow_service.enable(mode_enum)
            self.shadow_enabled = True
            self.shadow_mode = mode
            
            logger.info(f'Shadow mode enabled with mode: {mode}')
            return True
            
        except ValueError as e:
            logger.error(f'Invalid shadow mode: {mode}')
            return False
    
    def disable_shadow_mode(self) -> bool:
        if not self.shadow_service:
            return False
        
        self.shadow_service.disable()
        self.shadow_enabled = False
        self.shadow_mode = ShadowModeStatus.DISABLED.value
        
        logger.info('Shadow mode disabled')
        return True
    
    def get_dual_write_status(self) -> Dict[str, Any]:
        if not self.dual_write_service:
            return {
                'enabled': False,
                'stats': {}
            }
        
        return self.dual_write_service.get_stats()
    
    def process_failed_writes(self) -> int:
        if not self.dual_write_service:
            return 0
        
        return self.dual_write_service.process_retries()
    
    def get_recent_comparisons(
        self,
        only_deviations: bool = False,
        limit: int = 50
    ) -> List[Dict[str, Any]]:
        if not self.shadow_service:
            return []
        
        return self.shadow_service.get_recent_comparisons(
            limit=limit,
            only_deviations=only_deviations
        )
    
    def get_pending_alerts(
        self,
        limit: int = 50
    ) -> List[Dict[str, Any]]:
        if not self.shadow_service:
            return []
        
        return self.shadow_service.get_pending_alerts(
            acknowledged=False,
            limit=limit
        )
    
    def acknowledge_alert(
        self,
        alert_id: str,
        acknowledged_by: str,
        notes: str = ''
    ) -> bool:
        if not self.shadow_service:
            return False
        
        try:
            from app import db
            from app.models import DeviationAlertRecord
            
            success = self.shadow_service.acknowledge_alert(alert_id, acknowledged_by)
            
            if success:
                try:
                    record = DeviationAlertRecord.query.filter_by(alert_id=alert_id).first()
                    if record:
                        record.acknowledged = True
                        record.acknowledged_by = acknowledged_by
                        record.acknowledged_at = datetime.utcnow()
                        if notes:
                            record.acknowledge_notes = notes
                        db.session.commit()
                except Exception as e:
                    logger.warning(f'Failed to update alert in database: {e}')
            
            return success
            
        except Exception as e:
            logger.error(f'Failed to acknowledge alert: {e}')
            return False
    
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
    
    def _initialize_stgnn_callbacks(self):
        if not self.stgnn_service:
            return
        
        logger.info('ST-GNN callbacks initialized')
    
    def _initialize_federated_callbacks(self):
        if not self.federated_service:
            return
        
        logger.info('Federated learning callbacks initialized')
    
    def _initialize_streaming_callbacks(self):
        if not self.streaming_feature_engine:
            return
        
        logger.info('Streaming feature engine callbacks initialized')
    
    def _initialize_dynamic_policy_callbacks(self):
        if not self.dynamic_policy_engine:
            return
        
        logger.info('Dynamic policy engine callbacks initialized')
    
    def _initialize_secagg_callbacks(self):
        if not self.secagg_protocol:
            return
        
        logger.info('Secure Aggregation callbacks initialized')
    
    def _initialize_enhanced_st_callbacks(self):
        if not self.enhanced_st_service:
            return
        
        logger.info('Enhanced spatio-temporal service callbacks initialized')
    
    def get_stgnn_status(self) -> Dict[str, Any]:
        if not self.stgnn_service:
            return {
                'enabled': False,
                'stats': {}
            }
        
        return {
            'enabled': self.stgnn_enabled,
            **self.stgnn_service.get_graph_stats()
        }
    
    def get_user_geo_profile(self, user_id: int) -> Optional[Dict[str, Any]]:
        if not self.stgnn_service:
            return None
        
        profile = self.stgnn_service.get_user_geo_profile(user_id)
        if profile:
            return profile.to_dict()
        return None
    
    def detect_spatio_temporal_anomaly(
        self,
        user_id: int,
        transaction_data: Dict[str, Any],
        trace_id: str,
        current_location: GeoLocation = None
    ) -> Optional[STGNNAnomalyResult]:
        if not self.stgnn_service or not self.stgnn_enabled:
            return None
        
        if current_location is None:
            ip_address = transaction_data.get('ip_address', '127.0.0.1')
            current_location = self.stgnn_service.parse_location_from_ip(ip_address)
        
        return self.stgnn_service.detect_spatio_temporal_anomaly(
            user_id=user_id,
            transaction_data=transaction_data,
            trace_id=trace_id,
            current_location=current_location
        )
    
    def get_federated_status(self) -> Dict[str, Any]:
        if not self.federated_service:
            return {
                'enabled': False,
                'stats': {}
            }
        
        return {
            'enabled': self.federated_enabled,
            **self.federated_service.get_stats()
        }
    
    def get_federated_partners(self) -> List[Dict[str, Any]]:
        if not self.federated_service:
            return []
        
        partners = self.federated_service.get_active_partners()
        return [p.to_dict() for p in partners]
    
    def get_federated_risk_score(
        self,
        features: List[float]
    ) -> Tuple[float, Dict[str, Any]]:
        if not self.federated_service or not self.federated_enabled:
            return 0.0, {'error': 'Federated learning not enabled'}
        
        return self.federated_service.get_federated_risk_score(features)
    
    def get_xai_status(self) -> Dict[str, Any]:
        if not self.xai_service:
            return {
                'enabled': False,
                'stats': {}
            }
        
        return {
            'enabled': self.xai_enabled,
            **self.xai_service.get_stats()
        }
    
    def explain_risk_decision(
        self,
        transaction_data: Dict[str, Any],
        risk_result: Dict[str, Any],
        features: List[float],
        method: ExplainabilityMethod = None
    ) -> Optional[XAIExplanation]:
        if not self.xai_service or not self.xai_enabled:
            return None
        
        return self.xai_service.explain_risk_decision(
            transaction_data=transaction_data,
            risk_result=risk_result,
            features=features,
            method=method
        )
    
    def generate_audit_report(
        self,
        report_type: AuditReportType,
        start_date: datetime,
        end_date: datetime = None,
        user_id: int = None,
        transaction_id: str = None
    ) -> Optional[RegulatoryAuditReport]:
        if not self.xai_service or not self.xai_enabled:
            return None
        
        return self.xai_service.generate_audit_report(
            report_type=report_type,
            start_date=start_date,
            end_date=end_date,
            user_id=user_id,
            transaction_id=transaction_id
        )
    
    def get_cross_border_hub_status(self) -> Dict[str, Any]:
        if not self.cross_border_hub:
            return {
                'enabled': False,
                'stats': {}
            }
        
        return {
            'enabled': self.cross_border_enabled,
            **self.cross_border_hub.get_hub_stats()
        }
    
    def process_cross_border_payment(
        self,
        transaction_data: Dict[str, Any],
        trace_id: str
    ) -> Tuple[Optional[MultilateralPayment], Dict[str, Any]]:
        if not self.cross_border_hub or not self.cross_border_enabled:
            return None, {'error': 'Cross-border hub not enabled'}
        
        return self.cross_border_hub.process_cross_border_payment(
            transaction_data=transaction_data,
            trace_id=trace_id
        )
    
    def get_regional_partners(self) -> List[Dict[str, Any]]:
        if not self.cross_border_hub:
            return []
        
        partners = self.cross_border_hub.partners.values()
        return [p.to_dict() for p in partners if p.is_active]
    
    def get_streaming_status(self) -> Dict[str, Any]:
        if not self.streaming_feature_engine:
            return {
                'enabled': False,
                'stats': {}
            }
        
        return {
            'enabled': self.streaming_enabled,
            **self.streaming_feature_engine.get_engine_stats()
        }
    
    def get_user_realtime_features(self, user_id: int) -> Optional[Dict[str, Any]]:
        if not self.streaming_feature_engine:
            return None
        
        features = self.streaming_feature_engine.get_user_features(user_id)
        if features:
            return features.to_dict()
        return None
    
    def submit_streaming_event(self, transaction_data: Dict[str, Any]) -> Dict[str, Any]:
        if not self.streaming_feature_engine or not self.streaming_enabled:
            return {'error': 'Streaming feature engine not enabled'}
        
        user_id = transaction_data.get('user_id')
        if not user_id:
            return {'error': 'user_id required'}
        
        self.streaming_feature_engine.submit_transaction_event(
            user_id=user_id,
            amount=transaction_data.get('amount', Decimal('0')),
            currency=transaction_data.get('currency', 'CNY'),
            latitude=transaction_data.get('latitude'),
            longitude=transaction_data.get('longitude'),
            device_fingerprint=transaction_data.get('device_fingerprint'),
            payee_id=transaction_data.get('payee_id'),
            is_cross_border=transaction_data.get('is_cross_border', False),
            metadata=transaction_data
        )
        
        return {'success': True, 'message': 'Event submitted'}
    
    def get_dynamic_policy_status(self) -> Dict[str, Any]:
        if not self.dynamic_policy_engine:
            return {
                'enabled': False,
                'stats': {}
            }
        
        return {
            'enabled': self.dynamic_policy_enabled,
            'use_dynamic_thresholds': self.use_dynamic_thresholds,
            **self.dynamic_policy_engine.get_engine_stats()
        }
    
    def evaluate_dynamic_policies(
        self,
        user_id: int,
        transaction_data: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        if not self.dynamic_policy_engine or not self.dynamic_policy_enabled:
            return None
        
        result = self.dynamic_policy_engine.evaluate_transaction(
            user_id=user_id,
            transaction_data=transaction_data
        )
        
        if result:
            return result.to_dict()
        return None
    
    def add_policy(self, policy: Dict[str, Any]) -> Dict[str, Any]:
        if not self.dynamic_policy_engine:
            return {'error': 'Dynamic policy engine not available'}
        
        try:
            policy_obj = RiskPolicy(**policy)
            policy_id = self.dynamic_policy_engine.add_policy(policy_obj)
            return {'success': True, 'policy_id': policy_id}
        except Exception as e:
            return {'error': str(e)}
    
    def get_secagg_status(self) -> Dict[str, Any]:
        if not self.secagg_protocol:
            return {
                'enabled': False,
                'stats': {}
            }
        
        return {
            'enabled': self.secagg_enabled,
            **self.secagg_protocol.get_protocol_stats()
        }
    
    def start_secagg_round(self, partner_ids: List[str], model_version: str) -> Dict[str, Any]:
        if not self.secagg_protocol or not self.secagg_enabled:
            return {'error': 'Secure Aggregation not enabled'}
        
        round_id = self.secagg_protocol.start_secagg_round(
            partner_ids=partner_ids,
            model_version=model_version
        )
        
        return {'success': True, 'round_id': round_id}
    
    def get_secagg_round(self, round_id: str) -> Optional[Dict[str, Any]]:
        if not self.secagg_protocol:
            return None
        
        round_data = self.secagg_protocol.get_round(round_id)
        if round_data:
            return round_data.to_dict()
        return None
    
    def get_enhanced_st_status(self) -> Dict[str, Any]:
        if not self.enhanced_st_service:
            return {
                'enabled': False,
                'stats': {}
            }
        
        return {
            'enabled': self.enhanced_st_enabled,
            'geofencing_enabled': self.geofencing_enabled,
            'trajectory_prediction_enabled': self.trajectory_prediction_enabled,
            'timezone_awareness_enabled': self.timezone_awareness_enabled,
            **self.enhanced_st_service.get_service_stats()
        }
    
    def get_geofence_stats(self) -> Dict[str, Any]:
        if not self.enhanced_st_service:
            return {}
        
        return self.enhanced_st_service.get_geofence_stats()
    
    def get_user_trajectory_stats(self, user_id: int) -> Dict[str, Any]:
        if not self.enhanced_st_service:
            return {}
        
        return self.enhanced_st_service.get_user_trajectory_stats(user_id)
    
    def check_geofence_point(
        self,
        latitude: float,
        longitude: float
    ) -> List[Dict[str, Any]]:
        if not self.enhanced_st_service:
            return []
        
        return self.enhanced_st_service.check_geofence_point(latitude, longitude)
    
    def get_integrated_status(self) -> Dict[str, Any]:
        return {
            'engine_enabled': self._enabled,
            'modules': {
                'shadow_mode': {
                    'enabled': self.shadow_enabled,
                    'mode': self.shadow_mode
                },
                'stgnn': {
                    'enabled': self.stgnn_enabled,
                    'status': self.get_stgnn_status() if self.stgnn_enabled else None
                },
                'federated_learning': {
                    'enabled': self.federated_enabled,
                    'status': self.get_federated_status() if self.federated_enabled else None
                },
                'xai': {
                    'enabled': self.xai_enabled,
                    'status': self.get_xai_status() if self.xai_enabled else None
                },
                'cross_border_hub': {
                    'enabled': self.cross_border_enabled,
                    'status': self.get_cross_border_hub_status() if self.cross_border_enabled else None
                },
                'streaming_feature_engine': {
                    'enabled': self.streaming_enabled,
                    'status': self.get_streaming_status() if self.streaming_enabled else None
                },
                'dynamic_policy_engine': {
                    'enabled': self.dynamic_policy_enabled,
                    'use_dynamic_thresholds': self.use_dynamic_thresholds,
                    'status': self.get_dynamic_policy_status() if self.dynamic_policy_enabled else None
                },
                'secure_aggregation': {
                    'enabled': self.secagg_enabled,
                    'status': self.get_secagg_status() if self.secagg_enabled else None
                },
                'enhanced_spatio_temporal': {
                    'enabled': self.enhanced_st_enabled,
                    'geofencing_enabled': self.geofencing_enabled,
                    'trajectory_prediction_enabled': self.trajectory_prediction_enabled,
                    'timezone_awareness_enabled': self.timezone_awareness_enabled,
                    'status': self.get_enhanced_st_status() if self.enhanced_st_enabled else None
                }
            },
            'model': {
                'version': self.risk_model.model_version,
                'name': self.risk_model.model_name,
                'threshold': self.risk_model.threshold
            },
            'user_profiles_cached': len(self.user_profiles)
        }


enhanced_risk_engine = EnhancedRiskEngine()
