import json
import threading
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, Any, Optional, List, Callable
from dataclasses import dataclass, field, asdict
from enum import Enum
from functools import wraps
from flask import current_app

try:
    import redis
    HAS_REDIS = True
except ImportError:
    HAS_REDIS = False


class ConfigSource(Enum):
    DEFAULT = 'default'
    CONFIG_FILE = 'config_file'
    DATABASE = 'database'
    REDIS = 'redis'
    ENVIRONMENT = 'environment'
    API = 'api'


@dataclass
class ThresholdConfig:
    key: str
    value: Any
    value_type: str
    description: str
    category: str
    default_value: Any
    min_value: Optional[Any] = None
    max_value: Optional[Any] = None
    allowed_values: Optional[List[Any]] = None
    source: ConfigSource = ConfigSource.DEFAULT
    last_updated: Optional[datetime] = None
    updated_by: Optional[str] = None
    is_dynamic: bool = True
    version: int = 1
    
    def to_dict(self) -> Dict[str, Any]:
        result = asdict(self)
        result['last_updated'] = self.last_updated.isoformat() if self.last_updated else None
        result['source'] = self.source.value
        if isinstance(self.value, Decimal):
            result['value'] = str(self.value)
            result['default_value'] = str(self.default_value)
        return result
    
    def validate_value(self, new_value: Any) -> tuple[bool, str]:
        if self.value_type == 'decimal':
            try:
                val = Decimal(str(new_value))
            except:
                return False, f'Value must be a valid number for decimal type'
        elif self.value_type == 'integer':
            if not isinstance(new_value, int) and not (isinstance(new_value, float) and new_value.is_integer()):
                return False, f'Value must be an integer'
            val = int(new_value)
        elif self.value_type == 'float':
            if not isinstance(new_value, (int, float)):
                return False, f'Value must be a number'
            val = float(new_value)
        elif self.value_type == 'boolean':
            if not isinstance(new_value, bool):
                if isinstance(new_value, str):
                    val = new_value.lower() in ('true', '1', 'yes')
                else:
                    return False, f'Value must be a boolean'
            else:
                val = new_value
        elif self.value_type == 'string':
            val = str(new_value)
        else:
            val = new_value
        
        if self.min_value is not None:
            if val < self._convert_to_type(self.min_value):
                return False, f'Value must be >= {self.min_value}'
        
        if self.max_value is not None:
            if val > self._convert_to_type(self.max_value):
                return False, f'Value must be <= {self.max_value}'
        
        if self.allowed_values and len(self.allowed_values) > 0:
            if val not in self.allowed_values:
                return False, f'Value must be one of: {self.allowed_values}'
        
        return True, ''
    
    def _convert_to_type(self, value: Any) -> Any:
        if self.value_type == 'decimal':
            return Decimal(str(value))
        elif self.value_type == 'integer':
            return int(value)
        elif self.value_type == 'float':
            return float(value)
        return value


RISK_THRESHOLD_DEFAULTS: List[ThresholdConfig] = [
    ThresholdConfig(
        key='RISK_ENGINE_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable/disable risk engine',
        category='core',
        default_value=True,
        is_dynamic=False
    ),
    ThresholdConfig(
        key='RISK_BLOCK_THRESHOLD',
        value=70,
        value_type='integer',
        description='Risk score threshold to block transaction',
        category='decision',
        default_value=70,
        min_value=0,
        max_value=100,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_VERIFICATION_THRESHOLD',
        value=30,
        value_type='integer',
        description='Risk score threshold to require MFA verification',
        category='decision',
        default_value=30,
        min_value=0,
        max_value=100,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_APPROVAL_THRESHOLD',
        value=50,
        value_type='integer',
        description='Risk score threshold to require manual approval',
        category='decision',
        default_value=50,
        min_value=0,
        max_value=100,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_HIGH_AMOUNT_THRESHOLD',
        value=Decimal('50000'),
        value_type='decimal',
        description='Amount threshold to flag as high amount',
        category='amount',
        default_value=Decimal('50000'),
        min_value=Decimal('1000'),
        max_value=Decimal('10000000'),
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_CRITICAL_AMOUNT_THRESHOLD',
        value=Decimal('200000'),
        value_type='decimal',
        description='Amount threshold to flag as critical amount',
        category='amount',
        default_value=Decimal('200000'),
        min_value=Decimal('10000'),
        max_value=Decimal('100000000'),
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_AMOUNT_SCORE_CRITICAL',
        value=35,
        value_type='integer',
        description='Risk score contribution for critical amount',
        category='scoring',
        default_value=35,
        min_value=0,
        max_value=50,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_AMOUNT_SCORE_HIGH',
        value=20,
        value_type='integer',
        description='Risk score contribution for high amount',
        category='scoring',
        default_value=20,
        min_value=0,
        max_value=30,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_NEW_LOCATION_SCORE',
        value=25,
        value_type='integer',
        description='Risk score contribution for new location',
        category='scoring',
        default_value=25,
        min_value=0,
        max_value=50,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_NEW_DEVICE_SCORE',
        value=15,
        value_type='integer',
        description='Risk score contribution for new device',
        category='scoring',
        default_value=15,
        min_value=0,
        max_value=30,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_UNUSUAL_TIME_SCORE',
        value=15,
        value_type='integer',
        description='Risk score contribution for unusual time',
        category='scoring',
        default_value=15,
        min_value=0,
        max_value=30,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_NEW_PAYEE_SCORE',
        value=15,
        value_type='integer',
        description='Risk score contribution for new payee',
        category='scoring',
        default_value=15,
        min_value=0,
        max_value=30,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_CROSS_BORDER_SCORE',
        value=30,
        value_type='integer',
        description='Risk score contribution for cross border',
        category='scoring',
        default_value=30,
        min_value=0,
        max_value=50,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_ANOMALY_SCORE',
        value=25,
        value_type='integer',
        description='Risk score contribution for anomaly detection',
        category='scoring',
        default_value=25,
        min_value=0,
        max_value=50,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_HIGH_FREQUENCY_THRESHOLD',
        value=10,
        value_type='integer',
        description='Transaction count threshold for high frequency flag',
        category='frequency',
        default_value=10,
        min_value=1,
        max_value=100,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_MODERATE_FREQUENCY_THRESHOLD',
        value=5,
        value_type='integer',
        description='Transaction count threshold for moderate frequency flag',
        category='frequency',
        default_value=5,
        min_value=1,
        max_value=50,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_HIGH_FREQUENCY_SCORE',
        value=25,
        value_type='integer',
        description='Risk score contribution for high frequency',
        category='scoring',
        default_value=25,
        min_value=0,
        max_value=50,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_MODERATE_FREQUENCY_SCORE',
        value=15,
        value_type='integer',
        description='Risk score contribution for moderate frequency',
        category='scoring',
        default_value=15,
        min_value=0,
        max_value=30,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_ZSCORE_UNUSUAL_THRESHOLD',
        value=2.0,
        value_type='float',
        description='Z-score threshold to flag unusual amount',
        category='stats',
        default_value=2.0,
        min_value=1.0,
        max_value=5.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_DAYS_SINCE_LAST_TRANSFER_MAX',
        value=30,
        value_type='integer',
        description='Days threshold for dormant account risk',
        category='behavior',
        default_value=30,
        min_value=7,
        max_value=365,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_ANOMALY_CONTAMINATION',
        value=0.05,
        value_type='float',
        description='Contamination rate for anomaly detection (expected outlier ratio)',
        category='model',
        default_value=0.05,
        min_value=0.01,
        max_value=0.5,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='RISK_MODEL_THRESHOLD',
        value=0.7,
        value_type='float',
        description='Probability threshold for ML model classification',
        category='model',
        default_value=0.7,
        min_value=0.5,
        max_value=0.95,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='SHADOW_MODE_ENABLED',
        value=False,
        value_type='boolean',
        description='Enable shadow mode for parallel risk evaluation',
        category='shadow_mode',
        default_value=False,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='SHADOW_MODE_STATUS',
        value='passive',
        value_type='string',
        description='Shadow mode operational status (disabled, passive, active, shadow_only)',
        category='shadow_mode',
        default_value='passive',
        allowed_values=['disabled', 'passive', 'active', 'shadow_only'],
        is_dynamic=True
    ),
    ThresholdConfig(
        key='SHADOW_RISK_SCORE_TOLERANCE',
        value=5.0,
        value_type='float',
        description='Maximum allowed risk score difference between shadow and actual evaluation',
        category='shadow_mode',
        default_value=5.0,
        min_value=0.0,
        max_value=20.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='SHADOW_TRAFFIC_SAMPLE_RATE',
        value=1.0,
        value_type='float',
        description='Sampling rate for shadow traffic (0.0 to 1.0)',
        category='shadow_mode',
        default_value=1.0,
        min_value=0.0,
        max_value=1.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='SHADOW_MAX_QUEUE_SIZE',
        value=10000,
        value_type='integer',
        description='Maximum number of shadow traffic records to keep in memory',
        category='shadow_mode',
        default_value=10000,
        min_value=1000,
        max_value=100000,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='SHADOW_MAX_COMPARISONS',
        value=5000,
        value_type='integer',
        description='Maximum number of comparison results to keep in memory',
        category='shadow_mode',
        default_value=5000,
        min_value=500,
        max_value=50000,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='DUAL_WRITE_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable dual write persistence (Database + Kafka)',
        category='persistence',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='DUAL_WRITE_KAFKA_ENABLED',
        value=False,
        value_type='boolean',
        description='Enable Kafka producer for dual write',
        category='persistence',
        default_value=False,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='KAFKA_BOOTSTRAP_SERVERS',
        value='localhost:9092',
        value_type='string',
        description='Kafka bootstrap servers list',
        category='kafka',
        default_value='localhost:9092',
        is_dynamic=False
    ),
    ThresholdConfig(
        key='KAFKA_TOPIC_RISK_EXPLANATION',
        value='risk_explanations',
        value_type='string',
        description='Kafka topic for risk explanation records',
        category='kafka',
        default_value='risk_explanations',
        is_dynamic=False
    ),
    ThresholdConfig(
        key='KAFKA_TOPIC_SHADOW_COMPARISON',
        value='shadow_comparisons',
        value_type='string',
        description='Kafka topic for shadow comparison records',
        category='kafka',
        default_value='shadow_comparisons',
        is_dynamic=False
    ),
    ThresholdConfig(
        key='KAFKA_TOPIC_DEVIATION_ALERT',
        value='deviation_alerts',
        value_type='string',
        description='Kafka topic for deviation alert records',
        category='kafka',
        default_value='deviation_alerts',
        is_dynamic=False
    ),
    ThresholdConfig(
        key='KAFKA_ACKS',
        value='all',
        value_type='string',
        description='Kafka producer acknowledgment level',
        category='kafka',
        default_value='all',
        allowed_values=['0', '1', 'all'],
        is_dynamic=False
    ),
    ThresholdConfig(
        key='KAFKA_RETRIES',
        value=3,
        value_type='integer',
        description='Number of retries for Kafka producer',
        category='kafka',
        default_value=3,
        min_value=0,
        max_value=10,
        is_dynamic=False
    ),
    ThresholdConfig(
        key='DUAL_WRITE_MAX_RETRIES',
        value=3,
        value_type='integer',
        description='Maximum retry attempts for failed writes',
        category='persistence',
        default_value=3,
        min_value=0,
        max_value=10,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='DUAL_WRITE_RETRY_INTERVAL',
        value=60,
        value_type='integer',
        description='Interval in seconds between retry attempts',
        category='persistence',
        default_value=60,
        min_value=10,
        max_value=300,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='DUAL_WRITE_MAX_FAILED_WRITES',
        value=1000,
        value_type='integer',
        description='Maximum number of failed writes to keep in retry queue',
        category='persistence',
        default_value=1000,
        min_value=100,
        max_value=10000,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='STGNN_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable spatio-temporal graph neural network anomaly detection',
        category='stgnn',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='STGNN_MAX_PLAUSIBLE_SPEED_KMH',
        value=1000.0,
        value_type='float',
        description='Maximum plausible travel speed for time-travel anomaly detection',
        category='stgnn',
        default_value=1000.0,
        min_value=100.0,
        max_value=3000.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='STGNN_ANOMALY_THRESHOLD',
        value=50.0,
        value_type='float',
        description='Threshold for ST-GNN anomaly score to trigger risk flag',
        category='stgnn',
        default_value=50.0,
        min_value=10.0,
        max_value=90.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='STGNN_CRITICAL_THRESHOLD',
        value=80.0,
        value_type='float',
        description='Threshold for ST-GNN anomaly score to block transaction',
        category='stgnn',
        default_value=80.0,
        min_value=50.0,
        max_value=95.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='STGNN_SCORE_WEIGHT',
        value=0.5,
        value_type='float',
        description='Weight of ST-GNN anomaly score in overall risk calculation',
        category='stgnn',
        default_value=0.5,
        min_value=0.1,
        max_value=1.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='STGNN_HISTORY_WINDOW_DAYS',
        value=90,
        value_type='integer',
        description='Number of days to keep user location history for profiling',
        category='stgnn',
        default_value=90,
        min_value=7,
        max_value=365,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='STGNN_MIN_COMMON_LOCATIONS',
        value=3,
        value_type='integer',
        description='Minimum number of transactions needed to establish a common location',
        category='stgnn',
        default_value=3,
        min_value=1,
        max_value=10,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='FEDERATED_LEARNING_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable federated learning framework',
        category='federated',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='FEDERATED_SCORE_WEIGHT',
        value=0.3,
        value_type='float',
        description='Weight of federated learning score in overall risk calculation',
        category='federated',
        default_value=0.3,
        min_value=0.1,
        max_value=1.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='FEDERATED_ANOMALY_THRESHOLD',
        value=30.0,
        value_type='float',
        description='Threshold for federated risk score to trigger risk flag',
        category='federated',
        default_value=30.0,
        min_value=10.0,
        max_value=70.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='FEDERATED_TRAINING_INTERVAL_HOURS',
        value=24,
        value_type='integer',
        description='Interval between federated training rounds in hours',
        category='federated',
        default_value=24,
        min_value=1,
        max_value=168,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='FEDERATED_MIN_PARTICIPANTS',
        value=2,
        value_type='integer',
        description='Minimum number of partners required to start training',
        category='federated',
        default_value=2,
        min_value=1,
        max_value=10,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='FEDERATED_DIFFERENTIAL_PRIVACY_EPSILON',
        value=1.0,
        value_type='float',
        description='Epsilon parameter for differential privacy',
        category='federated',
        default_value=1.0,
        min_value=0.1,
        max_value=10.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='FEDERATED_DIFFERENTIAL_PRIVACY_DELTA',
        value=1e-5,
        value_type='float',
        description='Delta parameter for differential privacy',
        category='federated',
        default_value=1e-5,
        min_value=1e-7,
        max_value=1e-3,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='FEDERATED_SECURE_AGGREGATION_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable secure aggregation for federated learning',
        category='federated',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='CROSS_BORDER_HUB_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable multilateral cross-border payment hub',
        category='cross_border',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='CROSS_BORDER_COMPLIANCE_SCORE',
        value=20.0,
        value_type='float',
        description='Risk score contribution for compliance failures in cross-border payments',
        category='cross_border',
        default_value=20.0,
        min_value=0.0,
        max_value=50.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='CROSS_BORDER_SANCTION_SCORE',
        value=90.0,
        value_type='float',
        description='Risk score contribution for sanction list matches',
        category='cross_border',
        default_value=90.0,
        min_value=50.0,
        max_value=100.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='CROSS_BORDER_DEFAULT_FEE_RATE',
        value=0.001,
        value_type='float',
        description='Default fee rate for cross-border payments (0.1%)',
        category='cross_border',
        default_value=0.001,
        min_value=0.0,
        max_value=0.05,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='CROSS_BORDER_MAX_CONVERSION_SPREAD',
        value=0.02,
        value_type='float',
        description='Maximum allowed spread for currency conversion (2%)',
        category='cross_border',
        default_value=0.02,
        min_value=0.001,
        max_value=0.1,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='CROSS_BORDER_PREFERRED_ROUTE',
        value='cips',
        value_type='string',
        description='Preferred cross-border payment route type',
        category='cross_border',
        default_value='cips',
        allowed_values=['cips', 'swift', 'correspondent', 'direct'],
        is_dynamic=True
    ),
    ThresholdConfig(
        key='XAI_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable explainable AI module for risk decisions',
        category='xai',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='XAI_EXPLANATION_METHOD',
        value='feature_importance',
        value_type='string',
        description='Default XAI explanation method',
        category='xai',
        default_value='feature_importance',
        allowed_values=['feature_importance', 'shap', 'lime', 'rule_based'],
        is_dynamic=True
    ),
    ThresholdConfig(
        key='XAI_MIN_CONFIDENCE',
        value=0.6,
        value_type='float',
        description='Minimum confidence required for XAI explanation',
        category='xai',
        default_value=0.6,
        min_value=0.3,
        max_value=0.95,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='XAI_MAX_FEATURES',
        value=10,
        value_type='integer',
        description='Maximum number of features to show in explanation',
        category='xai',
        default_value=10,
        min_value=3,
        max_value=20,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='XAI_AUTO_GENERATE_REPORTS',
        value=True,
        value_type='boolean',
        description='Automatically generate XAI explanations for all decisions',
        category='xai',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='XAI_AUDIT_REPORT_RETENTION_DAYS',
        value=365,
        value_type='integer',
        description='Number of days to retain audit reports',
        category='xai',
        default_value=365,
        min_value=90,
        max_value=2555,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='XAI_HASH_SIGNATURE_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable hash signature for audit report integrity',
        category='xai',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='STREAMING_ENGINE_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable streaming feature calculation engine',
        category='streaming',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='STREAMING_SCORE_WEIGHT',
        value=0.4,
        value_type='float',
        description='Weight multiplier for streaming anomaly score',
        category='streaming',
        default_value=0.4,
        min_value=0.0,
        max_value=2.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='BASELINE_ZSCORE_WARNING',
        value=1.5,
        value_type='float',
        description='Z-score threshold for warning level deviation',
        category='streaming',
        default_value=1.5,
        min_value=1.0,
        max_value=3.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='BASELINE_ZSCORE_ANOMALY',
        value=2.0,
        value_type='float',
        description='Z-score threshold for anomaly level deviation',
        category='streaming',
        default_value=2.0,
        min_value=1.5,
        max_value=4.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='BASELINE_ZSCORE_CRITICAL',
        value=3.0,
        value_type='float',
        description='Z-score threshold for critical level deviation',
        category='streaming',
        default_value=3.0,
        min_value=2.0,
        max_value=6.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='DYNAMIC_POLICY_ENGINE_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable dynamic policy evaluation engine',
        category='policy',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='DYNAMIC_POLICY_SCORE_WEIGHT',
        value=0.6,
        value_type='float',
        description='Weight multiplier for dynamic policy risk score',
        category='policy',
        default_value=0.6,
        min_value=0.0,
        max_value=2.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='USE_DYNAMIC_THRESHOLDS',
        value=True,
        value_type='boolean',
        description='Use dynamic thresholds instead of static ones',
        category='policy',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='MAX_POLICIES_PER_EVALUATION',
        value=10,
        value_type='integer',
        description='Maximum number of policies to evaluate per transaction',
        category='policy',
        default_value=10,
        min_value=1,
        max_value=50,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='SECAGG_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable Secure Aggregation (SecAgg) protocol',
        category='federated',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='SECAGG_DROPOUT_THRESHOLD',
        value=0.3,
        value_type='float',
        description='Maximum allowed dropout rate for SecAgg',
        category='federated',
        default_value=0.3,
        min_value=0.0,
        max_value=0.5,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='SECAGG_REQUIRED_PARTNERS',
        value=2,
        value_type='integer',
        description='Minimum required partners for SecAgg round',
        category='federated',
        default_value=2,
        min_value=1,
        max_value=20,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='SECAGG_VERIFICATION_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable aggregation result verification',
        category='federated',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='SECAGG_MASK_SCALE',
        value=1000000,
        value_type='integer',
        description='Scale factor for mask generation in SecAgg',
        category='federated',
        default_value=1000000,
        min_value=10000,
        max_value=100000000,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='ENHANCED_ST_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable enhanced spatio-temporal service',
        category='spatio_temporal',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='GEOFENCING_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable geo-fencing detection',
        category='spatio_temporal',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='TRAJECTORY_PREDICTION_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable trajectory prediction with Kalman Filter',
        category='spatio_temporal',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='TIMEZONE_AWARENESS_ENABLED',
        value=True,
        value_type='boolean',
        description='Enable timezone awareness for cross-border transactions',
        category='spatio_temporal',
        default_value=True,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='EST_ANOMALY_CRITICAL',
        value=80.0,
        value_type='float',
        description='Critical anomaly threshold for enhanced spatio-temporal',
        category='spatio_temporal',
        default_value=80.0,
        min_value=50.0,
        max_value=100.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='EST_ANOMALY_HIGH',
        value=50.0,
        value_type='float',
        description='High anomaly threshold for enhanced spatio-temporal',
        category='spatio_temporal',
        default_value=50.0,
        min_value=30.0,
        max_value=80.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='EST_ANOMALY_MEDIUM',
        value=25.0,
        value_type='float',
        description='Medium anomaly threshold for enhanced spatio-temporal',
        category='spatio_temporal',
        default_value=25.0,
        min_value=10.0,
        max_value=50.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='TRAJECTORY_PREDICTION_HORIZON_SECONDS',
        value=3600.0,
        value_type='float',
        description='Prediction horizon in seconds for trajectory prediction',
        category='spatio_temporal',
        default_value=3600.0,
        min_value=60.0,
        max_value=86400.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='TIME_TRAVEL_THRESHOLD_KMH',
        value=1000.0,
        value_type='float',
        description='Speed threshold for time-travel anomaly detection (km/h)',
        category='spatio_temporal',
        default_value=1000.0,
        min_value=500.0,
        max_value=5000.0,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='KALMAN_PROCESS_VARIANCE',
        value=1e-5,
        value_type='float',
        description='Process variance for Kalman Filter',
        category='spatio_temporal',
        default_value=1e-5,
        min_value=1e-8,
        max_value=1e-2,
        is_dynamic=True
    ),
    ThresholdConfig(
        key='KALMAN_MEASUREMENT_VARIANCE',
        value=1e-3,
        value_type='float',
        description='Measurement variance for Kalman Filter',
        category='spatio_temporal',
        default_value=1e-3,
        min_value=1e-6,
        max_value=1e-1,
        is_dynamic=True
    ),
]


class ConfigChangeEvent:
    
    def __init__(
        self,
        key: str,
        old_value: Any,
        new_value: Any,
        source: ConfigSource,
        changed_by: str = 'system'
    ):
        self.key = key
        self.old_value = old_value
        self.new_value = new_value
        self.source = source
        self.changed_by = changed_by
        self.timestamp = datetime.utcnow()


class DynamicConfigCenter:
    _instance = None
    _lock = threading.RLock()
    
    def __new__(cls):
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
            self._configs: Dict[str, ThresholdConfig] = {}
            self._listeners: Dict[str, List[Callable]] = {}
            self._global_listeners: List[Callable] = []
            self._change_history: List[ConfigChangeEvent] = []
            self._cache_ttl_seconds: int = 300
            self._last_sync: Optional[datetime] = None
            
            self._init_default_configs()
    
    def _init_default_configs(self):
        for config in RISK_THRESHOLD_DEFAULTS:
            self._configs[config.key] = config
        
        try:
            self._sync_from_app_config()
        except Exception as e:
            print(f'Warning: Could not sync from app config: {e}')
    
    def _sync_from_app_config(self):
        try:
            from flask import current_app
            
            for key, config in self._configs.items():
                if hasattr(current_app, 'config') and key in current_app.config:
                    app_value = current_app.config[key]
                    if self._convert_value(app_value, config.value_type) != config.value:
                        self._update_config_internal(
                            key,
                            app_value,
                            ConfigSource.CONFIG_FILE,
                            'app_config_sync'
                        )
        except RuntimeError:
            pass
    
    def _convert_value(self, value: Any, target_type: str) -> Any:
        if target_type == 'decimal':
            if isinstance(value, Decimal):
                return value
            return Decimal(str(value))
        elif target_type == 'integer':
            return int(value)
        elif target_type == 'float':
            return float(value)
        elif target_type == 'boolean':
            if isinstance(value, bool):
                return value
            if isinstance(value, str):
                return value.lower() in ('true', '1', 'yes')
            return bool(value)
        elif target_type == 'string':
            return str(value)
        return value
    
    def get(self, key: str, default: Any = None) -> Any:
        config = self._configs.get(key)
        if config is None:
            return default
        return config.value
    
    def get_config(self, key: str) -> Optional[ThresholdConfig]:
        return self._configs.get(key)
    
    def get_all(self, category: Optional[str] = None) -> Dict[str, Any]:
        if category:
            return {
                k: v.value
                for k, v in self._configs.items()
                if v.category == category
            }
        return {k: v.value for k, v in self._configs.items()}
    
    def get_all_configs(self, category: Optional[str] = None) -> Dict[str, ThresholdConfig]:
        if category:
            return {
                k: v
                for k, v in self._configs.items()
                if v.category == category
            }
        return self._configs.copy()
    
    def set(self, key: str, value: Any, changed_by: str = 'system') -> tuple[bool, str]:
        with self._lock:
            return self._update_config_internal(
                key,
                value,
                ConfigSource.API,
                changed_by
            )
    
    def _update_config_internal(
        self,
        key: str,
        value: Any,
        source: ConfigSource,
        changed_by: str
    ) -> tuple[bool, str]:
        config = self._configs.get(key)
        
        if config is None:
            return False, f'Config key not found: {key}'
        
        if not config.is_dynamic:
            return False, f'Config key is not dynamic: {key}'
        
        valid, message = config.validate_value(value)
        if not valid:
            return False, message
        
        converted_value = self._convert_value(value, config.value_type)
        old_value = config.value
        
        if converted_value == old_value:
            return True, 'Value unchanged'
        
        config.value = converted_value
        config.source = source
        config.last_updated = datetime.utcnow()
        config.updated_by = changed_by
        config.version += 1
        
        event = ConfigChangeEvent(
            key=key,
            old_value=old_value,
            new_value=converted_value,
            source=source,
            changed_by=changed_by
        )
        self._change_history.append(event)
        
        self._notify_listeners(event)
        
        return True, f'Config {key} updated: {old_value} -> {converted_value}'
    
    def add_listener(self, key: str, callback: Callable) -> None:
        with self._lock:
            if key not in self._listeners:
                self._listeners[key] = []
            self._listeners[key].append(callback)
    
    def add_global_listener(self, callback: Callable) -> None:
        with self._lock:
            self._global_listeners.append(callback)
    
    def remove_listener(self, key: str, callback: Callable) -> None:
        with self._lock:
            if key in self._listeners and callback in self._listeners[key]:
                self._listeners[key].remove(callback)
    
    def _notify_listeners(self, event: ConfigChangeEvent) -> None:
        for callback in self._global_listeners:
            try:
                callback(event)
            except Exception as e:
                print(f'Error in global config listener: {e}')
        
        if event.key in self._listeners:
            for callback in self._listeners[event.key]:
                try:
                    callback(event)
                except Exception as e:
                    print(f'Error in config listener for {event.key}: {e}')
    
    def get_change_history(self, key: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        history = self._change_history
        if key:
            history = [e for e in history if e.key == key]
        
        return [
            {
                'key': e.key,
                'old_value': str(e.old_value) if isinstance(e.old_value, Decimal) else e.old_value,
                'new_value': str(e.new_value) if isinstance(e.new_value, Decimal) else e.new_value,
                'source': e.source.value,
                'changed_by': e.changed_by,
                'timestamp': e.timestamp.isoformat()
            }
            for e in history[-limit:]
        ]
    
    def reset_to_default(self, key: str, changed_by: str = 'system') -> tuple[bool, str]:
        config = self._configs.get(key)
        if config is None:
            return False, f'Config key not found: {key}'
        
        return self.set(key, config.default_value, changed_by)
    
    def reset_all_to_default(self, changed_by: str = 'system') -> Dict[str, tuple[bool, str]]:
        results = {}
        for key in self._configs.keys():
            results[key] = self.reset_to_default(key, changed_by)
        return results
    
    def get_status(self) -> Dict[str, Any]:
        return {
            'total_configs': len(self._configs),
            'categories': self._get_categories(),
            'last_sync': self._last_sync.isoformat() if self._last_sync else None,
            'change_history_count': len(self._change_history),
            'listeners': {
                'key_specific': {k: len(v) for k, v in self._listeners.items()},
                'global': len(self._global_listeners)
            }
        }
    
    def _get_categories(self) -> Dict[str, int]:
        categories: Dict[str, int] = {}
        for config in self._configs.values():
            categories[config.category] = categories.get(config.category, 0) + 1
        return categories


def config_listener(key: str):
    def decorator(func: Callable) -> Callable:
        config_center = DynamicConfigCenter()
        config_center.add_listener(key, func)
        return func
    return decorator


def global_config_listener(func: Callable) -> Callable:
    config_center = DynamicConfigCenter()
    config_center.add_global_listener(func)
    return func


config_center = DynamicConfigCenter()


def get_risk_threshold(key: str, default: Any = None) -> Any:
    return config_center.get(key, default)


def set_risk_threshold(key: str, value: Any, changed_by: str = 'system') -> tuple[bool, str]:
    return config_center.set(key, value, changed_by)


def get_all_risk_thresholds(category: Optional[str] = None) -> Dict[str, Any]:
    return config_center.get_all(category)
