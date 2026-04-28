import re
import json
import hashlib
import ipaddress
from datetime import datetime
from decimal import Decimal
from typing import Dict, List, Optional, Any, Tuple, Union
from dataclasses import dataclass, field
from enum import Enum
from flask import current_app

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False


class FeatureType(Enum):
    AMOUNT = 'amount'
    FREQUENCY = 'frequency'
    BINARY = 'binary'
    HOUR = 'hour'
    Z_SCORE = 'z_score'
    DAYS = 'days'
    CATEGORICAL = 'categorical'


class DataMaskingLevel(Enum):
    NONE = 'none'
    PARTIAL = 'partial'
    FULL_HASH = 'full_hash'
    REMOVE = 'remove'


@dataclass
class FeatureValidationResult:
    is_valid: bool
    normalized_value: float
    original_value: Any
    error_message: str = ''
    warnings: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'is_valid': self.is_valid,
            'normalized_value': self.normalized_value,
            'original_value': self.original_value,
            'error_message': self.error_message,
            'warnings': self.warnings
        }


@dataclass
class FeatureDefinition:
    name: str
    feature_type: FeatureType
    min_value: Optional[float] = None
    max_value: Optional[float] = None
    allowed_values: Optional[List[Any]] = None
    required: bool = True
    default_value: Any = 0.0
    normalization_min: float = 0.0
    normalization_max: float = 100.0
    regex_pattern: Optional[str] = None
    validation_func: Optional[str] = None
    
    def __post_init__(self):
        if self.allowed_values is None:
            self.allowed_values = []


class FeatureValidator:
    
    FEATURE_DEFINITIONS: Dict[int, FeatureDefinition] = {
        0: FeatureDefinition(
            name='transaction_amount',
            feature_type=FeatureType.AMOUNT,
            min_value=0.01,
            max_value=100000000.0,
            required=True,
            default_value=0.0,
            normalization_min=0.0,
            normalization_max=1000000.0
        ),
        1: FeatureDefinition(
            name='frequency_last_hour',
            feature_type=FeatureType.FREQUENCY,
            min_value=0.0,
            max_value=1000.0,
            required=False,
            default_value=0.0
        ),
        2: FeatureDefinition(
            name='is_new_payee',
            feature_type=FeatureType.BINARY,
            min_value=0.0,
            max_value=1.0,
            allowed_values=[0.0, 1.0],
            required=False,
            default_value=0.0
        ),
        3: FeatureDefinition(
            name='transaction_hour',
            feature_type=FeatureType.HOUR,
            min_value=0.0,
            max_value=23.0,
            required=False,
            default_value=float(datetime.utcnow().hour)
        ),
        4: FeatureDefinition(
            name='is_new_location',
            feature_type=FeatureType.BINARY,
            min_value=0.0,
            max_value=1.0,
            allowed_values=[0.0, 1.0],
            required=False,
            default_value=0.0
        ),
        5: FeatureDefinition(
            name='is_new_device',
            feature_type=FeatureType.BINARY,
            min_value=0.0,
            max_value=1.0,
            allowed_values=[0.0, 1.0],
            required=False,
            default_value=0.0
        ),
        6: FeatureDefinition(
            name='is_unusual_time',
            feature_type=FeatureType.BINARY,
            min_value=0.0,
            max_value=1.0,
            allowed_values=[0.0, 1.0],
            required=False,
            default_value=0.0
        ),
        7: FeatureDefinition(
            name='days_since_last_transfer',
            feature_type=FeatureType.DAYS,
            min_value=0.0,
            max_value=999.0,
            required=False,
            default_value=0.0
        ),
        8: FeatureDefinition(
            name='amount_z_score',
            feature_type=FeatureType.Z_SCORE,
            min_value=-10.0,
            max_value=10.0,
            required=False,
            default_value=0.0
        ),
        9: FeatureDefinition(
            name='is_cross_border',
            feature_type=FeatureType.BINARY,
            min_value=0.0,
            max_value=1.0,
            allowed_values=[0.0, 1.0],
            required=False,
            default_value=0.0
        ),
    }
    
    def __init__(self):
        self.scaler_params: Dict[str, Dict[str, float]] = {}
        self._init_default_scalers()
    
    def _init_default_scalers(self):
        self.scaler_params = {
            'transaction_amount': {'mean': 10000.0, 'std': 50000.0, 'min': 0.0, 'max': 1000000.0},
            'frequency_last_hour': {'mean': 1.0, 'std': 3.0, 'min': 0.0, 'max': 100.0},
            'days_since_last_transfer': {'mean': 30.0, 'std': 60.0, 'min': 0.0, 'max': 365.0},
            'amount_z_score': {'mean': 0.0, 'std': 1.0, 'min': -5.0, 'max': 5.0},
        }
    
    def validate_feature(self, feature_index: int, value: Any) -> FeatureValidationResult:
        definition = self.FEATURE_DEFINITIONS.get(feature_index)
        
        if definition is None:
            return FeatureValidationResult(
                is_valid=False,
                normalized_value=0.0,
                original_value=value,
                error_message=f'Unknown feature index: {feature_index}'
            )
        
        try:
            float_value = self._convert_to_float(value)
        except (TypeError, ValueError) as e:
            if definition.required:
                return FeatureValidationResult(
                    is_valid=False,
                    normalized_value=definition.default_value,
                    original_value=value,
                    error_message=f'Feature {definition.name}: {str(e)}'
                )
            else:
                float_value = definition.default_value
        
        result = FeatureValidationResult(
            is_valid=True,
            normalized_value=float_value,
            original_value=value
        )
        
        validation_errors = self._validate_bounds(float_value, definition, result)
        
        if validation_errors and definition.required:
            result.is_valid = False
            result.error_message = '; '.join(validation_errors)
        
        if result.is_valid:
            result.normalized_value = self._normalize_feature(float_value, definition)
        
        return result
    
    def _convert_to_float(self, value: Any) -> float:
        if value is None:
            raise ValueError('Value cannot be None')
        
        if isinstance(value, (int, float)):
            return float(value)
        
        if isinstance(value, Decimal):
            return float(value)
        
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                raise ValueError('Empty string value')
            try:
                return float(stripped)
            except ValueError:
                raise ValueError(f'Cannot convert string to float: {value}')
        
        if isinstance(value, bool):
            return 1.0 if value else 0.0
        
        raise ValueError(f'Unsupported type: {type(value)}')
    
    def _validate_bounds(
        self, 
        value: float, 
        definition: FeatureDefinition,
        result: FeatureValidationResult
    ) -> List[str]:
        errors = []
        
        if definition.min_value is not None and value < definition.min_value:
            if value < definition.min_value - 1e-10:
                errors.append(f'Value {value} is below minimum {definition.min_value}')
                result.warnings.append(f'Value clamped to minimum {definition.min_value}')
                value = definition.min_value
        
        if definition.max_value is not None and value > definition.max_value:
            if value > definition.max_value + 1e-10:
                errors.append(f'Value {value} is above maximum {definition.max_value}')
                result.warnings.append(f'Value clamped to maximum {definition.max_value}')
                value = definition.max_value
        
        if definition.allowed_values and len(definition.allowed_values) > 0:
            allowed_set = set(definition.allowed_values)
            if value not in allowed_set:
                closest = min(allowed_set, key=lambda x: abs(x - value))
                if abs(closest - value) < 0.5:
                    result.warnings.append(f'Value {value} rounded to allowed value {closest}')
                    value = closest
                else:
                    errors.append(f'Value {value} not in allowed values {definition.allowed_values}')
        
        return errors
    
    def _normalize_feature(self, value: float, definition: FeatureDefinition) -> float:
        if definition.feature_type == FeatureType.BINARY:
            return 1.0 if value > 0.5 else 0.0
        
        if definition.feature_type == FeatureType.HOUR:
            return value
        
        scaler = self.scaler_params.get(definition.name)
        if scaler:
            std = scaler.get('std', 1.0)
            if std > 0:
                normalized = (value - scaler['mean']) / std
                return max(-5.0, min(5.0, normalized))
        
        if definition.normalization_max > definition.normalization_min:
            range_val = definition.normalization_max - definition.normalization_min
            normalized = (value - definition.normalization_min) / range_val
            return max(0.0, min(1.0, normalized))
        
        return value
    
    def validate_all_features(
        self, 
        features: List[Any],
        expected_length: int = 10
    ) -> Tuple[List[float], Dict[str, Any]]:
        normalized_features = []
        validation_report = {
            'all_valid': True,
            'total_features': len(features),
            'valid_features': 0,
            'invalid_features': 0,
            'warnings': [],
            'errors': [],
            'details': []
        }
        
        expected_length = max(expected_length, len(self.FEATURE_DEFINITIONS))
        
        for i in range(expected_length):
            if i < len(features):
                value = features[i]
            else:
                definition = self.FEATURE_DEFINITIONS.get(i)
                value = definition.default_value if definition else 0.0
            
            result = self.validate_feature(i, value)
            validation_report['details'].append({
                'feature_index': i,
                'feature_name': self.FEATURE_DEFINITIONS.get(i, FeatureDefinition(name=f'unknown_{i}', feature_type=FeatureType.CATEGORICAL)).name,
                **result.to_dict()
            })
            
            if result.is_valid:
                validation_report['valid_features'] += 1
            else:
                validation_report['invalid_features'] += 1
                validation_report['errors'].append({
                    'feature_index': i,
                    'error': result.error_message
                })
            
            if result.warnings:
                for warning in result.warnings:
                    validation_report['warnings'].append({
                        'feature_index': i,
                        'warning': warning
                    })
            
            normalized_features.append(result.normalized_value)
        
        validation_report['all_valid'] = validation_report['invalid_features'] == 0
        
        return normalized_features, validation_report
    
    def update_scaler_params(self, feature_name: str, params: Dict[str, float]) -> bool:
        if feature_name in self.scaler_params:
            self.scaler_params[feature_name].update(params)
            return True
        return False


class FeatureEngine:
    
    def __init__(self):
        self.validator = FeatureValidator()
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
    
    def process_transaction_features(
        self,
        transaction_data: Dict[str, Any],
        user_profile: Any = None
    ) -> Tuple[List[float], Dict[str, Any]]:
        features = self._extract_features_from_data(transaction_data, user_profile)
        normalized_features, validation_report = self.validator.validate_all_features(features)
        
        weighted_features = self._apply_feature_weights(normalized_features)
        
        processed_report = {
            'validation': validation_report,
            'original_features': features,
            'normalized_features': normalized_features,
            'weighted_features': weighted_features,
            'feature_weights': self._feature_weights,
            'processed_at': datetime.utcnow().isoformat()
        }
        
        return weighted_features, processed_report
    
    def _extract_features_from_data(
        self, 
        transaction_data: Dict[str, Any],
        user_profile: Any
    ) -> List[float]:
        features = [0.0] * 10
        
        features[0] = float(transaction_data.get('amount', 0))
        
        features[1] = float(transaction_data.get('frequency_last_hour', 0))
        
        is_new_payee = transaction_data.get('is_new_payee', False)
        features[2] = 1.0 if is_new_payee else 0.0
        
        features[3] = float(transaction_data.get('hour', datetime.utcnow().hour))
        
        is_new_location = transaction_data.get('is_new_location', False)
        features[4] = 1.0 if is_new_location else 0.0
        
        is_new_device = transaction_data.get('is_new_device', False)
        features[5] = 1.0 if is_new_device else 0.0
        
        is_unusual_time = transaction_data.get('is_unusual_time', False)
        features[6] = 1.0 if is_unusual_time else 0.0
        
        features[7] = float(transaction_data.get('days_since_last_transfer', 0))
        
        if user_profile and hasattr(user_profile, 'std_transaction_amount'):
            if user_profile.std_transaction_amount > 0 and user_profile.avg_transaction_amount > 0:
                amount = Decimal(str(transaction_data.get('amount', 0)))
                try:
                    z_score = float((amount - user_profile.avg_transaction_amount) / user_profile.std_transaction_amount)
                    features[8] = abs(z_score)
                except:
                    features[8] = 0.0
            else:
                features[8] = 0.0
        else:
            features[8] = float(transaction_data.get('amount_z_score', 0))
        
        is_cross_border = transaction_data.get('is_cross_border', False)
        features[9] = 1.0 if is_cross_border else 0.0
        
        return features
    
    def _apply_feature_weights(self, features: List[float]) -> List[float]:
        weighted = []
        feature_names = [
            'transaction_amount', 'frequency_last_hour', 'is_new_payee',
            'transaction_hour', 'is_new_location', 'is_new_device',
            'is_unusual_time', 'days_since_last_transfer', 'amount_z_score',
            'is_cross_border'
        ]
        
        for i, value in enumerate(features):
            if i < len(feature_names):
                weight = self._feature_weights.get(feature_names[i], 1.0)
                weighted.append(value * weight)
            else:
                weighted.append(value)
        
        return weighted
    
    def set_feature_weight(self, feature_name: str, weight: float) -> bool:
        if feature_name in self._feature_weights:
            self._feature_weights[feature_name] = max(0.1, min(5.0, weight))
            return True
        return False
    
    def get_feature_importance(self) -> Dict[str, float]:
        total_weight = sum(self._feature_weights.values())
        return {
            name: round(weight / total_weight, 4)
            for name, weight in self._feature_weights.items()
        }


class PrivacyProtector:
    
    SALT = 'bank_risk_salt_2024_secure'
    
    MASKING_CONFIG = {
        'ip_address': {
            'ipv4_mask': '{first}.{second}.***.***',
            'ipv6_mask': '{prefix}::****',
            'hash_salt': True,
            'store_hash': True,
            'store_masked': True
        },
        'device_id': {
            'partial_mask_length': 8,
            'hash_salt': True,
            'store_hash': True,
            'store_masked': False
        },
        'user_agent': {
            'remove_sensitive': True,
            'hash_salt': False,
            'store_hash': False
        }
    }
    
    @classmethod
    def hash_with_salt(cls, value: str, salt: str = None) -> str:
        if not value:
            return ''
        
        salt_to_use = salt if salt else cls.SALT
        combined = f'{salt_to_use}:{value}'
        
        if isinstance(combined, str):
            combined = combined.encode('utf-8')
        
        return hashlib.sha256(combined).hexdigest()
    
    @classmethod
    def mask_ip_address(cls, ip_address: str) -> Tuple[str, str]:
        if not ip_address:
            return '', ''
        
        try:
            ip = ipaddress.ip_address(ip_address)
            
            if ip.version == 4:
                parts = ip_address.split('.')
                if len(parts) == 4:
                    masked = f'{parts[0]}.{parts[1]}.***.***'
                else:
                    masked = ip_address[:7] + '***'
            else:
                full_str = ip.exploded
                parts = full_str.split(':')
                if len(parts) >= 2:
                    masked = f'{parts[0]}:{parts[1]}::****'
                else:
                    masked = full_str[:10] + '****'
            
            hashed = cls.hash_with_salt(ip_address)
            
            return masked, hashed
            
        except ValueError:
            return ip_address[:3] + '***' if len(ip_address) > 3 else ip_address, cls.hash_with_salt(ip_address)
    
    @classmethod
    def mask_device_id(cls, device_id: str, keep_prefix: int = 8) -> Tuple[str, str]:
        if not device_id:
            return '', ''
        
        if len(device_id) <= keep_prefix:
            masked = device_id
        else:
            masked = device_id[:keep_prefix] + '*' * (len(device_id) - keep_prefix)
        
        hashed = cls.hash_with_salt(device_id)
        
        return masked, hashed
    
    @classmethod
    def mask_user_agent(cls, user_agent: str) -> str:
        if not user_agent:
            return ''
        
        patterns_to_remove = [
            (r'Android [\d.]+', 'Android'),
            (r'iPhone OS [\d_]+', 'iPhone'),
            (r'Windows NT [\d.]+', 'Windows'),
            (r'Mac OS X [\d_]+', 'MacOS'),
            (r'Chrome/[\d.]+', 'Chrome'),
            (r'Firefox/[\d.]+', 'Firefox'),
            (r'Safari/[\d.]+', 'Safari'),
            (r'Edg/[\d.]+', 'Edge'),
        ]
        
        result = user_agent
        for pattern, replacement in patterns_to_remove:
            result = re.sub(pattern, replacement, result)
        
        return result[:200] if len(result) > 200 else result
    
    @classmethod
    def protect_sensitive_data(
        cls,
        data: Dict[str, Any],
        masking_level: DataMaskingLevel = DataMaskingLevel.PARTIAL
    ) -> Dict[str, Any]:
        if masking_level == DataMaskingLevel.NONE:
            return data.copy()
        
        protected = data.copy()
        
        ip_address = protected.get('ip_address')
        if ip_address:
            if masking_level == DataMaskingLevel.FULL_HASH:
                protected['ip_address_hash'] = cls.hash_with_salt(ip_address)
                protected['ip_address'] = None
            elif masking_level == DataMaskingLevel.PARTIAL:
                masked, hashed = cls.mask_ip_address(ip_address)
                protected['ip_address'] = masked
                protected['ip_address_hash'] = hashed
            elif masking_level == DataMaskingLevel.REMOVE:
                protected['ip_address'] = None
                protected.pop('ip_address', None)
        
        device_id = protected.get('device_id')
        if device_id:
            if masking_level == DataMaskingLevel.FULL_HASH:
                protected['device_id_hash'] = cls.hash_with_salt(device_id)
                protected['device_id'] = None
            elif masking_level == DataMaskingLevel.PARTIAL:
                masked, hashed = cls.mask_device_id(device_id)
                protected['device_id'] = masked
                protected['device_id_hash'] = hashed
            elif masking_level == DataMaskingLevel.REMOVE:
                protected.pop('device_id', None)
        
        user_agent = protected.get('user_agent')
        if user_agent:
            if masking_level == DataMaskingLevel.REMOVE:
                protected.pop('user_agent', None)
            else:
                protected['user_agent'] = cls.mask_user_agent(user_agent)
        
        return protected
    
    @classmethod
    def sanitize_for_logging(cls, data: Dict[str, Any]) -> Dict[str, Any]:
        return cls.protect_sensitive_data(data, DataMaskingLevel.PARTIAL)
    
    @classmethod
    def sanitize_for_storage(cls, data: Dict[str, Any]) -> Dict[str, Any]:
        return cls.protect_sensitive_data(data, DataMaskingLevel.FULL_HASH)


feature_engine = FeatureEngine()
privacy_protector = PrivacyProtector()
