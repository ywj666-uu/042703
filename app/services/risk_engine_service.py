import json
import hashlib
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Optional, Any, Tuple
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


class RiskModel:
    def __init__(self):
        self.model = None
        self.scaler = None
        self.is_trained = False
        self.threshold = 0.7
        self.model_version = '1.0.0'
        self.model_name = 'ensemble_risk_model'
    
    def predict(self, features: List[float]) -> Tuple[float, str]:
        if not self.is_trained or not HAS_SKLEARN:
            return self._rule_based_predict(features)
        
        try:
            features_scaled = self.scaler.transform([features])
            risk_score = self.model.predict_proba(features_scaled)[0][1]
            risk_score = risk_score * 100
            
            if risk_score >= 70:
                return risk_score, 'critical'
            elif risk_score >= 50:
                return risk_score, 'high'
            elif risk_score >= 30:
                return risk_score, 'medium'
            else:
                return risk_score, 'low'
                
        except Exception as e:
            current_app.logger.error(f'ML model prediction error: {str(e)}')
            return self._rule_based_predict(features)
    
    def _rule_based_predict(self, features: List[float]) -> Tuple[float, str]:
        if len(features) < 10:
            return 0.0, 'low'
        
        risk_score = 0.0
        
        if features[0] > 100000:
            risk_score += 35
        elif features[0] > 50000:
            risk_score += 20
        elif features[0] > 10000:
            risk_score += 10
        
        if features[1] > 10:
            risk_score += 25
        elif features[1] > 5:
            risk_score += 15
        
        if features[2] == 1:
            risk_score += 15
        
        hour = int(features[3]) if features[3] >= 0 else 0
        if hour < 6 or hour >= 23:
            risk_score += 20
        elif hour >= 22:
            risk_score += 10
        
        if features[4] == 1:
            risk_score += 25
        
        if features[5] == 1:
            risk_score += 20
        
        if features[6] == 1:
            risk_score += 15
        
        if features[7] > 3:
            risk_score += 10
        
        if features[8] > 3:
            risk_score += 15
        
        if features[9] == 1:
            risk_score += 30
        
        risk_score = min(risk_score, 100)
        
        if risk_score >= 70:
            return risk_score, 'critical'
        elif risk_score >= 50:
            return risk_score, 'high'
        elif risk_score >= 30:
            return risk_score, 'medium'
        else:
            return risk_score, 'low'


class AnomalyDetector:
    def __init__(self):
        self.model = None
        self.is_trained = False
        self.contamination = 0.05
    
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
            current_app.logger.error(f'Anomaly detection error: {str(e)}')
            return self._simple_anomaly_detect(features)
    
    def _simple_anomaly_detect(self, features: List[float]) -> Tuple[float, bool]:
        anomaly_score = 0.0
        anomaly_flags = []
        
        if len(features) < 10:
            return 0.0, False
        
        if features[0] > 100000:
            anomaly_score += 30
            anomaly_flags.append('extreme_high_amount')
        
        if features[1] > 15:
            anomaly_score += 25
            anomaly_flags.append('high_frequency')
        
        if features[4] == 1:
            anomaly_score += 20
            anomaly_flags.append('new_location')
        
        if features[5] == 1:
            anomaly_score += 15
            anomaly_flags.append('new_device')
        
        if features[9] == 1:
            anomaly_score += 25
            anomaly_flags.append('cross_border')
        
        is_anomaly = anomaly_score >= 50
        
        return anomaly_score, is_anomaly


class UserBehaviorProfile:
    def __init__(self, user_id: int):
        self.user_id = user_id
        self.avg_transaction_amount = Decimal('0')
        self.std_transaction_amount = Decimal('0')
        self.transaction_frequency_hourly = 0.0
        self.common_locations: List[str] = []
        self.common_devices: List[str] = []
        self.trusted_payees: List[str] = []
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
            locations = set()
            devices = set()
            for log in security_logs[:20]:
                if log.ip_address:
                    locations.add(log.ip_address)
                if log.device_id:
                    devices.add(log.device_id)
            
            self.common_locations = list(locations)[:5]
            self.common_devices = list(devices)[:5]
        
        payees = set()
        for t in transactions[-30:]:
            if t.to_account_number:
                payees.add(t.to_account_number)
        self.trusted_payees = list(payees)[:20]
        
        self.last_updated = datetime.utcnow()
    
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
        if not self.common_locations:
            return False
        return ip_address not in self.common_locations
    
    def is_new_device(self, device_id: str) -> bool:
        if not self.common_devices:
            return False
        return device_id not in self.common_devices
    
    def is_new_payee(self, payee_account: str) -> bool:
        if not self.trusted_payees:
            return False
        return payee_account not in self.trusted_payees
    
    def is_unusual_time(self, hour: int) -> bool:
        if not self.peak_transaction_hours:
            if hour < 6 or hour >= 23:
                return True
            return False
        return hour not in self.peak_transaction_hours and (hour < 6 or hour >= 22)


class AdvancedRiskEngine:
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._initialized = True
        self.risk_model = RiskModel()
        self.anomaly_detector = AnomalyDetector()
        self.user_profiles: Dict[int, UserBehaviorProfile] = {}
        self._load_profiles_threshold = 100
    
    def _get_user_profile(self, user_id: int, force_refresh: bool = False) -> UserBehaviorProfile:
        if user_id in self.user_profiles and not force_refresh:
            profile = self.user_profiles[user_id]
            if profile.last_updated:
                age = datetime.utcnow() - profile.last_updated
                if age < timedelta(hours=1):
                    return profile
        
        profile = UserBehaviorProfile(user_id)
        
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
        
        return profile
    
    def extract_features(self, transaction_data: Dict[str, Any], user_profile: UserBehaviorProfile) -> List[float]:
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
        
        if user_profile.std_transaction_amount > 0 and user_profile.avg_transaction_amount > 0:
            amount = Decimal(str(transaction_data.get('amount', 0)))
            z_score = float((amount - user_profile.avg_transaction_amount) / user_profile.std_transaction_amount)
            features[8] = abs(z_score)
        else:
            features[8] = 0.0
        
        is_cross_border = transaction_data.get('is_cross_border', False)
        features[9] = 1.0 if is_cross_border else 0.0
        
        return features
    
    def evaluate_transaction_risk(self, transaction_data: Dict[str, Any]) -> Dict[str, Any]:
        if not current_app.config.get('RISK_ENGINE_ENABLED', True):
            return {
                'risk_score': 0,
                'risk_level': 'low',
                'risk_details': [],
                'needs_verification': False,
                'needs_approval': False,
                'should_block': False
            }
        
        user_id = transaction_data.get('user_id')
        profile = self._get_user_profile(user_id) if user_id else UserBehaviorProfile(0)
        
        hour = transaction_data.get('hour', datetime.utcnow().hour)
        ip_address = transaction_data.get('ip_address', '')
        user_agent = transaction_data.get('user_agent', '')
        device_id = transaction_data.get('device_id', '')
        if not device_id and user_agent:
            device_id = hashlib.sha256(user_agent.encode()).hexdigest()[:16]
        
        payee_account = transaction_data.get('to_account_number', '')
        
        enhanced_data = {
            **transaction_data,
            'is_new_location': profile.is_new_location(ip_address) if user_id else False,
            'is_new_device': profile.is_new_device(device_id) if user_id else False,
            'is_unusual_time': profile.is_unusual_time(hour) if user_id else (hour < 6 or hour >= 23),
            'is_new_payee': profile.is_new_payee(payee_account) if user_id else self._check_new_payee(transaction_data),
            'frequency_last_hour': self._get_transaction_frequency(transaction_data),
            'days_since_last_transfer': self._get_days_since_last_transfer(transaction_data),
            'is_cross_border': transaction_data.get('is_cross_border', False)
        }
        
        features = self.extract_features(enhanced_data, profile)
        
        risk_score, risk_level = self.risk_model.predict(features)
        anomaly_score, is_anomaly = self.anomaly_detector.detect(features)
        
        if is_anomaly:
            risk_score = min(risk_score + anomaly_score, 100)
            if risk_score >= 70:
                risk_level = 'critical'
            elif risk_score >= 50:
                risk_level = 'high'
            elif risk_score >= 30:
                risk_level = 'medium'
        
        risk_details = self._generate_risk_details(enhanced_data, profile, is_anomaly)
        
        block_threshold = current_app.config.get('RISK_BLOCK_THRESHOLD', 70)
        verify_threshold = current_app.config.get('RISK_VERIFICATION_THRESHOLD', 30)
        
        result = {
            'risk_score': int(risk_score),
            'risk_level': risk_level,
            'risk_details': risk_details,
            'anomaly_score': anomaly_score,
            'is_anomaly': is_anomaly,
            'model_version': self.risk_model.model_version,
            'model_name': self.risk_model.model_name,
            'needs_verification': risk_score >= verify_threshold,
            'needs_approval': risk_score >= 50,
            'should_block': risk_score >= block_threshold,
            'evaluated_at': datetime.utcnow().isoformat()
        }
        
        self._log_risk_event(transaction_data, result)
        
        return result
    
    def _check_new_payee(self, transaction_data: Dict[str, Any]) -> bool:
        from_account_id = transaction_data.get('from_account_id')
        to_account_number = transaction_data.get('to_account_number')
        
        if not from_account_id or not to_account_number:
            return False
        
        history = Transaction.query.filter(
            Transaction.from_account_id == from_account_id,
            Transaction.to_account_number == to_account_number,
            Transaction.transaction_status == 'completed'
        ).first()
        
        return history is None
    
    def _get_transaction_frequency(self, transaction_data: Dict[str, Any]) -> int:
        from_account_id = transaction_data.get('from_account_id')
        if not from_account_id:
            return 0
        
        one_hour_ago = datetime.utcnow() - timedelta(hours=1)
        
        return Transaction.query.filter(
            Transaction.from_account_id == from_account_id,
            Transaction.created_at >= one_hour_ago,
            Transaction.transaction_status.in_(['pending', 'completed', 'processing'])
        ).count()
    
    def _get_days_since_last_transfer(self, transaction_data: Dict[str, Any]) -> float:
        from_account_id = transaction_data.get('from_account_id')
        if not from_account_id:
            return 0
        
        last_transfer = Transaction.query.filter(
            Transaction.from_account_id == from_account_id,
            Transaction.to_account_number == transaction_data.get('to_account_number'),
            Transaction.transaction_status == 'completed'
        ).order_by(Transaction.created_at.desc()).first()
        
        if not last_transfer:
            return 999
        
        days = (datetime.utcnow() - last_transfer.created_at).total_seconds() / 86400
        return round(days, 2)
    
    def _generate_risk_details(
        self, 
        transaction_data: Dict[str, Any], 
        profile: UserBehaviorProfile,
        is_anomaly: bool
    ) -> List[Dict[str, Any]]:
        details = []
        
        amount = Decimal(str(transaction_data.get('amount', 0)))
        high_amount_threshold = current_app.config.get('RISK_HIGH_AMOUNT_THRESHOLD', Decimal('50000'))
        critical_amount_threshold = current_app.config.get('RISK_CRITICAL_AMOUNT_THRESHOLD', Decimal('200000'))
        
        if amount > critical_amount_threshold:
            details.append({
                'type': 'critical_amount',
                'severity': 'critical',
                'message': f'极高金额转账: {amount}元',
                'score': 35
            })
        elif amount > high_amount_threshold:
            details.append({
                'type': 'high_amount',
                'severity': 'high',
                'message': f'大额转账: {amount}元',
                'score': 20
            })
        
        if transaction_data.get('is_new_location'):
            details.append({
                'type': 'new_location',
                'severity': 'high',
                'message': f'新IP地址登录: {transaction_data.get("ip_address")}',
                'score': 25
            })
        
        if transaction_data.get('is_new_device'):
            details.append({
                'type': 'new_device',
                'severity': 'medium',
                'message': '新设备访问',
                'score': 15
            })
        
        if transaction_data.get('is_unusual_time'):
            hour = transaction_data.get('hour', datetime.utcnow().hour)
            details.append({
                'type': 'unusual_time',
                'severity': 'medium',
                'message': f'非常规交易时间: {hour}点',
                'score': 15
            })
        
        if transaction_data.get('is_new_payee'):
            details.append({
                'type': 'new_payee',
                'severity': 'medium',
                'message': f'首次转账给新收款人: {transaction_data.get("to_account_number")}',
                'score': 15
            })
        
        frequency = transaction_data.get('frequency_last_hour', 0)
        if frequency >= 10:
            details.append({
                'type': 'high_frequency',
                'severity': 'high',
                'message': f'高频交易: 1小时内{frequency}笔',
                'score': 25
            })
        elif frequency >= 5:
            details.append({
                'type': 'moderate_frequency',
                'severity': 'medium',
                'message': f'较为频繁交易: 1小时内{frequency}笔',
                'score': 15
            })
        
        if transaction_data.get('is_cross_border'):
            details.append({
                'type': 'cross_border',
                'severity': 'high',
                'message': '跨境交易',
                'score': 30
            })
        
        if is_anomaly:
            details.append({
                'type': 'anomaly',
                'severity': 'high',
                'message': '检测到异常行为模式',
                'score': 25
            })
        
        return details
    
    def _log_risk_event(self, transaction_data: Dict[str, Any], result: Dict[str, Any]) -> None:
        try:
            if result['risk_score'] >= 30:
                event = RiskEvent(
                    risk_event_id=RiskEvent.generate_risk_event_id(),
                    user_id=transaction_data.get('user_id'),
                    account_id=transaction_data.get('from_account_id'),
                    transaction_id=transaction_data.get('transaction_id'),
                    event_type=self._determine_event_type(result),
                    severity=result['risk_level'],
                    risk_score=result['risk_score'],
                    status=RiskEvent.STATUS_PENDING,
                    detection_method='ml_model' if HAS_SKLEARN else 'rule_based',
                    model_name=result.get('model_name'),
                    model_version=result.get('model_version'),
                    anomaly_score=result.get('anomaly_score'),
                    event_details=json.dumps(result['risk_details'], ensure_ascii=False, default=str),
                    ip_address=transaction_data.get('ip_address'),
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
            current_app.logger.error(f'Failed to log risk event: {str(e)}')
            db.session.rollback()
    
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
        
        current_app.logger.info(
            f'Risk event {event_id} reviewed by {reviewer}: action={action}'
        )
        
        return True
    
    def get_pending_events(self, user_id: int = None, limit: int = 50) -> List[RiskEvent]:
        query = RiskEvent.query.filter_by(status=RiskEvent.STATUS_PENDING)
        
        if user_id:
            query = query.filter_by(user_id=user_id)
        
        return query.order_by(RiskEvent.created_at.desc()).limit(limit).all()
    
    def get_user_risk_summary(self, user_id: int) -> Dict[str, Any]:
        profile = self._get_user_profile(user_id)
        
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


advanced_risk_engine = AdvancedRiskEngine()
