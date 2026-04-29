import random
import string
import hashlib
import hmac
import base64
from datetime import datetime, timedelta
from functools import wraps
from flask import request, jsonify, current_app, g
from flask_login import current_user
from itsdangerous import URLSafeTimedSerializer, SignatureExpired, BadSignature

class SecurityUtils:
    
    @staticmethod
    def generate_verification_code(length=6):
        return ''.join(random.choices(string.digits, k=length))
    
    @staticmethod
    def generate_token(length=32):
        return ''.join(random.choices(string.ascii_letters + string.digits, k=length))
    
    @staticmethod
    def generate_transaction_reference():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        random_suffix = ''.join(random.choices(string.ascii_uppercase + string.digits, k=8))
        return f'REF{timestamp}{random_suffix}'
    
    @staticmethod
    def hash_data(data):
        if isinstance(data, str):
            data = data.encode('utf-8')
        return hashlib.sha256(data).hexdigest()
    
    @staticmethod
    def generate_hmac(data, secret_key=None):
        if secret_key is None:
            secret_key = current_app.config.get('SECRET_KEY', 'default_secret')
        if isinstance(data, str):
            data = data.encode('utf-8')
        if isinstance(secret_key, str):
            secret_key = secret_key.encode('utf-8')
        return hmac.new(secret_key, data, hashlib.sha256).hexdigest()
    
    @staticmethod
    def verify_hmac(data, received_hmac, secret_key=None):
        expected_hmac = SecurityUtils.generate_hmac(data, secret_key)
        return hmac.compare_digest(expected_hmac, received_hmac)
    
    @staticmethod
    def generate_signed_token(data, expires_in=3600):
        serializer = URLSafeTimedSerializer(current_app.config['SECRET_KEY'])
        return serializer.dumps(data)
    
    @staticmethod
    def verify_signed_token(token, max_age=3600):
        serializer = URLSafeTimedSerializer(current_app.config['SECRET_KEY'])
        try:
            data = serializer.loads(token, max_age=max_age)
            return True, data
        except SignatureExpired:
            return False, '令牌已过期'
        except BadSignature:
            return False, '无效的令牌'
        except Exception as e:
            return False, str(e)
    
    @staticmethod
    def mask_sensitive_info(info, info_type='account'):
        if not info:
            return info
        
        if info_type == 'account':
            if len(info) >= 10:
                return f'{info[:4]}{"*" * (len(info) - 8)}{info[-4:]}'
            return info
        
        elif info_type == 'phone':
            if len(info) >= 11:
                return f'{info[:3]}{"*" * 4}{info[-4:]}'
            return info
        
        elif info_type == 'email':
            try:
                local, domain = info.split('@')
                if len(local) > 2:
                    return f'{local[:2]}{"*" * (len(local) - 2)}@{domain}'
                return f'{"*" * len(local)}@{domain}'
            except:
                return info
        
        elif info_type == 'id_card':
            if len(info) >= 18:
                return f'{info[:6]}{"*" * 8}{info[-4:]}'
            return info
        
        return info
    
    @staticmethod
    def validate_ip_address(ip):
        import ipaddress
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False
    
    @staticmethod
    def get_client_ip():
        if request.headers.getlist('X-Forwarded-For'):
            ip = request.headers.getlist('X-Forwarded-For')[0].split(',')[0].strip()
        elif request.headers.get('X-Real-IP'):
            ip = request.headers.get('X-Real-IP')
        else:
            ip = request.remote_addr
        return ip if SecurityUtils.validate_ip_address(ip) else '127.0.0.1'
    
    @staticmethod
    def add_security_headers(response):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['X-XSS-Protection'] = '1; mode=block'
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        response.headers['Content-Security-Policy'] = "default-src 'self'; script-src 'self';"
        response.headers['Referrer-Policy'] = 'strict-origin-when-cross-origin'
        return response
    
    @staticmethod
    def is_suspicious_activity(user_id, amount, ip_address):
        from app.models import SecurityLog, Transaction
        from app import db
        
        risk_score = 0
        
        recent_transactions = Transaction.query.filter_by(
            from_account_id=user_id
        ).order_by(Transaction.created_at.desc()).limit(10).all()
        
        if len(recent_transactions) >= 5:
            avg_amount = sum(t.amount for t in recent_transactions) / len(recent_transactions)
            if amount > avg_amount * 3:
                risk_score += 30
        
        last_ip = SecurityLog.query.filter_by(
            user_id=user_id
        ).order_by(SecurityLog.created_at.desc()).first()
        
        if last_ip and last_ip.ip_address != ip_address:
            risk_score += 20
        
        hour = datetime.utcnow().hour
        if hour < 6 or hour >= 22:
            risk_score += 15
        
        if amount > 50000:
            risk_score += 25
        elif amount > 10000:
            risk_score += 10
        
        return risk_score


class RiskEngine:
    
    def __init__(self):
        self.risk_factors = []
    
    def register_risk_factor(self, factor):
        self.risk_factors.append(factor)
    
    def evaluate_transaction_risk(self, transaction_data):
        total_score = 0
        risk_details = []
        
        for factor in self.risk_factors:
            score, detail = factor.evaluate(transaction_data)
            total_score += score
            if detail:
                risk_details.append(detail)
        
        risk_level = 'low'
        if total_score >= 70:
            risk_level = 'critical'
        elif total_score >= 50:
            risk_level = 'high'
        elif total_score >= 30:
            risk_level = 'medium'
        
        return {
            'risk_score': total_score,
            'risk_level': risk_level,
            'risk_details': risk_details,
            'needs_verification': total_score >= 30,
            'needs_approval': total_score >= 50,
            'should_block': total_score >= 70
        }


class AmountFactor:
    @staticmethod
    def evaluate(data):
        score = 0
        detail = None
        amount = data.get('amount', 0)
        
        if amount > 100000:
            score = 40
            detail = f'大额转账: {amount}元'
        elif amount > 50000:
            score = 25
            detail = f'中大额转账: {amount}元'
        elif amount > 10000:
            score = 10
            detail = f'中等金额转账: {amount}元'
        
        return score, detail


class FrequencyFactor:
    @staticmethod
    def evaluate(data):
        from app.models import Transaction
        from app import db
        from datetime import datetime, timedelta
        
        score = 0
        detail = None
        
        account_id = data.get('from_account_id')
        if not account_id:
            return score, detail
        
        one_hour_ago = datetime.utcnow() - timedelta(hours=1)
        recent_transactions = Transaction.query.filter(
            Transaction.from_account_id == account_id,
            Transaction.created_at >= one_hour_ago,
            Transaction.transaction_status.in_(['pending', 'completed', 'processing'])
        ).count()
        
        if recent_transactions >= 10:
            score = 35
            detail = f'高频交易: 1小时内{recent_transactions}笔'
        elif recent_transactions >= 5:
            score = 20
            detail = f'较频繁交易: 1小时内{recent_transactions}笔'
        
        return score, detail


class NewPayeeFactor:
    @staticmethod
    def evaluate(data):
        from app.models import Transaction
        from app import db
        
        score = 0
        detail = None
        
        from_account_id = data.get('from_account_id')
        to_account_number = data.get('to_account_number')
        
        if not from_account_id or not to_account_number:
            return score, detail
        
        history = Transaction.query.filter_by(
            from_account_id=from_account_id,
            to_account_number=to_account_number,
            transaction_status='completed'
        ).first()
        
        if not history:
            score = 15
            detail = f'首次转账给新收款人: {to_account_number}'
        
        return score, detail


class UnusualTimeFactor:
    @staticmethod
    def evaluate(data):
        score = 0
        detail = None
        
        hour = datetime.utcnow().hour
        
        if hour < 6 or hour >= 23:
            score = 20
            detail = f'非常规交易时间: {hour}点'
        elif hour >= 22:
            score = 10
            detail = f'夜间交易: {hour}点'
        
        return score, detail


class LocationFactor:
    @staticmethod
    def evaluate(data):
        from app.models import SecurityLog
        from app import db
        
        score = 0
        detail = None
        
        user_id = data.get('user_id')
        current_ip = data.get('ip_address')
        
        if not user_id or not current_ip:
            return score, detail
        
        recent_logs = SecurityLog.query.filter_by(
            user_id=user_id,
            event_type='login'
        ).order_by(SecurityLog.created_at.desc()).limit(5).all()
        
        if recent_logs:
            known_ips = set(log.ip_address for log in recent_logs if log.ip_address)
            if current_ip not in known_ips:
                score = 25
                detail = f'新IP地址登录: {current_ip}'
        
        return score, detail


class DeviceFactor:
    @staticmethod
    def evaluate(data):
        from app.models import SecurityLog
        from app import db
        import hashlib
        
        score = 0
        detail = None
        
        user_id = data.get('user_id')
        user_agent = data.get('user_agent')
        ip_address = data.get('ip_address')
        
        if not user_id or not user_agent:
            return score, detail
        
        device_fingerprint = hashlib.sha256(
            f'{user_agent}{ip_address}'.encode()
        ).hexdigest()
        
        recent_logs = SecurityLog.query.filter_by(
            user_id=user_id
        ).order_by(SecurityLog.created_at.desc()).limit(10).all()
        
        known_devices = set(log.device_id for log in recent_logs if log.device_id)
        
        if known_devices and device_fingerprint not in known_devices:
            score = 15
            detail = '新设备登录'
        
        return score, detail


def init_risk_engine():
    engine = RiskEngine()
    engine.register_risk_factor(AmountFactor())
    engine.register_risk_factor(FrequencyFactor())
    engine.register_risk_factor(NewPayeeFactor())
    engine.register_risk_factor(UnusualTimeFactor())
    engine.register_risk_factor(LocationFactor())
    engine.register_risk_factor(DeviceFactor())
    return engine


risk_engine = init_risk_engine()


def role_required(role):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated:
                return jsonify({'error': '请先登录'}), 401
            if not current_user.has_role(role):
                return jsonify({'error': '权限不足'}), 403
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def login_required_api(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated:
            return jsonify({'error': '请先登录', 'code': 'UNAUTHORIZED'}), 401
        if not current_user.is_active:
            return jsonify({'error': '账户已被禁用', 'code': 'ACCOUNT_DISABLED'}), 403
        if current_user.is_locked:
            return jsonify({'error': '账户已被锁定', 'code': 'ACCOUNT_LOCKED'}), 403
        return f(*args, **kwargs)
    return decorated_function
