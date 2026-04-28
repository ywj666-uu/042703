import random
import string
import hashlib
import hmac
import json
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Tuple
from decimal import Decimal
from flask import current_app

try:
    import pyotp
    HAS_PYOTP = True
except ImportError:
    HAS_PYOTP = False

from app import db
from app.models import (
    User,
    MfaVerification
)
from app.utils.logger import SecurityLogger


class MfaService:
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._initialized = True
        self.code_length = 6
        self.code_expiry_minutes = 5
        self.max_attempts = 3
        
        self._method_requires_approval = {
            'sms': False,
            'email': False,
            'totp': False,
            'biometric': True,
            'hardware_key': True
        }
    
    def _get_config(self, key: str, default=None):
        if not current_app:
            return default
        return current_app.config.get(key, default)
    
    def generate_verification(
        self,
        user_id: int,
        purpose: str,
        method: str = 'sms',
        transaction_id: str = None,
        context: Dict[str, Any] = None,
        ip_address: str = None,
        user_agent: str = None
    ) -> Dict[str, Any]:
        if not self._get_config('MFA_ENABLED', True):
            return {
                'success': True,
                'enabled': False,
                'message': 'MFA is disabled'
            }
        
        method = self._validate_method(method)
        
        existing_pending = MfaVerification.query.filter(
            MfaVerification.user_id == user_id,
            MfaVerification.purpose == purpose,
            MfaVerification.status == MfaVerification.STATUS_PENDING,
            MfaVerification.expires_at > datetime.utcnow()
        ).first()
        
        if existing_pending:
            existing_pending.status = MfaVerification.STATUS_EXPIRED
            db.session.flush()
        
        code = self._generate_code(method)
        
        verification = MfaVerification(
            verification_id=MfaVerification.generate_verification_id(),
            user_id=user_id,
            method=method,
            purpose=purpose,
            code=self._hash_code(code) if method in ['sms', 'email'] else code,
            challenge=self._generate_challenge(method) if method in ['biometric', 'hardware_key'] else None,
            status=MfaVerification.STATUS_PENDING,
            attempts=0,
            max_attempts=self._get_config('MFA_MAX_ATTEMPTS', 3),
            expires_at=datetime.utcnow() + timedelta(
                minutes=self._get_config('MFA_VERIFICATION_TIMEOUT', 300) // 60
            ),
            transaction_id=transaction_id,
            context_data=json.dumps(context) if context else None,
            ip_address=ip_address,
            user_agent=user_agent
        )
        
        db.session.add(verification)
        db.session.commit()
        
        user = User.query.get(user_id)
        if user:
            sent = self._send_code(user, code, method, purpose)
        else:
            sent = False
        
        return {
            'success': True,
            'enabled': True,
            'verification_id': verification.verification_id,
            'method': method,
            'purpose': purpose,
            'expires_at': verification.expires_at.isoformat(),
            'code_sent': sent,
            'requires_approval': self._method_requires_approval.get(method, False),
            'message': f'验证码已通过{self._get_method_name(method)}发送'
        }
    
    def verify(
        self,
        user_id: int,
        verification_id: str,
        code: str,
        method: str = None
    ) -> Tuple[bool, str, Optional[MfaVerification]]:
        verification = MfaVerification.query.filter_by(
            verification_id=verification_id,
            user_id=user_id
        ).first()
        
        if not verification:
            return False, '验证记录不存在', None
        
        if verification.status == MfaVerification.STATUS_VERIFIED:
            return False, '验证码已使用', verification
        
        if verification.is_locked():
            return False, '验证次数过多，请重新获取验证码', verification
        
        if verification.is_expired():
            verification.status = MfaVerification.STATUS_EXPIRED
            db.session.commit()
            return False, '验证码已过期', verification
        
        is_valid = False
        
        if verification.method == 'totp' and HAS_PYOTP:
            user = User.query.get(user_id)
            if user and user.two_factor_secret:
                totp = pyotp.TOTP(user.two_factor_secret)
                is_valid = totp.verify(code)
        elif verification.method in ['sms', 'email']:
            if verification.code:
                is_valid = hmac.compare_digest(
                    self._hash_code(code),
                    verification.code
                )
        elif verification.method == 'biometric':
            is_valid = self._verify_biometric(verification.challenge, code)
        elif verification.method == 'hardware_key':
            is_valid = self._verify_hardware_key(verification.challenge, code)
        
        verification.attempts += 1
        
        if is_valid:
            verification.status = MfaVerification.STATUS_VERIFIED
            verification.verified_at = datetime.utcnow()
            db.session.commit()
            
            user = User.query.get(user_id)
            if user:
                SecurityLogger.log_two_factor_event(
                    user=user,
                    event_type=f'verification_{verification.method}',
                    success=True
                )
            
            return True, '验证成功', verification
        else:
            if verification.attempts >= verification.max_attempts:
                verification.status = MfaVerification.STATUS_LOCKED
                
                user = User.query.get(user_id)
                if user:
                    SecurityLogger.log_two_factor_event(
                        user=user,
                        event_type='verification_failed_locked',
                        success=False
                    )
            
            db.session.commit()
            
            remaining = verification.max_attempts - verification.attempts
            if remaining > 0:
                return False, f'验证码错误，剩余{remaining}次机会', verification
            else:
                return False, '验证次数过多，请重新获取验证码', verification
    
    def verify_without_verification_id(
        self,
        user_id: int,
        code: str,
        purpose: str,
        method: str = 'sms'
    ) -> Tuple[bool, str, Optional[MfaVerification]]:
        verification = MfaVerification.query.filter(
            MfaVerification.user_id == user_id,
            MfaVerification.purpose == purpose,
            MfaVerification.status == MfaVerification.STATUS_PENDING,
            MfaVerification.expires_at > datetime.utcnow()
        ).order_by(MfaVerification.created_at.desc()).first()
        
        if not verification:
            return False, '没有待验证的验证码', None
        
        return self.verify(user_id, verification.verification_id, code, method)
    
    def _generate_code(self, method: str) -> str:
        if method == 'totp':
            return ''
        
        length = self._get_config('TWO_FACTOR_CODE_LENGTH', self.code_length)
        return ''.join(random.choices(string.digits, k=length))
    
    def _hash_code(self, code: str) -> str:
        if not current_app:
            secret = 'default_secret'
        else:
            secret = current_app.config.get('SECRET_KEY', 'default_secret')
        
        if isinstance(secret, str):
            secret = secret.encode('utf-8')
        
        if isinstance(code, str):
            code = code.encode('utf-8')
        
        return hmac.new(secret, code, hashlib.sha256).hexdigest()
    
    def _generate_challenge(self, method: str) -> str:
        return hashlib.sha256(
            f'{datetime.utcnow().isoformat()}{random.randint(0, 1000000)}'.encode()
        ).hexdigest()
    
    def _verify_biometric(self, challenge: str, response: str) -> bool:
        return hashlib.sha256(challenge.encode()).hexdigest() == response
    
    def _verify_hardware_key(self, challenge: str, response: str) -> bool:
        return hashlib.sha256(challenge.encode()).hexdigest() == response
    
    def _validate_method(self, method: str) -> str:
        valid_methods = ['sms', 'email', 'totp', 'biometric', 'hardware_key']
        
        if method not in valid_methods:
            method = 'sms'
        
        if method == 'sms' and not self._get_config('MFA_SMS_ENABLED', True):
            method = 'totp' if self._get_config('MFA_TOTP_ENABLED', True) else 'email'
        
        if method == 'totp' and not self._get_config('MFA_TOTP_ENABLED', True):
            method = 'sms'
        
        if method == 'biometric' and not self._get_config('MFA_BIOMETRIC_ENABLED', False):
            method = 'sms'
        
        return method
    
    def _get_method_name(self, method: str) -> str:
        method_names = {
            'sms': '短信',
            'email': '邮件',
            'totp': 'TOTP应用',
            'biometric': '生物特征',
            'hardware_key': '硬件密钥'
        }
        return method_names.get(method, '短信')
    
    def _send_code(self, user: User, code: str, method: str, purpose: str) -> bool:
        purpose_text = self._get_purpose_text(purpose)
        
        message = f'【银行转账系统】您的{purpose_text}验证码是: {code}，' \
                  f'{self.code_expiry_minutes}分钟内有效。'
        
        current_app.logger.info(
            f'Sending {method} verification code to user {user.id}: '
            f'code={code}, purpose={purpose}, phone={user.phone_number}, email={user.email}'
        )
        
        SecurityLogger.log_two_factor_event(
            user=user,
            event_type=f'code_sent_{method}',
            success=True
        )
        
        return True
    
    def _get_purpose_text(self, purpose: str) -> str:
        purpose_map = {
            MfaVerification.PURPOSE_LOGIN: '登录验证',
            MfaVerification.PURPOSE_TRANSFER: '转账验证',
            MfaVerification.PURPOSE_PASSWORD_RESET: '密码重置验证',
            MfaVerification.PURPOSE_ACCOUNT_SETUP: '账户设置验证',
            MfaVerification.PURPOSE_PROFILE_UPDATE: '资料更新验证'
        }
        return purpose_map.get(purpose, '验证')
    
    def get_available_methods(self, user: User) -> List[Dict[str, Any]]:
        methods = []
        
        if self._get_config('MFA_SMS_ENABLED', True) and user.phone_number:
            methods.append({
                'method': 'sms',
                'name': '短信验证码',
                'description': f'发送验证码到手机 {self._mask_phone(user.phone_number)}',
                'enabled': True
            })
        
        if self._get_config('MFA_TOTP_ENABLED', True) and user.two_factor_enabled:
            methods.append({
                'method': 'totp',
                'name': 'TOTP应用',
                'description': '使用身份验证器应用生成验证码',
                'enabled': True
            })
        
        if self._get_config('MFA_BIOMETRIC_ENABLED', False):
            methods.append({
                'method': 'biometric',
                'name': '生物特征',
                'description': '使用指纹或面部识别',
                'enabled': True
            })
        
        if not methods:
            methods.append({
                'method': 'sms',
                'name': '短信验证码',
                'description': '发送验证码到手机',
                'enabled': False
            })
        
        return methods
    
    def _mask_phone(self, phone: str) -> str:
        if not phone:
            return ''
        
        if len(phone) >= 11:
            return f'{phone[:3]}****{phone[-4:]}'
        
        return phone
    
    def setup_totp(self, user: User, issuer_name: str = '银行转账系统') -> Dict[str, Any]:
        if not HAS_PYOTP:
            return {
                'success': False,
                'error': 'TOTP库未安装，请安装pyotp'
            }
        
        secret = pyotp.random_base32()
        user.two_factor_secret = secret
        user.two_factor_enabled = False
        db.session.commit()
        
        totp = pyotp.TOTP(secret)
        provisioning_uri = totp.provisioning_uri(
            name=user.username or user.email,
            issuer_name=issuer_name
        )
        
        return {
            'success': True,
            'secret': secret,
            'provisioning_uri': provisioning_uri,
            'qr_code_uri': f'otpauth://totp/{issuer_name}:{user.username}?secret={secret}&issuer={issuer_name}'
        }
    
    def verify_totp_setup(self, user: User, code: str) -> bool:
        if not HAS_PYOTP or not user.two_factor_secret:
            return False
        
        totp = pyotp.TOTP(user.two_factor_secret)
        
        if totp.verify(code):
            user.two_factor_enabled = True
            db.session.commit()
            
            SecurityLogger.log_two_factor_event(
                user=user,
                event_type='totp_setup_complete',
                success=True
            )
            
            return True
        
        return False
    
    def disable_totp(self, user: User) -> bool:
        user.two_factor_secret = None
        user.two_factor_enabled = False
        db.session.commit()
        
        SecurityLogger.log_two_factor_event(
            user=user,
            event_type='totp_disabled',
            success=True
        )
        
        return True
    
    def requires_mfa_for_transaction(
        self,
        user: User,
        amount: Decimal,
        is_interbank: bool,
        is_cross_border: bool,
        risk_score: int = 0
    ) -> bool:
        if not self._get_config('MFA_ENABLED', True):
            return False
        
        if self._get_config('MFA_HIGH_RISK_ALWAYS_REQUIRED', True) and risk_score >= 30:
            return True
        
        if self._get_config('MFA_INTERBANK_ALWAYS_REQUIRED', True) and is_interbank:
            return True
        
        if is_cross_border:
            return True
        
        high_amount_threshold = self._get_config('RISK_HIGH_AMOUNT_THRESHOLD', Decimal('50000'))
        if amount > high_amount_threshold:
            return True
        
        if user.two_factor_enabled:
            high_risk_threshold = self._get_config('RISK_VERIFICATION_THRESHOLD', 30)
            if risk_score >= high_risk_threshold:
                return True
        
        return False
    
    def get_user_mfa_status(self, user: User) -> Dict[str, Any]:
        return {
            'mfa_enabled': self._get_config('MFA_ENABLED', True),
            'user_mfa_enabled': user.two_factor_enabled,
            'sms_enabled': self._get_config('MFA_SMS_ENABLED', True) and bool(user.phone_number),
            'totp_enabled': self._get_config('MFA_TOTP_ENABLED', True) and user.two_factor_enabled,
            'biometric_enabled': self._get_config('MFA_BIOMETRIC_ENABLED', False),
            'available_methods': self.get_available_methods(user)
        }
    
    def cleanup_expired_verifications(self, days: int = 7) -> int:
        cutoff = datetime.utcnow() - timedelta(days=days)
        
        expired = MfaVerification.query.filter(
            MfaVerification.created_at < cutoff
        ).delete()
        
        db.session.commit()
        
        current_app.logger.info(f'Cleaned up {expired} expired MFA verifications')
        
        return expired


mfa_service = MfaService()


class TransferMfaHelper:
    @staticmethod
    def initiate_transfer_mfa(
        user_id: int,
        transaction_id: str,
        amount: Decimal,
        is_interbank: bool,
        is_cross_border: bool,
        risk_score: int,
        method: str = 'sms',
        ip_address: str = None,
        user_agent: str = None
    ) -> Dict[str, Any]:
        user = User.query.get(user_id)
        if not user:
            return {
                'success': False,
                'error': '用户不存在'
            }
        
        if not mfa_service.requires_mfa_for_transaction(
            user, amount, is_interbank, is_cross_border, risk_score
        ):
            return {
                'success': True,
                'mfa_required': False,
                'message': '无需双重验证'
            }
        
        context = {
            'transaction_id': transaction_id,
            'amount': str(amount),
            'is_interbank': is_interbank,
            'is_cross_border': is_cross_border,
            'risk_score': risk_score
        }
        
        result = mfa_service.generate_verification(
            user_id=user_id,
            purpose=MfaVerification.PURPOSE_TRANSFER,
            method=method,
            transaction_id=transaction_id,
            context=context,
            ip_address=ip_address,
            user_agent=user_agent
        )
        
        result['mfa_required'] = True
        
        return result
    
    @staticmethod
    def verify_transfer_mfa(
        user_id: int,
        transaction_id: str,
        verification_id: str,
        code: str
    ) -> Tuple[bool, str]:
        success, message, verification = mfa_service.verify(
            user_id=user_id,
            verification_id=verification_id,
            code=code
        )
        
        if success and verification:
            if verification.transaction_id == transaction_id:
                return True, '验证成功'
            else:
                return False, '验证与交易不匹配'
        
        return success, message
    
    @staticmethod
    def verify_transfer_mfa_without_id(
        user_id: int,
        transaction_id: str,
        code: str
    ) -> Tuple[bool, str]:
        success, message, verification = mfa_service.verify_without_verification_id(
            user_id=user_id,
            code=code,
            purpose=MfaVerification.PURPOSE_TRANSFER
        )
        
        if success and verification:
            if verification.transaction_id == transaction_id:
                return True, '验证成功'
            else:
                return False, '验证与交易不匹配'
        
        return success, message


transfer_mfa_helper = TransferMfaHelper()
