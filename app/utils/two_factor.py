import random
import string
from datetime import datetime, timedelta
from flask import current_app
from app import db
from app.models import TwoFactorCode, User
from app.utils.logger import SecurityLogger

class TwoFactorAuthService:
    
    CODE_LENGTH = 6
    CODE_EXPIRY_MINUTES = 5
    MAX_ATTEMPTS = 3
    
    PURPOSES = {
        'login': '登录验证',
        'transfer': '转账验证',
        'password_reset': '密码重置',
        'account_verification': '账户验证',
        'change_email': '修改邮箱',
        'change_phone': '修改手机号'
    }
    
    @classmethod
    def generate_code(cls, user_id, purpose):
        code = ''.join(random.choices(string.digits, k=cls.CODE_LENGTH))
        
        old_codes = TwoFactorCode.query.filter_by(
            user_id=user_id,
            purpose=purpose,
            is_used=False
        ).all()
        for old_code in old_codes:
            old_code.is_used = True
        
        new_code = TwoFactorCode(
            user_id=user_id,
            code=code,
            purpose=purpose,
            expires_at=datetime.utcnow() + timedelta(minutes=cls.CODE_EXPIRY_MINUTES)
        )
        db.session.add(new_code)
        db.session.commit()
        
        user = User.query.get(user_id)
        if user:
            cls._send_code(user, code, purpose)
        
        return code, new_code.expires_at
    
    @staticmethod
    def _send_code(user, code, purpose):
        purpose_text = TwoFactorAuthService.PURPOSES.get(purpose, '验证')
        
        message = f'【银行转账系统】您的{purpose_text}验证码是: {code}，' \
                  f'{TwoFactorAuthService.CODE_EXPIRY_MINUTES}分钟内有效。'
        
        current_app.logger.info(
            f'发送验证码 - 用户: {user.username}, '
            f'手机号: {user.phone_number}, '
            f'验证码: {code}, '
            f'用途: {purpose}'
        )
        
        return True
    
    @classmethod
    def verify_code(cls, user_id, code, purpose):
        if not code or len(code) != cls.CODE_LENGTH or not code.isdigit():
            return False, '验证码格式不正确'
        
        code_record = TwoFactorCode.query.filter_by(
            user_id=user_id,
            purpose=purpose,
            is_used=False
        ).order_by(TwoFactorCode.created_at.desc()).first()
        
        if not code_record:
            return False, '验证码不存在或已过期'
        
        if not code_record.is_valid(code):
            code_record.attempts += 1
            db.session.commit()
            
            if code_record.attempts >= cls.MAX_ATTEMPTS:
                code_record.is_used = True
                db.session.commit()
                
                user = User.query.get(user_id)
                SecurityLogger.log_two_factor_event(
                    user=user,
                    event_type='verification_failed_locked',
                    success=False
                )
                return False, '验证次数过多，请重新获取验证码'
            
            remaining_attempts = cls.MAX_ATTEMPTS - code_record.attempts
            return False, f'验证码错误，剩余{remaining_attempts}次机会'
        
        code_record.is_used = True
        db.session.commit()
        
        user = User.query.get(user_id)
        if user:
            SecurityLogger.log_two_factor_event(
                user=user,
                event_type='verification',
                success=True
            )
        
        return True, '验证成功'
    
    @classmethod
    def enable_two_factor(cls, user):
        import pyotp
        
        secret = pyotp.random_base32()
        user.two_factor_secret = secret
        user.two_factor_enabled = True
        db.session.commit()
        
        SecurityLogger.log_two_factor_event(
            user=user,
            event_type='enabled',
            success=True
        )
        
        return secret
    
    @classmethod
    def disable_two_factor(cls, user):
        user.two_factor_secret = None
        user.two_factor_enabled = False
        db.session.commit()
        
        SecurityLogger.log_two_factor_event(
            user=user,
            event_type='disabled',
            success=True
        )
        
        return True
    
    @classmethod
    def get_totp_uri(cls, user, issuer_name='银行转账系统'):
        import pyotp
        
        if not user.two_factor_secret:
            return None
        
        totp = pyotp.TOTP(user.two_factor_secret)
        return totp.provisioning_uri(
            name=user.username,
            issuer_name=issuer_name
        )
    
    @classmethod
    def verify_totp(cls, user, token):
        import pyotp
        
        if not user.two_factor_secret or not user.two_factor_enabled:
            return False, '双重验证未启用'
        
        totp = pyotp.TOTP(user.two_factor_secret)
        
        if totp.verify(token):
            SecurityLogger.log_two_factor_event(
                user=user,
                event_type='totp_verification',
                success=True
            )
            return True, '验证成功'
        
        SecurityLogger.log_two_factor_event(
            user=user,
            event_type='totp_verification_failed',
            success=False
        )
        return False, '验证码错误'


class TransferSecurityService:
    
    @staticmethod
    def requires_two_factor(transaction_data, risk_evaluation):
        if risk_evaluation.get('needs_verification'):
            return True
        
        amount = transaction_data.get('amount', 0)
        if amount > 50000:
            return True
        
        if transaction_data.get('is_interbank'):
            return True
        
        return False
    
    @staticmethod
    def check_transaction_limits(account, amount, daily_limit):
        if amount > account.single_transfer_limit:
            return False, f'单笔转账限额为{account.single_transfer_limit}元'
        
        today = datetime.utcnow().date()
        if account.last_transfer_date != today:
            account.today_transferred = 0
        
        if account.today_transferred + amount > account.daily_transfer_limit:
            remaining = account.daily_transfer_limit - account.today_transferred
            return False, f'今日转账限额剩余{remaining}元'
        
        return True, None
    
    @staticmethod
    def verify_transaction_signature(transaction_data, signature):
        from app.utils.security import SecurityUtils
        
        data_str = '|'.join([
            str(transaction_data.get('from_account_id', '')),
            str(transaction_data.get('to_account_number', '')),
            str(transaction_data.get('amount', 0)),
            str(transaction_data.get('timestamp', ''))
        ])
        
        return SecurityUtils.verify_hmac(data_str, signature)
