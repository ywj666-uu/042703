from datetime import datetime, timedelta
from decimal import Decimal
from flask import current_app
from werkzeug.security import generate_password_hash, check_password_hash
from app import db
from app.models import User, Account
from app.utils.security import SecurityUtils
from app.utils.logger import AuditLogger, SecurityLogger
from app.utils.two_factor import TwoFactorAuthService

class UserService:
    
    @staticmethod
    def register(username, email, password, full_name, phone_number, 
                 id_card_number=None):
        if User.query.filter_by(username=username).first():
            return {'success': False, 'error': '用户名已存在'}
        
        if User.query.filter_by(email=email).first():
            return {'success': False, 'error': '邮箱已被注册'}
        
        if User.query.filter_by(phone_number=phone_number).first():
            return {'success': False, 'error': '手机号已被注册'}
        
        if id_card_number and User.query.filter_by(id_card_number=id_card_number).first():
            return {'success': False, 'error': '身份证号已被注册'}
        
        user = User(
            username=username,
            email=email,
            full_name=full_name,
            phone_number=phone_number,
            id_card_number=id_card_number,
            role='user',
            is_active=True
        )
        user.set_password(password)
        
        db.session.add(user)
        db.session.flush()
        
        account = UserService._create_default_account(user)
        db.session.add(account)
        
        db.session.commit()
        
        current_app.logger.info(f'用户注册成功: {username}')
        AuditLogger.log('register', 'user', str(user.id), 'success')
        
        return {
            'success': True,
            'user_id': user.id,
            'username': user.username,
            'account_number': account.account_number
        }
    
    @staticmethod
    def _create_default_account(user):
        account_number = UserService._generate_account_number()
        
        while Account.query.filter_by(account_number=account_number).first():
            account_number = UserService._generate_account_number()
        
        account = Account(
            account_number=account_number,
            user_id=user.id,
            account_type='savings',
            currency='CNY',
            balance=Decimal('0.00'),
            available_balance=Decimal('0.00'),
            frozen_balance=Decimal('0.00'),
            status='active',
            bank_code='000001',
            branch_name='总行营业部'
        )
        
        return account
    
    @staticmethod
    def _generate_account_number():
        import random
        prefix = '622848'
        middle = ''.join(random.choices('0123456789', k=10))
        check_digit = str(random.randint(0, 9))
        return prefix + middle + check_digit
    
    @staticmethod
    def login(username, password, ip_address=None, user_agent=None):
        user = User.query.filter_by(username=username).first()
        
        if not user:
            user = User.query.filter_by(email=username).first()
        
        if not user:
            SecurityLogger.log_failed_login(username, 'user_not_found')
            return {'success': False, 'error': '用户名或密码错误'}
        
        if not user.is_active:
            AuditLogger.log_login(user, False, 'account_disabled')
            SecurityLogger.log(
                'login_attempt',
                'warning',
                {'reason': 'account_disabled'},
                user=user,
                is_suspicious=True
            )
            return {'success': False, 'error': '账户已被禁用'}
        
        if user.is_locked:
            if user.locked_until and datetime.utcnow() < user.locked_until:
                remaining = (user.locked_until - datetime.utcnow()).seconds // 60
                AuditLogger.log_login(user, False, 'account_locked')
                return {
                    'success': False, 
                    'error': f'账户已被锁定，请{remaining}分钟后再试'
                }
            else:
                user.is_locked = False
                user.login_attempts = 0
                user.locked_until = None
                db.session.commit()
        
        if not user.check_password(password):
            user.login_attempts += 1
            
            max_attempts = current_app.config.get('LOGIN_ATTEMPTS_LIMIT', 5)
            lockout_minutes = current_app.config.get('LOCKOUT_DURATION_MINUTES', 30)
            
            if user.login_attempts >= max_attempts:
                user.is_locked = True
                user.locked_until = datetime.utcnow() + timedelta(minutes=lockout_minutes)
                SecurityLogger.log_account_locked(user, 'too_many_attempts')
            
            db.session.commit()
            
            AuditLogger.log_login(user, False, 'invalid_password')
            SecurityLogger.log_failed_login(username, 'invalid_password')
            
            remaining = max_attempts - user.login_attempts
            if remaining > 0:
                return {
                    'success': False, 
                    'error': f'用户名或密码错误，剩余{remaining}次机会'
                }
            else:
                return {
                    'success': False, 
                    'error': f'登录尝试次数过多，账户已锁定{lockout_minutes}分钟'
                }
        
        user.login_attempts = 0
        user.last_login_at = datetime.utcnow()
        user.last_login_ip = ip_address
        db.session.commit()
        
        AuditLogger.log_login(user, True)
        
        needs_two_factor = user.two_factor_enabled
        
        response = {
            'success': True,
            'user_id': user.id,
            'username': user.username,
            'full_name': user.full_name,
            'role': user.role,
            'needs_two_factor': needs_two_factor
        }
        
        if needs_two_factor:
            response['two_factor_purpose'] = 'login'
        
        return response
    
    @staticmethod
    def get_user_profile(user_id):
        user = User.query.get(user_id)
        if not user:
            return {'success': False, 'error': '用户不存在'}
        
        accounts = Account.query.filter_by(user_id=user_id).all()
        account_info = []
        for acc in accounts:
            account_info.append({
                'id': acc.id,
                'account_number': SecurityUtils.mask_sensitive_info(acc.account_number, 'account'),
                'account_type': acc.account_type,
                'balance': acc.balance,
                'available_balance': acc.available_balance,
                'status': acc.status,
                'created_at': acc.created_at.isoformat()
            })
        
        return {
            'success': True,
            'user': {
                'id': user.id,
                'username': user.username,
                'email': SecurityUtils.mask_sensitive_info(user.email, 'email'),
                'full_name': user.full_name,
                'phone_number': SecurityUtils.mask_sensitive_info(user.phone_number, 'phone'),
                'id_card_number': SecurityUtils.mask_sensitive_info(user.id_card_number, 'id_card') if user.id_card_number else None,
                'role': user.role,
                'is_active': user.is_active,
                'two_factor_enabled': user.two_factor_enabled,
                'last_login_at': user.last_login_at.isoformat() if user.last_login_at else None,
                'created_at': user.created_at.isoformat()
            },
            'accounts': account_info
        }
    
    @staticmethod
    def update_password(user_id, old_password, new_password):
        user = User.query.get(user_id)
        if not user:
            return {'success': False, 'error': '用户不存在'}
        
        if not user.check_password(old_password):
            SecurityLogger.log_password_change(user, False)
            return {'success': False, 'error': '原密码错误'}
        
        if len(new_password) < 8:
            return {'success': False, 'error': '密码长度至少8位'}
        
        user.set_password(new_password)
        db.session.commit()
        
        SecurityLogger.log_password_change(user, True)
        AuditLogger.log('password_change', 'user', str(user_id), 'success')
        
        return {'success': True, 'message': '密码修改成功'}
    
    @staticmethod
    def update_profile(user_id, **kwargs):
        user = User.query.get(user_id)
        if not user:
            return {'success': False, 'error': '用户不存在'}
        
        allowed_fields = ['email', 'phone_number', 'full_name']
        updated = False
        
        for field in allowed_fields:
            if field in kwargs and kwargs[field]:
                if field == 'email':
                    existing = User.query.filter_by(email=kwargs[field]).first()
                    if existing and existing.id != user_id:
                        return {'success': False, 'error': '邮箱已被使用'}
                if field == 'phone_number':
                    existing = User.query.filter_by(phone_number=kwargs[field]).first()
                    if existing and existing.id != user_id:
                        return {'success': False, 'error': '手机号已被使用'}
                
                setattr(user, field, kwargs[field])
                updated = True
        
        if updated:
            db.session.commit()
            AuditLogger.log('profile_update', 'user', str(user_id), 'success')
        
        return {'success': True, 'message': '资料更新成功'}
    
    @staticmethod
    def reset_password_request(email):
        user = User.query.filter_by(email=email).first()
        if not user:
            return {'success': True, 'message': '如果邮箱存在，重置链接已发送'}
        
        token = SecurityUtils.generate_signed_token(
            {'user_id': user.id, 'type': 'password_reset'},
            expires_in=3600
        )
        
        current_app.logger.info(f'密码重置请求 - 用户: {user.username}, Token: {token}')
        
        return {
            'success': True,
            'message': '如果邮箱存在，重置链接已发送',
            'token': token
        }
    
    @staticmethod
    def reset_password(token, new_password):
        valid, data = SecurityUtils.verify_signed_token(token, max_age=3600)
        
        if not valid:
            return {'success': False, 'error': data}
        
        if data.get('type') != 'password_reset':
            return {'success': False, 'error': '无效的重置链接'}
        
        user = User.query.get(data.get('user_id'))
        if not user:
            return {'success': False, 'error': '用户不存在'}
        
        if len(new_password) < 8:
            return {'success': False, 'error': '密码长度至少8位'}
        
        user.set_password(new_password)
        db.session.commit()
        
        SecurityLogger.log_password_change(user, True)
        AuditLogger.log('password_reset', 'user', str(user.id), 'success')
        
        return {'success': True, 'message': '密码重置成功'}


class AuthService:
    
    @staticmethod
    def generate_two_factor_code(user_id, purpose):
        code, expires_at = TwoFactorAuthService.generate_code(user_id, purpose)
        return {
            'success': True,
            'code': code,
            'expires_at': expires_at.isoformat()
        }
    
    @staticmethod
    def verify_two_factor_code(user_id, code, purpose):
        valid, message = TwoFactorAuthService.verify_code(user_id, code, purpose)
        return {
            'success': valid,
            'message': message
        }
    
    @staticmethod
    def enable_two_factor(user_id):
        user = User.query.get(user_id)
        if not user:
            return {'success': False, 'error': '用户不存在'}
        
        secret = TwoFactorAuthService.enable_two_factor(user)
        uri = TwoFactorAuthService.get_totp_uri(user)
        
        return {
            'success': True,
            'secret': secret,
            'qr_uri': uri
        }
    
    @staticmethod
    def disable_two_factor(user_id):
        user = User.query.get(user_id)
        if not user:
            return {'success': False, 'error': '用户不存在'}
        
        TwoFactorAuthService.disable_two_factor(user)
        return {'success': True, 'message': '双重验证已关闭'}
