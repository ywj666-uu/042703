import logging
import json
from datetime import datetime
from decimal import Decimal
from functools import wraps
from flask import request, current_app, g
from flask_login import current_user
from app import db
from app.models import AuditLog, SecurityLog


def decimal_encoder(obj):
    if isinstance(obj, Decimal):
        return str(obj)
    raise TypeError(f'Object of type {obj.__class__.__name__} is not JSON serializable')

class AuditLogger:
    
    @staticmethod
    def log(action, resource=None, resource_id=None, status='success', 
            details=None, response_status=None):
        try:
            from app.utils.security import SecurityUtils
            
            audit_log = AuditLog(
                user_id=current_user.id if current_user.is_authenticated else None,
                username=current_user.username if current_user.is_authenticated else None,
                action=action,
                resource=resource,
                resource_id=resource_id,
                ip_address=SecurityUtils.get_client_ip(),
                user_agent=request.user_agent.string[:200] if request.user_agent else None,
                status=status,
                details=json.dumps(details, ensure_ascii=False) if details else None,
                request_method=request.method,
                request_path=request.path,
                response_status=response_status,
                execution_time_ms=int((g.request_start_time - __import__('time').time()) * -1000) 
                    if hasattr(g, 'request_start_time') else None
            )
            db.session.add(audit_log)
            db.session.commit()
            
            current_app.logger.info(
                f'Audit Log - User: {audit_log.username}, Action: {action}, '
                f'Status: {status}, IP: {audit_log.ip_address}'
            )
            return audit_log
        except Exception as e:
            current_app.logger.error(f'Audit log error: {str(e)}')
            db.session.rollback()
            return None
    
    @staticmethod
    def log_login(user, success=True, failure_reason=None):
        try:
            from app.utils.security import SecurityUtils
            
            details = {'failure_reason': failure_reason} if failure_reason else None
            audit_log = AuditLog(
                user_id=user.id if success else None,
                username=user.username if success else None,
                action='login',
                resource='user',
                resource_id=str(user.id) if success else None,
                ip_address=SecurityUtils.get_client_ip(),
                user_agent=request.user_agent.string[:200] if request.user_agent else None,
                status='success' if success else 'failure',
                details=json.dumps(details) if details else None
            )
            db.session.add(audit_log)
            db.session.commit()
            return audit_log
        except Exception as e:
            current_app.logger.error(f'Login audit log error: {str(e)}')
            db.session.rollback()
            return None
    
    @staticmethod
    def log_transaction(transaction, action='transfer', status='success'):
        try:
            details = {
                'transaction_id': transaction.transaction_id,
                'from_account': transaction.from_account_number,
                'to_account': transaction.to_account_number,
                'amount': transaction.amount,
                'fee': transaction.fee,
                'type': transaction.transaction_type
            }
            
            audit_log = AuditLog(
                user_id=current_user.id if current_user.is_authenticated else None,
                username=current_user.username if current_user.is_authenticated else None,
                action=action,
                resource='transaction',
                resource_id=transaction.transaction_id,
                ip_address=transaction.ip_address,
                user_agent=request.user_agent.string[:200] if request.user_agent else None,
                status=status,
                details=json.dumps(details, default=decimal_encoder)
            )
            db.session.add(audit_log)
            db.session.commit()
            return audit_log
        except Exception as e:
            current_app.logger.error(f'Transaction audit log error: {str(e)}')
            db.session.rollback()
            return None


class SecurityLogger:
    
    @staticmethod
    def log(event_type, severity='info', details=None, user=None, 
            is_suspicious=False, risk_score=0, transaction=None):
        try:
            from app.utils.security import SecurityUtils
            import hashlib
            
            ip_address = SecurityUtils.get_client_ip()
            user_agent = request.user_agent.string[:200] if request.user_agent else None
            
            device_fingerprint = None
            if user_agent and ip_address:
                device_fingerprint = hashlib.sha256(
                    f'{user_agent}{ip_address}'.encode()
                ).hexdigest()
            
            security_log = SecurityLog(
                user_id=user.id if user and user.is_authenticated else 
                       (current_user.id if current_user.is_authenticated else None),
                username=user.username if user else 
                         (current_user.username if current_user.is_authenticated else None),
                event_type=event_type,
                severity=severity,
                ip_address=ip_address,
                user_agent=user_agent,
                device_id=device_fingerprint,
                details=json.dumps(details, ensure_ascii=False) if details else None,
                is_suspicious=is_suspicious,
                risk_score=risk_score,
                transaction_id=transaction.transaction_id if transaction else None
            )
            db.session.add(security_log)
            db.session.commit()
            
            log_method = getattr(current_app.logger, severity, current_app.logger.info)
            log_method(
                f'Security Log - Event: {event_type}, Severity: {severity}, '
                f'User: {security_log.username}, Risk: {risk_score}'
            )
            return security_log
        except Exception as e:
            current_app.logger.error(f'Security log error: {str(e)}')
            db.session.rollback()
            return None
    
    @staticmethod
    def log_failed_login(username, reason='invalid_credentials'):
        return SecurityLogger.log(
            event_type='failed_login',
            severity='warning',
            details={'username': username, 'reason': reason},
            is_suspicious=True,
            risk_score=10
        )
    
    @staticmethod
    def log_account_locked(user, reason='too_many_attempts'):
        return SecurityLogger.log(
            event_type='account_locked',
            severity='high',
            details={'reason': reason},
            user=user,
            is_suspicious=True,
            risk_score=30
        )
    
    @staticmethod
    def log_suspicious_transaction(transaction, risk_score, risk_details):
        return SecurityLogger.log(
            event_type='suspicious_transaction',
            severity='high' if risk_score >= 50 else 'medium',
            details={'risk_details': risk_details},
            transaction=transaction,
            is_suspicious=True,
            risk_score=risk_score
        )
    
    @staticmethod
    def log_unusual_activity(user, activity_type, details):
        return SecurityLogger.log(
            event_type=f'unusual_{activity_type}',
            severity='medium',
            details=details,
            user=user,
            is_suspicious=True,
            risk_score=15
        )
    
    @staticmethod
    def log_password_change(user, success=True):
        return SecurityLogger.log(
            event_type='password_change',
            severity='info' if success else 'warning',
            details={'success': success},
            user=user,
            is_suspicious=not success,
            risk_score=5 if not success else 0
        )
    
    @staticmethod
    def log_two_factor_event(user, event_type, success=True):
        return SecurityLogger.log(
            event_type=f'two_factor_{event_type}',
            severity='info' if success else 'warning',
            details={'success': success},
            user=user,
            is_suspicious=not success,
            risk_score=10 if not success else 0
        )


def audit_log(action, resource=None):
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            import time
            g.request_start_time = time.time()
            
            try:
                response = f(*args, **kwargs)
                response_status = response.status_code if hasattr(response, 'status_code') else 200
                
                AuditLogger.log(
                    action=action,
                    resource=resource,
                    status='success' if response_status < 400 else 'failure',
                    response_status=response_status
                )
                return response
            except Exception as e:
                AuditLogger.log(
                    action=action,
                    resource=resource,
                    status='failure',
                    details={'error': str(e)},
                    response_status=500
                )
                raise
        return decorated_function
    return decorator
