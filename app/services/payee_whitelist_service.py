from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Optional, Any, Tuple
from flask import current_app

from app import db
from app.models import (
    PayeeWhitelist,
    User,
    Transaction,
    Account
)


class PayeeWhitelistService:
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._initialized = True
    
    def _get_config(self, key: str, default=None):
        if not current_app:
            return default
        return current_app.config.get(key, default)
    
    def get_or_create_whitelist_entry(
        self,
        user_id: int,
        payee_account_number: str,
        payee_name: str = '',
        payee_bank_code: str = None,
        payee_bank_name: str = None,
        alias: str = None,
        notes: str = None,
        verified: bool = False
    ) -> PayeeWhitelist:
        existing = PayeeWhitelist.query.filter(
            PayeeWhitelist.user_id == user_id,
            PayeeWhitelist.payee_account_number == payee_account_number
        ).first()
        
        if existing:
            return existing
        
        cooldown_hours = self._get_config('PAYEE_COOLDOWN_HOURS', 24)
        
        entry = PayeeWhitelist(
            whitelist_id=PayeeWhitelist.generate_whitelist_id(),
            user_id=user_id,
            payee_account_number=payee_account_number,
            payee_name=payee_name,
            payee_bank_code=payee_bank_code,
            payee_bank_name=payee_bank_name,
            status=PayeeWhitelist.STATUS_COOLDOWN if not verified else PayeeWhitelist.STATUS_APPROVED,
            is_verified=verified,
            cooldown_until=datetime.utcnow() + timedelta(hours=cooldown_hours),
            alias=alias,
            notes=notes
        )
        
        db.session.add(entry)
        db.session.commit()
        
        return entry
    
    def can_transfer_to_payee(
        self,
        user_id: int,
        payee_account_number: str,
        amount: Decimal,
        from_account_id: int = None
    ) -> Tuple[bool, str, Dict[str, Any]]:
        if not self._get_config('PAYEE_WHITELIST_ENABLED', True):
            return True, '白名单功能未启用', {'enabled': False}
        
        entry = PayeeWhitelist.query.filter(
            PayeeWhitelist.user_id == user_id,
            PayeeWhitelist.payee_account_number == payee_account_number
        ).first()
        
        if not entry:
            history = self._has_transfer_history(user_id, payee_account_number, from_account_id)
            
            if history:
                return True, '历史收款人', {'is_verified': True, 'status': 'verified'}
            
            return True, '新收款人（冷却期）', {
                'is_in_cooldown': True,
                'cooldown_until': (datetime.utcnow() + timedelta(
                    hours=self._get_config('PAYEE_COOLDOWN_HOURS', 24)
                )).isoformat(),
                'max_amount': str(self._get_config('PAYEE_COOLDOWN_MAX_AMOUNT', Decimal('5000')))
            }
        
        if entry.status == PayeeWhitelist.STATUS_REJECTED:
            return False, '收款人已被拒绝', {'status': 'rejected'}
        
        if entry.is_in_cooldown():
            cooldown_max = self._get_config('PAYEE_COOLDOWN_MAX_AMOUNT', Decimal('5000'))
            if amount > cooldown_max:
                return False, f'冷却期内单笔限额为{cooldown_max}元', {
                    'is_in_cooldown': True,
                    'cooldown_until': entry.cooldown_until.isoformat(),
                    'max_amount': str(cooldown_max)
                }
        
        if entry.max_transfer_amount and amount > entry.max_transfer_amount:
            return False, f'单笔限额为{entry.max_transfer_amount}元', {
                'max_amount': str(entry.max_transfer_amount)
            }
        
        info = {
            'status': entry.status,
            'is_verified': entry.is_verified,
            'is_in_cooldown': entry.is_in_cooldown(),
            'cooldown_until': entry.cooldown_until.isoformat() if entry.is_in_cooldown() else None,
            'total_transfers': entry.total_transfer_count
        }
        
        return True, f'收款人状态: {entry.status}', info
    
    def _has_transfer_history(
        self,
        user_id: int,
        payee_account_number: str,
        from_account_id: int = None
    ) -> bool:
        auto_approve_count = self._get_config('PAYEE_AUTO_APPROVE_AFTER_TRANSACTIONS', 3)
        
        query = Transaction.query.filter(
            Transaction.to_account_number == payee_account_number,
            Transaction.transaction_status == 'completed'
        )
        
        if from_account_id:
            query = query.filter(Transaction.from_account_id == from_account_id)
        else:
            user_accounts = db.session.query(Account.id).filter(Account.user_id == user_id)
            query = query.filter(Transaction.from_account_id.in_(user_accounts))
        
        count = query.count()
        
        return count >= auto_approve_count
    
    def update_payee_status(
        self,
        whitelist_id: str,
        status: str,
        approved_by: str = None,
        notes: str = None
    ) -> Tuple[bool, str]:
        valid_statuses = [
            PayeeWhitelist.STATUS_PENDING,
            PayeeWhitelist.STATUS_APPROVED,
            PayeeWhitelist.STATUS_REJECTED
        ]
        
        if status not in valid_statuses:
            return False, f'无效的状态: {status}'
        
        entry = PayeeWhitelist.query.filter_by(whitelist_id=whitelist_id).first()
        
        if not entry:
            return False, '收款人记录不存在'
        
        entry.status = status
        
        if status == PayeeWhitelist.STATUS_APPROVED:
            entry.is_verified = True
            entry.approved_at = datetime.utcnow()
            entry.approved_by = approved_by
        
        if notes:
            entry.notes = notes
        
        db.session.commit()
        
        return True, f'状态已更新为: {status}'
    
    def record_successful_transfer(
        self,
        user_id: int,
        payee_account_number: str,
        amount: Decimal
    ) -> None:
        entry = PayeeWhitelist.query.filter(
            PayeeWhitelist.user_id == user_id,
            PayeeWhitelist.payee_account_number == payee_account_number
        ).first()
        
        if entry:
            entry.total_transfer_count += 1
            entry.total_transfer_amount += amount
            entry.last_transfer_at = datetime.utcnow()
            
            auto_approve_count = self._get_config('PAYEE_AUTO_APPROVE_AFTER_TRANSACTIONS', 3)
            if (
                entry.total_transfer_count >= auto_approve_count 
                and entry.status == PayeeWhitelist.STATUS_COOLDOWN
            ):
                entry.status = PayeeWhitelist.STATUS_APPROVED
                entry.is_verified = True
                entry.approved_at = datetime.utcnow()
            
            db.session.commit()
    
    def get_user_payees(
        self,
        user_id: int,
        status: str = None,
        include_cooldown: bool = True
    ) -> List[Dict[str, Any]]:
        query = PayeeWhitelist.query.filter(PayeeWhitelist.user_id == user_id)
        
        if status:
            query = query.filter(PayeeWhitelist.status == status)
        
        payees = query.order_by(PayeeWhitelist.created_at.desc()).all()
        
        result = []
        for p in payees:
            result.append({
                'whitelist_id': p.whitelist_id,
                'payee_account_number': p.payee_account_number,
                'payee_name': p.payee_name,
                'payee_bank_code': p.payee_bank_code,
                'payee_bank_name': p.payee_bank_name,
                'status': p.status,
                'is_verified': p.is_verified,
                'is_in_cooldown': p.is_in_cooldown(),
                'cooldown_until': p.cooldown_until.isoformat() if p.cooldown_until else None,
                'alias': p.alias,
                'notes': p.notes,
                'max_transfer_amount': str(p.max_transfer_amount) if p.max_transfer_amount else None,
                'total_transfer_count': p.total_transfer_count,
                'total_transfer_amount': str(p.total_transfer_amount),
                'last_transfer_at': p.last_transfer_at.isoformat() if p.last_transfer_at else None,
                'approved_at': p.approved_at.isoformat() if p.approved_at else None,
                'created_at': p.created_at.isoformat()
            })
        
        return result
    
    def get_payee_detail(
        self,
        user_id: int,
        whitelist_id: str = None,
        payee_account_number: str = None
    ) -> Optional[Dict[str, Any]]:
        query = PayeeWhitelist.query.filter(PayeeWhitelist.user_id == user_id)
        
        if whitelist_id:
            query = query.filter(PayeeWhitelist.whitelist_id == whitelist_id)
        elif payee_account_number:
            query = query.filter(PayeeWhitelist.payee_account_number == payee_account_number)
        else:
            return None
        
        p = query.first()
        
        if not p:
            return None
        
        return {
            'whitelist_id': p.whitelist_id,
            'payee_account_number': p.payee_account_number,
            'payee_name': p.payee_name,
            'payee_bank_code': p.payee_bank_code,
            'payee_bank_name': p.payee_bank_name,
            'status': p.status,
            'is_verified': p.is_verified,
            'is_in_cooldown': p.is_in_cooldown(),
            'cooldown_remaining_hours': self._get_remaining_cooldown_hours(p),
            'alias': p.alias,
            'notes': p.notes,
            'max_transfer_amount': str(p.max_transfer_amount) if p.max_transfer_amount else None,
            'total_transfer_count': p.total_transfer_count,
            'total_transfer_amount': str(p.total_transfer_amount),
            'last_transfer_at': p.last_transfer_at.isoformat() if p.last_transfer_at else None
        }
    
    def _get_remaining_cooldown_hours(self, entry: PayeeWhitelist) -> float:
        if not entry.is_in_cooldown():
            return 0.0
        
        remaining = entry.cooldown_until - datetime.utcnow()
        return round(remaining.total_seconds() / 3600, 2)
    
    def update_payee_alias(
        self,
        user_id: int,
        whitelist_id: str,
        alias: str
    ) -> Tuple[bool, str]:
        entry = PayeeWhitelist.query.filter(
            PayeeWhitelist.user_id == user_id,
            PayeeWhitelist.whitelist_id == whitelist_id
        ).first()
        
        if not entry:
            return False, '收款人记录不存在'
        
        entry.alias = alias
        db.session.commit()
        
        return True, '别名已更新'
    
    def delete_payee(
        self,
        user_id: int,
        whitelist_id: str
    ) -> Tuple[bool, str]:
        entry = PayeeWhitelist.query.filter(
            PayeeWhitelist.user_id == user_id,
            PayeeWhitelist.whitelist_id == whitelist_id
        ).first()
        
        if not entry:
            return False, '收款人记录不存在'
        
        db.session.delete(entry)
        db.session.commit()
        
        return True, '收款人已删除'
    
    def get_cooldown_payees(self, user_id: int) -> List[Dict[str, Any]]:
        now = datetime.utcnow()
        
        payees = PayeeWhitelist.query.filter(
            PayeeWhitelist.user_id == user_id,
            PayeeWhitelist.status == PayeeWhitelist.STATUS_COOLDOWN,
            PayeeWhitelist.cooldown_until > now
        ).order_by(PayeeWhitelist.cooldown_until.asc()).all()
        
        return [
            {
                'whitelist_id': p.whitelist_id,
                'payee_account_number': p.payee_account_number,
                'payee_name': p.payee_name,
                'cooldown_until': p.cooldown_until.isoformat(),
                'remaining_hours': self._get_remaining_cooldown_hours(p),
                'max_amount': str(self._get_config('PAYEE_COOLDOWN_MAX_AMOUNT', Decimal('5000')))
            }
            for p in payees
        ]
    
    def process_expired_cooldowns(self) -> int:
        now = datetime.utcnow()
        
        expired = PayeeWhitelist.query.filter(
            PayeeWhitelist.status == PayeeWhitelist.STATUS_COOLDOWN,
            PayeeWhitelist.cooldown_until <= now
        ).all()
        
        count = 0
        for p in expired:
            if p.total_transfer_count > 0:
                p.status = PayeeWhitelist.STATUS_APPROVED
                p.is_verified = True
                p.approved_at = now
            else:
                p.status = PayeeWhitelist.STATUS_PENDING
            
            count += 1
        
        if count > 0:
            db.session.commit()
        
        return count
    
    def get_user_payee_summary(self, user_id: int) -> Dict[str, Any]:
        total = PayeeWhitelist.query.filter_by(user_id=user_id).count()
        
        approved = PayeeWhitelist.query.filter(
            PayeeWhitelist.user_id == user_id,
            PayeeWhitelist.status == PayeeWhitelist.STATUS_APPROVED
        ).count()
        
        cooldown = PayeeWhitelist.query.filter(
            PayeeWhitelist.user_id == user_id,
            PayeeWhitelist.status == PayeeWhitelist.STATUS_COOLDOWN,
            PayeeWhitelist.cooldown_until > datetime.utcnow()
        ).count()
        
        return {
            'total_payees': total,
            'approved_payees': approved,
            'in_cooldown': cooldown,
            'cooldown_hours': self._get_config('PAYEE_COOLDOWN_HOURS', 24),
            'cooldown_max_amount': str(self._get_config('PAYEE_COOLDOWN_MAX_AMOUNT', Decimal('5000')))
        }


payee_whitelist_service = PayeeWhitelistService()
