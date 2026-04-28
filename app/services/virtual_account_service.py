from datetime import datetime
from decimal import Decimal
from typing import Dict, List, Optional, Any, Tuple
from flask import current_app

from app import db
from app.models import (
    Account,
    VirtualAccount,
    InternalTransfer,
    Transaction,
    TransactionJournal
)
from app.services.lock_service import distributed_lock_service
from app.exceptions import (
    AccountNotFoundError,
    AccountInactiveError,
    InsufficientBalanceError
)


class VirtualAccountService:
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
    
    def create_virtual_account(
        self,
        user_id: int,
        parent_account_id: int,
        account_name: str,
        account_type: str = 'custom',
        currency: str = 'CNY',
        color: str = None,
        icon: str = None,
        target_amount: Decimal = None,
        description: str = None
    ) -> Tuple[bool, str, Optional[VirtualAccount]]:
        if not self._get_config('VIRTUAL_ACCOUNT_ENABLED', True):
            return False, '虚拟账户功能未启用', None
        
        max_count = self._get_config('VIRTUAL_ACCOUNT_MAX_COUNT', 10)
        existing_count = VirtualAccount.query.filter(
            VirtualAccount.parent_account_id == parent_account_id
        ).count()
        
        if existing_count >= max_count:
            return False, f'最多只能创建{max_count}个虚拟账户', None
        
        valid_types = self._get_config('VIRTUAL_ACCOUNT_TYPES', {})
        if account_type not in valid_types and account_type != 'custom':
            account_type = 'custom'
        
        type_config = valid_types.get(account_type, {})
        
        existing = VirtualAccount.query.filter(
            VirtualAccount.parent_account_id == parent_account_id,
            VirtualAccount.account_name == account_name
        ).first()
        
        if existing:
            return False, f'账户名称"{account_name}"已存在', None
        
        parent = Account.query.get(parent_account_id)
        if not parent:
            return False, '主账户不存在', None
        
        if parent.user_id != user_id:
            return False, '无权操作此账户', None
        
        if parent.status != 'active':
            return False, '主账户状态异常', None
        
        virtual_account = VirtualAccount(
            virtual_account_id=VirtualAccount.generate_virtual_account_id(),
            parent_account_id=parent_account_id,
            user_id=user_id,
            account_name=account_name,
            account_type=account_type,
            currency=currency,
            balance=Decimal('0.00'),
            available_balance=Decimal('0.00'),
            frozen_balance=Decimal('0.00'),
            status='active',
            is_default=False,
            color=color or type_config.get('color', '#3B82F6'),
            icon=icon or type_config.get('icon', 'folder'),
            target_amount=target_amount,
            description=description
        )
        
        db.session.add(virtual_account)
        db.session.commit()
        
        return True, '虚拟账户创建成功', virtual_account
    
    def get_user_virtual_accounts(
        self,
        user_id: int,
        parent_account_id: int = None,
        include_inactive: bool = False
    ) -> List[Dict[str, Any]]:
        if not self._get_config('VIRTUAL_ACCOUNT_ENABLED', True):
            return []
        
        query = VirtualAccount.query.filter(VirtualAccount.user_id == user_id)
        
        if parent_account_id:
            query = query.filter(VirtualAccount.parent_account_id == parent_account_id)
        
        if not include_inactive:
            query = query.filter(VirtualAccount.status == 'active')
        
        accounts = query.order_by(
            VirtualAccount.is_default.desc(),
            VirtualAccount.created_at.asc()
        ).all()
        
        return [self._account_to_dict(a) for a in accounts]
    
    def get_virtual_account(
        self,
        virtual_account_id: str,
        user_id: int = None
    ) -> Optional[Dict[str, Any]]:
        account = VirtualAccount.query.filter_by(
            virtual_account_id=virtual_account_id
        ).first()
        
        if not account:
            return None
        
        if user_id and account.user_id != user_id:
            return None
        
        return self._account_to_dict(account)
    
    def _account_to_dict(self, account: VirtualAccount) -> Dict[str, Any]:
        valid_types = self._get_config('VIRTUAL_ACCOUNT_TYPES', {})
        type_config = valid_types.get(account.account_type, {})
        
        progress = None
        if account.target_amount and account.target_amount > 0:
            progress = float(account.balance / account.target_amount * 100)
        
        return {
            'virtual_account_id': account.virtual_account_id,
            'parent_account_id': account.parent_account_id,
            'account_name': account.account_name,
            'account_type': account.account_type,
            'account_type_name': type_config.get('name', account.account_type),
            'currency': account.currency,
            'balance': str(account.balance),
            'available_balance': str(account.available_balance),
            'frozen_balance': str(account.frozen_balance),
            'status': account.status,
            'is_default': account.is_default,
            'color': account.color,
            'icon': account.icon,
            'target_amount': str(account.target_amount) if account.target_amount else None,
            'progress_percent': progress,
            'description': account.description,
            'created_at': account.created_at.isoformat(),
            'updated_at': account.updated_at.isoformat()
        }
    
    def internal_transfer(
        self,
        user_id: int,
        from_account_type: str,
        from_account_id: int,
        to_account_type: str,
        to_account_id: int,
        amount: Decimal,
        description: str = None
    ) -> Tuple[bool, str, Optional[InternalTransfer]]:
        if not self._get_config('VIRTUAL_ACCOUNT_ENABLED', True):
            return False, '虚拟账户功能未启用', None
        
        if amount <= 0:
            return False, '转账金额必须大于0', None
        
        lock_key = f'internal_transfer:{user_id}:{min(from_account_id, to_account_id)}'
        
        try:
            with distributed_lock_service.lock(lock_key, timeout=30, raise_on_failure=True):
                return self._execute_internal_transfer(
                    user_id, from_account_type, from_account_id,
                    to_account_type, to_account_id, amount, description
                )
        except Exception as e:
            current_app.logger.error(f'Internal transfer lock error: {str(e)}')
            return False, f'转账失败: {str(e)}', None
    
    def _execute_internal_transfer(
        self,
        user_id: int,
        from_account_type: str,
        from_account_id: int,
        to_account_type: str,
        to_account_id: int,
        amount: Decimal,
        description: str = None
    ) -> Tuple[bool, str, Optional[InternalTransfer]]:
        from_account_obj = None
        to_account_obj = None
        from_is_virtual = from_account_type == 'virtual'
        to_is_virtual = to_account_type == 'virtual'
        
        if from_is_virtual:
            from_account_obj = VirtualAccount.query.filter(
                VirtualAccount.id == from_account_id,
                VirtualAccount.user_id == user_id
            ).with_for_update().first()
        else:
            from_account_obj = Account.query.filter(
                Account.id == from_account_id,
                Account.user_id == user_id
            ).with_for_update().first()
        
        if not from_account_obj:
            return False, '转出账户不存在', None
        
        if from_account_obj.status != 'active':
            return False, '转出账户状态异常', None
        
        if from_account_obj.available_balance < amount:
            return False, '转出账户余额不足', None
        
        if to_is_virtual:
            to_account_obj = VirtualAccount.query.filter(
                VirtualAccount.id == to_account_id,
                VirtualAccount.user_id == user_id
            ).with_for_update().first()
        else:
            to_account_obj = Account.query.filter(
                Account.id == to_account_id,
                Account.user_id == user_id
            ).with_for_update().first()
        
        if not to_account_obj:
            return False, '转入账户不存在', None
        
        if to_account_obj.status != 'active':
            return False, '转入账户状态异常', None
        
        transfer_type = self._determine_transfer_type(from_is_virtual, to_is_virtual)
        
        internal_transfer = InternalTransfer(
            transfer_id=InternalTransfer.generate_transfer_id(),
            user_id=user_id,
            from_account_type=from_account_type,
            from_account_id=from_account_id,
            to_account_type=to_account_type,
            to_account_id=to_account_id,
            amount=amount,
            currency='CNY',
            transfer_type=transfer_type,
            description=description,
            status='completed'
        )
        
        from_balance_before = from_account_obj.balance
        to_balance_before = to_account_obj.balance
        
        from_account_obj.available_balance -= amount
        from_account_obj.balance -= amount
        
        to_account_obj.available_balance += amount
        to_account_obj.balance += amount
        
        internal_transfer.status = 'completed'
        internal_transfer.completed_at = datetime.utcnow()
        
        db.session.add(internal_transfer)
        
        self._create_journal_entries(
            internal_transfer,
            from_account_obj, to_account_obj,
            from_balance_before, to_balance_before,
            amount, from_is_virtual, to_is_virtual
        )
        
        db.session.commit()
        
        return True, '转账成功', internal_transfer
    
    def _determine_transfer_type(self, from_is_virtual: bool, to_is_virtual: bool) -> str:
        if from_is_virtual and to_is_virtual:
            return InternalTransfer.TRANSFER_TYPE_VIRTUAL_TO_VIRTUAL
        elif from_is_virtual and not to_is_virtual:
            return InternalTransfer.TRANSFER_TYPE_VIRTUAL_TO_MAIN
        else:
            return InternalTransfer.TRANSFER_TYPE_MAIN_TO_VIRTUAL
    
    def _create_journal_entries(
        self,
        internal_transfer: InternalTransfer,
        from_account,
        to_account,
        from_balance_before: Decimal,
        to_balance_before: Decimal,
        amount: Decimal,
        from_is_virtual: bool,
        to_is_virtual: bool
    ):
        from_account_id = None
        if not from_is_virtual:
            from_account_id = from_account.id
        elif hasattr(from_account, 'parent_account_id'):
            from_account_id = from_account.parent_account_id
        
        to_account_id = None
        if not to_is_virtual:
            to_account_id = to_account.id
        elif hasattr(to_account, 'parent_account_id'):
            to_account_id = to_account.parent_account_id
        
        if from_is_virtual:
            self._create_virtual_journal(
                internal_transfer.transfer_id,
                from_account.id,
                'virtual_debit',
                amount,
                from_balance_before,
                from_account.balance,
                f'内部转账扣款 -> {to_account.account_name}',
                internal_transfer.user_id
            )
        
        if to_is_virtual:
            self._create_virtual_journal(
                internal_transfer.transfer_id,
                to_account.id,
                'virtual_credit',
                amount,
                to_balance_before,
                to_account.balance,
                f'内部转账入账 <- {from_account.account_name}',
                internal_transfer.user_id
            )
    
    def _create_virtual_journal(
        self,
        transfer_id: str,
        virtual_account_id: int,
        journal_type: str,
        amount: Decimal,
        balance_before: Decimal,
        balance_after: Decimal,
        description: str,
        user_id: int
    ):
        pass
    
    def update_virtual_account(
        self,
        virtual_account_id: str,
        user_id: int,
        account_name: str = None,
        color: str = None,
        icon: str = None,
        target_amount: Decimal = None,
        description: str = None
    ) -> Tuple[bool, str]:
        account = VirtualAccount.query.filter(
            VirtualAccount.virtual_account_id == virtual_account_id,
            VirtualAccount.user_id == user_id
        ).first()
        
        if not account:
            return False, '虚拟账户不存在'
        
        if account_name:
            existing = VirtualAccount.query.filter(
                VirtualAccount.parent_account_id == account.parent_account_id,
                VirtualAccount.account_name == account_name,
                VirtualAccount.id != account.id
            ).first()
            
            if existing:
                return False, f'账户名称"{account_name}"已存在'
            
            account.account_name = account_name
        
        if color:
            account.color = color
        
        if icon:
            account.icon = icon
        
        if target_amount is not None:
            account.target_amount = target_amount
        
        if description is not None:
            account.description = description
        
        db.session.commit()
        
        return True, '更新成功'
    
    def set_default_account(
        self,
        virtual_account_id: str,
        user_id: int
    ) -> Tuple[bool, str]:
        account = VirtualAccount.query.filter(
            VirtualAccount.virtual_account_id == virtual_account_id,
            VirtualAccount.user_id == user_id
        ).first()
        
        if not account:
            return False, '虚拟账户不存在'
        
        if account.is_default:
            return True, '已是默认账户'
        
        VirtualAccount.query.filter(
            VirtualAccount.parent_account_id == account.parent_account_id,
            VirtualAccount.is_default == True
        ).update({'is_default': False})
        
        account.is_default = True
        db.session.commit()
        
        return True, '已设为默认账户'
    
    def deactivate_account(
        self,
        virtual_account_id: str,
        user_id: int
    ) -> Tuple[bool, str]:
        account = VirtualAccount.query.filter(
            VirtualAccount.virtual_account_id == virtual_account_id,
            VirtualAccount.user_id == user_id
        ).first()
        
        if not account:
            return False, '虚拟账户不存在'
        
        if account.balance > 0:
            return False, '账户有余额，请先转出'
        
        if account.is_default:
            return False, '不能停用默认账户'
        
        account.status = 'inactive'
        db.session.commit()
        
        return True, '账户已停用'
    
    def get_internal_transfers(
        self,
        user_id: int,
        virtual_account_id: str = None,
        limit: int = 50
    ) -> List[Dict[str, Any]]:
        query = InternalTransfer.query.filter(InternalTransfer.user_id == user_id)
        
        if virtual_account_id:
            va = VirtualAccount.query.filter_by(virtual_account_id=virtual_account_id).first()
            if va:
                query = query.filter(
                    db.or_(
                        db.and_(
                            InternalTransfer.from_account_type == 'virtual',
                            InternalTransfer.from_account_id == va.id
                        ),
                        db.and_(
                            InternalTransfer.to_account_type == 'virtual',
                            InternalTransfer.to_account_id == va.id
                        )
                    )
                )
        
        transfers = query.order_by(
            InternalTransfer.created_at.desc()
        ).limit(limit).all()
        
        return [self._transfer_to_dict(t) for t in transfers]
    
    def _transfer_to_dict(self, transfer: InternalTransfer) -> Dict[str, Any]:
        from_account_name = None
        to_account_name = None
        
        if transfer.from_account_type == 'virtual':
            va = VirtualAccount.query.get(transfer.from_account_id)
            if va:
                from_account_name = va.account_name
        else:
            acc = Account.query.get(transfer.from_account_id)
            if acc:
                from_account_name = '主账户'
        
        if transfer.to_account_type == 'virtual':
            va = VirtualAccount.query.get(transfer.to_account_id)
            if va:
                to_account_name = va.account_name
        else:
            acc = Account.query.get(transfer.to_account_id)
            if acc:
                to_account_name = '主账户'
        
        return {
            'transfer_id': transfer.transfer_id,
            'transfer_type': transfer.transfer_type,
            'transfer_type_name': self._get_transfer_type_name(transfer.transfer_type),
            'from_account_name': from_account_name,
            'to_account_name': to_account_name,
            'amount': str(transfer.amount),
            'currency': transfer.currency,
            'description': transfer.description,
            'status': transfer.status,
            'completed_at': transfer.completed_at.isoformat() if transfer.completed_at else None,
            'created_at': transfer.created_at.isoformat()
        }
    
    def _get_transfer_type_name(self, transfer_type: str) -> str:
        type_names = {
            InternalTransfer.TRANSFER_TYPE_VIRTUAL_TO_VIRTUAL: '虚拟账户互转',
            InternalTransfer.TRANSFER_TYPE_VIRTUAL_TO_MAIN: '虚拟账户转主账户',
            InternalTransfer.TRANSFER_TYPE_MAIN_TO_VIRTUAL: '主账户转虚拟账户'
        }
        return type_names.get(transfer_type, transfer_type)
    
    def get_account_summary(self, user_id: int, parent_account_id: int = None) -> Dict[str, Any]:
        query = VirtualAccount.query.filter(VirtualAccount.user_id == user_id)
        
        if parent_account_id:
            query = query.filter(VirtualAccount.parent_account_id == parent_account_id)
        
        active_accounts = query.filter(VirtualAccount.status == 'active').all()
        
        total_balance = sum(a.balance for a in active_accounts)
        total_available = sum(a.available_balance for a in active_accounts)
        
        account_types = {}
        for a in active_accounts:
            if a.account_type not in account_types:
                account_types[a.account_type] = {
                    'count': 0,
                    'total_balance': Decimal('0')
                }
            account_types[a.account_type]['count'] += 1
            account_types[a.account_type]['total_balance'] += a.balance
        
        return {
            'total_accounts': len(active_accounts),
            'total_balance': str(total_balance),
            'total_available': str(total_available),
            'account_types': {
                k: {
                    'count': v['count'],
                    'total_balance': str(v['total_balance'])
                }
                for k, v in account_types.items()
            },
            'max_allowed': self._get_config('VIRTUAL_ACCOUNT_MAX_COUNT', 10),
            'enabled': self._get_config('VIRTUAL_ACCOUNT_ENABLED', True)
        }


virtual_account_service = VirtualAccountService()
