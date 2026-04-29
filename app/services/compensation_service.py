import json
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List
from decimal import Decimal
from flask import current_app
from app import db
from app.models import (
    CompensationRecord, Transaction, Account, 
    TransactionJournal, Outbox
)
from app.exceptions import CompensationError, TransactionNotFoundError
from app.services.outbox_service import outbox_service
from app.services.tracing_service import tracing_service


class CompensationService:
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if hasattr(self, '_initialized') and self._initialized:
            return
        self._initialized = True
    
    def create_compensation(
        self,
        transaction_id: str,
        compensation_type: str,
        reason: str,
        amount: Decimal,
        account_id: int,
        reason_code: Optional[str] = None,
        settlement_id: Optional[str] = None,
        trace_id: Optional[str] = None
    ) -> CompensationRecord:
        trace_id = trace_id or tracing_service.get_current_trace_id()
        
        compensation = CompensationRecord(
            compensation_id=CompensationRecord.generate_compensation_id(),
            transaction_id=transaction_id,
            settlement_id=settlement_id,
            compensation_type=compensation_type,
            status=CompensationRecord.COMPENSATION_STATUS_PENDING,
            reason=reason,
            reason_code=reason_code,
            amount=amount,
            account_id=account_id,
            trace_id=trace_id
        )
        
        db.session.add(compensation)
        db.session.flush()
        
        current_app.logger.warning(
            f'创建补偿记录: compensation_id={compensation.compensation_id}, '
            f'transaction_id={transaction_id}, type={compensation_type}, '
            f'amount={amount}, reason={reason}'
        )
        
        return compensation
    
    def create_reversal_compensation(
        self,
        transaction_id: str,
        reason: str,
        reason_code: Optional[str] = None,
        settlement_id: Optional[str] = None
    ) -> CompensationRecord:
        transaction = Transaction.query.filter_by(transaction_id=transaction_id).first()
        
        if not transaction:
            raise TransactionNotFoundError(f'Transaction not found: {transaction_id}')
        
        total_amount = transaction.amount + transaction.fee
        account_id = transaction.from_account_id or transaction.to_account_id
        
        return self.create_compensation(
            transaction_id=transaction_id,
            compensation_type=CompensationRecord.COMPENSATION_TYPE_REVERSAL,
            reason=reason,
            amount=total_amount,
            account_id=account_id,
            reason_code=reason_code,
            settlement_id=settlement_id
        )
    
    def create_refund_compensation(
        self,
        transaction_id: str,
        amount: Decimal,
        reason: str,
        reason_code: Optional[str] = None
    ) -> CompensationRecord:
        transaction = Transaction.query.filter_by(transaction_id=transaction_id).first()
        
        if not transaction:
            raise TransactionNotFoundError(f'Transaction not found: {transaction_id}')
        
        return self.create_compensation(
            transaction_id=transaction_id,
            compensation_type=CompensationRecord.COMPENSATION_TYPE_REFUND,
            reason=reason,
            amount=amount,
            account_id=transaction.to_account_id or transaction.from_account_id,
            reason_code=reason_code
        )
    
    def execute_compensation(self, compensation: CompensationRecord) -> bool:
        if compensation.status == CompensationRecord.COMPENSATION_STATUS_SUCCESS:
            return True
        
        if compensation.status == CompensationRecord.COMPENSATION_STATUS_PROCESSING:
            return False
        
        compensation.status = CompensationRecord.COMPENSATION_STATUS_PROCESSING
        compensation.processed_at = datetime.utcnow()
        db.session.flush()
        
        try:
            with tracing_service.span('execute_compensation', tags={
                'compensation_id': compensation.compensation_id,
                'transaction_id': compensation.transaction_id,
                'amount': str(compensation.amount)
            }):
                if compensation.compensation_type == CompensationRecord.COMPENSATION_TYPE_REVERSAL:
                    self._execute_reversal(compensation)
                elif compensation.compensation_type == CompensationRecord.COMPENSATION_TYPE_REFUND:
                    self._execute_refund(compensation)
                elif compensation.compensation_type == CompensationRecord.COMPENSATION_TYPE_ADJUSTMENT:
                    self._execute_adjustment(compensation)
                else:
                    raise CompensationError(
                        compensation.compensation_id,
                        f'未知的补偿类型: {compensation.compensation_type}'
                    )
                
                compensation.status = CompensationRecord.COMPENSATION_STATUS_SUCCESS
                compensation.completed_at = datetime.utcnow()
                
                outbox_service.create_notification_event(
                    user_id=0,
                    notification_type='compensation',
                    title='账户补偿通知',
                    content=f'您的账户已收到补偿: 金额 {compensation.amount} 元',
                    transaction_id=compensation.transaction_id,
                    trace_id=compensation.trace_id
                )
                
                db.session.commit()
                
                current_app.logger.info(
                    f'补偿执行成功: compensation_id={compensation.compensation_id}, '
                    f'transaction_id={compensation.transaction_id}'
                )
                
                return True
                
        except Exception as e:
            db.session.rollback()
            
            compensation.retry_count += 1
            compensation.error_message = str(e)
            
            if compensation.retry_count >= compensation.max_retry_count:
                compensation.status = CompensationRecord.COMPENSATION_STATUS_FAILED
                compensation.next_retry_at = None
            else:
                compensation.status = CompensationRecord.COMPENSATION_STATUS_FAILED
                retry_interval = self._calculate_retry_interval(compensation.retry_count)
                compensation.next_retry_at = datetime.utcnow() + timedelta(minutes=retry_interval)
            
            db.session.commit()
            
            current_app.logger.error(
                f'补偿执行失败: compensation_id={compensation.compensation_id}, '
                f'error={str(e)}, retry_count={compensation.retry_count}'
            )
            
            return False
    
    def _execute_reversal(self, compensation: CompensationRecord) -> None:
        transaction = Transaction.query.filter_by(
            transaction_id=compensation.transaction_id
        ).with_for_update(skip_locked=True).first()
        
        if not transaction:
            raise CompensationError(
                compensation.compensation_id,
                f'交易不存在: {compensation.transaction_id}'
            )
        
        if transaction.from_account_id:
            from_account = Account.query.filter_by(
                id=transaction.from_account_id
            ).with_for_update(skip_locked=True).first()
            
            if from_account:
                balance_before = from_account.balance
                from_account.balance += compensation.amount
                from_account.available_balance += compensation.amount
                
                self._create_journal_entry(
                    transaction_id=compensation.transaction_id,
                    account_id=from_account.id,
                    journal_type=TransactionJournal.JOURNAL_TYPE_REVERSAL,
                    amount=compensation.amount,
                    balance_before=balance_before,
                    balance_after=from_account.balance,
                    description=f'冲正补偿: {compensation.reason}',
                    compensation_id=compensation.compensation_id,
                    trace_id=compensation.trace_id
                )
        
        if transaction.to_account_id:
            to_account = Account.query.filter_by(
                id=transaction.to_account_id
            ).with_for_update(skip_locked=True).first()
            
            if to_account:
                balance_before = to_account.balance
                to_account.balance -= compensation.amount
                to_account.available_balance -= compensation.amount
                
                self._create_journal_entry(
                    transaction_id=compensation.transaction_id,
                    account_id=to_account.id,
                    journal_type=TransactionJournal.JOURNAL_TYPE_REVERSAL,
                    amount=compensation.amount,
                    balance_before=balance_before,
                    balance_after=to_account.balance,
                    description=f'冲正扣除: {compensation.reason}',
                    compensation_id=compensation.compensation_id,
                    trace_id=compensation.trace_id
                )
        
        transaction.transaction_status = 'reversed'
    
    def _execute_refund(self, compensation: CompensationRecord) -> None:
        to_account = Account.query.filter_by(
            id=compensation.account_id
        ).with_for_update(skip_locked=True).first()
        
        if not to_account:
            raise CompensationError(
                compensation.compensation_id,
                f'账户不存在: {compensation.account_id}'
            )
        
        balance_before = to_account.balance
        to_account.balance += compensation.amount
        to_account.available_balance += compensation.amount
        
        self._create_journal_entry(
            transaction_id=compensation.transaction_id,
            account_id=to_account.id,
            journal_type=TransactionJournal.JOURNAL_TYPE_CREDIT,
            amount=compensation.amount,
            balance_before=balance_before,
            balance_after=to_account.balance,
            description=f'退款补偿: {compensation.reason}',
            compensation_id=compensation.compensation_id,
            trace_id=compensation.trace_id
        )
    
    def _execute_adjustment(self, compensation: CompensationRecord) -> None:
        account = Account.query.filter_by(
            id=compensation.account_id
        ).with_for_update(skip_locked=True).first()
        
        if not account:
            raise CompensationError(
                compensation.compensation_id,
                f'账户不存在: {compensation.account_id}'
            )
        
        balance_before = account.balance
        account.balance += compensation.amount
        account.available_balance += compensation.amount
        
        journal_type = (
            TransactionJournal.JOURNAL_TYPE_CREDIT 
            if compensation.amount >= 0 
            else TransactionJournal.JOURNAL_TYPE_DEBIT
        )
        
        self._create_journal_entry(
            transaction_id=compensation.transaction_id,
            account_id=account.id,
            journal_type=journal_type,
            amount=abs(compensation.amount),
            balance_before=balance_before,
            balance_after=account.balance,
            description=f'调账补偿: {compensation.reason}',
            compensation_id=compensation.compensation_id,
            trace_id=compensation.trace_id
        )
    
    def _create_journal_entry(
        self,
        transaction_id: str,
        account_id: int,
        journal_type: str,
        amount: Decimal,
        balance_before: Decimal,
        balance_after: Decimal,
        description: str,
        compensation_id: str,
        trace_id: Optional[str] = None
    ) -> TransactionJournal:
        hash_value = self._generate_journal_hash(
            transaction_id=transaction_id,
            account_id=account_id,
            journal_type=journal_type,
            amount=amount,
            balance_before=balance_before,
            balance_after=balance_after,
            timestamp=datetime.utcnow()
        )
        
        journal = TransactionJournal(
            journal_id=TransactionJournal.generate_journal_id(),
            transaction_id=transaction_id,
            account_id=account_id,
            journal_type=journal_type,
            amount=amount,
            balance_before=balance_before,
            balance_after=balance_after,
            description=description,
            hash_value=hash_value,
            trace_id=trace_id
        )
        
        db.session.add(journal)
        return journal
    
    def _generate_journal_hash(
        self,
        transaction_id: str,
        account_id: int,
        journal_type: str,
        amount: Decimal,
        balance_before: Decimal,
        balance_after: Decimal,
        timestamp: datetime
    ) -> str:
        import hashlib
        
        content = (
            f'{transaction_id}:{account_id}:{journal_type}:{amount}:'
            f'{balance_before}:{balance_after}:{timestamp.isoformat()}'
        )
        
        return hashlib.sha256(content.encode()).hexdigest()
    
    def _calculate_retry_interval(self, retry_count: int) -> int:
        intervals = [1, 5, 15]
        if retry_count <= len(intervals):
            return intervals[retry_count - 1]
        return 30
    
    def get_pending_compensations(self, limit: int = 100) -> List[CompensationRecord]:
        now = datetime.utcnow()
        return CompensationRecord.query.filter(
            CompensationRecord.status.in_([
                CompensationRecord.COMPENSATION_STATUS_PENDING,
                CompensationRecord.COMPENSATION_STATUS_FAILED
            ]),
            CompensationRecord.retry_count < CompensationRecord.max_retry_count,
            db.or_(
                CompensationRecord.next_retry_at == None,
                CompensationRecord.next_retry_at <= now
            )
        ).order_by(
            CompensationRecord.next_retry_at.asc().nulls_first(),
            CompensationRecord.created_at.asc()
        ).limit(limit).all()
    
    def process_pending_compensations(self, limit: int = 100) -> Dict[str, Any]:
        compensations = self.get_pending_compensations(limit)
        
        success_count = 0
        fail_count = 0
        failed_ids = []
        
        for comp in compensations:
            try:
                if self.execute_compensation(comp):
                    success_count += 1
                else:
                    fail_count += 1
                    if comp.status == CompensationRecord.COMPENSATION_STATUS_FAILED:
                        failed_ids.append(comp.compensation_id)
            except Exception as e:
                current_app.logger.error(
                    f'处理补偿异常: compensation_id={comp.compensation_id}, error={str(e)}'
                )
                fail_count += 1
        
        return {
            'total_processed': len(compensations),
            'success_count': success_count,
            'fail_count': fail_count,
            'permanently_failed': failed_ids,
            'processed_at': datetime.utcnow().isoformat()
        }
    
    def get_compensation_status(self, compensation_id: str) -> Optional[Dict[str, Any]]:
        comp = CompensationRecord.query.filter_by(compensation_id=compensation_id).first()
        
        if not comp:
            return None
        
        return {
            'compensation_id': comp.compensation_id,
            'transaction_id': comp.transaction_id,
            'settlement_id': comp.settlement_id,
            'compensation_type': comp.compensation_type,
            'status': comp.status,
            'reason': comp.reason,
            'reason_code': comp.reason_code,
            'amount': str(comp.amount),
            'account_id': comp.account_id,
            'retry_count': comp.retry_count,
            'max_retry_count': comp.max_retry_count,
            'error_message': comp.error_message,
            'next_retry_at': comp.next_retry_at.isoformat() if comp.next_retry_at else None,
            'processed_at': comp.processed_at.isoformat() if comp.processed_at else None,
            'completed_at': comp.completed_at.isoformat() if comp.completed_at else None,
            'created_at': comp.created_at.isoformat()
        }
    
    def mark_as_manual(self, compensation_id: str, notes: str = '') -> bool:
        comp = CompensationRecord.query.filter_by(compensation_id=compensation_id).first()
        
        if not comp:
            return False
        
        comp.status = CompensationRecord.COMPENSATION_STATUS_MANUAL
        comp.error_message = f'人工处理: {notes}' if notes else '人工处理'
        db.session.commit()
        
        current_app.logger.warning(
            f'补偿标记为人工处理: compensation_id={compensation_id}, notes={notes}'
        )
        
        return True


compensation_service = CompensationService()
