from datetime import datetime, date, timedelta
from decimal import Decimal
from flask import current_app
from sqlalchemy import func, and_
import json
import traceback

from app import db
from app.models import (
    Account, 
    Transaction, 
    TransactionJournal,
    ReconciliationLog,
    ReconciliationRecord,
    DailyLimit
)
from app.utils.logger import AuditLogger, SecurityLogger


class ReconciliationService:
    
    @classmethod
    def run_daily_reconciliation(cls, reconciliation_date=None):
        if reconciliation_date is None:
            reconciliation_date = date.today() - timedelta(days=1)
        
        if isinstance(reconciliation_date, str):
            try:
                reconciliation_date = datetime.fromisoformat(reconciliation_date).date()
            except:
                return {'success': False, 'error': '无效的日期格式'}
        
        existing_log = ReconciliationLog.query.filter_by(
            reconciliation_date=reconciliation_date
        ).first()
        
        if existing_log:
            if existing_log.status == ReconciliationLog.RECONCILIATION_STATUS_SUCCESS:
                return {
                    'success': True,
                    'message': f'{reconciliation_date} 对账已完成',
                    'reconciliation_id': existing_log.reconciliation_id
                }
            elif existing_log.status == ReconciliationLog.RECONCILIATION_STATUS_PROCESSING:
                return {
                    'success': False,
                    'error': f'{reconciliation_date} 对账正在进行中'
                }
        
        recon_log = ReconciliationLog(
            reconciliation_id=ReconciliationLog.generate_reconciliation_id(),
            reconciliation_date=reconciliation_date,
            status=ReconciliationLog.RECONCILIATION_STATUS_PROCESSING,
            started_at=datetime.utcnow()
        )
        db.session.add(recon_log)
        db.session.commit()
        
        try:
            result = cls._execute_reconciliation(recon_log, reconciliation_date)
            
            if result['success']:
                recon_log.status = ReconciliationLog.RECONCILIATION_STATUS_SUCCESS
            elif result.get('has_discrepancy'):
                recon_log.status = ReconciliationLog.RECONCILIATION_STATUS_DISCREPANCY
            else:
                recon_log.status = ReconciliationLog.RECONCILIATION_STATUS_FAILED
                recon_log.error_message = result.get('error', '对账失败')
            
            recon_log.completed_at = datetime.utcnow()
            db.session.commit()
            
            return {
                'success': result['success'],
                'reconciliation_id': recon_log.reconciliation_id,
                'reconciliation_date': str(reconciliation_date),
                'status': recon_log.status,
                'summary': {
                    'total_transactions': recon_log.total_transactions,
                    'total_amount': recon_log.total_amount or Decimal('0'),
                    'matched_transactions': recon_log.matched_transactions,
                    'matched_amount': recon_log.matched_amount or Decimal('0'),
                    'unmatched_transactions': recon_log.unmatched_transactions,
                    'unmatched_amount': recon_log.unmatched_amount or Decimal('0'),
                    'discrepancy_count': recon_log.discrepancy_count,
                    'discrepancy_amount': recon_log.discrepancy_amount or Decimal('0')
                }
            }
            
        except Exception as e:
            current_app.logger.error(
                f'Daily reconciliation error: {str(e)}\n{traceback.format_exc()}'
            )
            recon_log.status = ReconciliationLog.RECONCILIATION_STATUS_FAILED
            recon_log.error_message = str(e)
            recon_log.completed_at = datetime.utcnow()
            db.session.commit()
            
            return {'success': False, 'error': f'对账失败: {str(e)}'}
    
    @classmethod
    def _execute_reconciliation(cls, recon_log, reconciliation_date):
        try:
            start_datetime = datetime.combine(reconciliation_date, datetime.min.time())
            end_datetime = datetime.combine(reconciliation_date + timedelta(days=1), datetime.min.time())
            
            transactions = Transaction.query.filter(
                Transaction.created_at >= start_datetime,
                Transaction.created_at < end_datetime,
                Transaction.transaction_status.in_(['completed', 'processing', 'failed'])
            ).all()
            
            total_amount = Decimal('0')
            matched_count = 0
            matched_amount = Decimal('0')
            unmatched_count = 0
            unmatched_amount = Decimal('0')
            discrepancy_count = 0
            discrepancy_amount = Decimal('0')
            
            for transaction in transactions:
                total_amount += transaction.amount
                
                journals = TransactionJournal.query.filter_by(
                    transaction_id=transaction.transaction_id
                ).all()
                
                if not journals:
                    unmatched_count += 1
                    unmatched_amount += transaction.amount
                    
                    record = ReconciliationRecord(
                        reconciliation_log_id=recon_log.id,
                        transaction_id=transaction.transaction_id,
                        record_type='debit' if transaction.from_account_id else 'credit',
                        amount=transaction.amount,
                        match_status=ReconciliationRecord.MATCH_STATUS_UNMATCHED,
                        discrepancy_type='missing_journal',
                        discrepancy_description='交易缺少对应的日记账分录'
                    )
                    db.session.add(record)
                    continue
                
                is_consistent = cls._verify_journal_consistency(transaction, journals)
                
                if is_consistent:
                    matched_count += 1
                    matched_amount += transaction.amount
                    
                    record = ReconciliationRecord(
                        reconciliation_log_id=recon_log.id,
                        transaction_id=transaction.transaction_id,
                        record_type='debit' if transaction.from_account_id else 'credit',
                        amount=transaction.amount,
                        match_status=ReconciliationRecord.MATCH_STATUS_MATCHED
                    )
                    db.session.add(record)
                else:
                    discrepancy_count += 1
                    discrepancy_amount += transaction.amount
                    
                    record = ReconciliationRecord(
                        reconciliation_log_id=recon_log.id,
                        transaction_id=transaction.transaction_id,
                        record_type='debit' if transaction.from_account_id else 'credit',
                        amount=transaction.amount,
                        match_status=ReconciliationRecord.MATCH_STATUS_DISCREPANCY,
                        discrepancy_type='amount_mismatch',
                        discrepancy_description='交易金额与日记账金额不一致'
                    )
                    db.session.add(record)
            
            cls._verify_account_balances(recon_log, reconciliation_date)
            
            recon_log.total_transactions = len(transactions)
            recon_log.total_amount = total_amount
            recon_log.matched_transactions = matched_count
            recon_log.matched_amount = matched_amount
            recon_log.unmatched_transactions = unmatched_count
            recon_log.unmatched_amount = unmatched_amount
            recon_log.discrepancy_count = discrepancy_count
            recon_log.discrepancy_amount = discrepancy_amount
            
            db.session.flush()
            
            if discrepancy_count > 0 or unmatched_count > 0:
                current_app.logger.warning(
                    f'Reconciliation discrepancy detected for {reconciliation_date}: '
                    f'{discrepancy_count} discrepancies, {unmatched_count} unmatched'
                )
                
                SecurityLogger.log(
                    'reconciliation_discrepancy',
                    'high',
                    {
                        'date': str(reconciliation_date),
                        'discrepancy_count': discrepancy_count,
                        'unmatched_count': unmatched_count
                    },
                    is_suspicious=True,
                    risk_score=50
                )
                
                return {
                    'success': True,
                    'has_discrepancy': True
                }
            
            return {'success': True, 'has_discrepancy': False}
            
        except Exception as e:
            current_app.logger.error(
                f'_execute_reconciliation error: {str(e)}\n{traceback.format_exc()}'
            )
            raise
    
    @classmethod
    def _verify_journal_consistency(cls, transaction, journals):
        try:
            total_debit = sum(j.amount for j in journals if j.journal_type in ['debit', 'fee'])
            total_credit = sum(j.amount for j in journals if j.journal_type == 'credit')
            
            expected_debit = transaction.amount + transaction.fee
            
            if abs(total_debit - expected_debit) > Decimal('0.01'):
                current_app.logger.warning(
                    f'Journal debit mismatch for transaction {transaction.transaction_id}: '
                    f'expected {expected_debit}, actual {total_debit}'
                )
                return False
            
            if transaction.transaction_status == 'completed' and total_credit > 0:
                if abs(total_credit - transaction.amount) > Decimal('0.01'):
                    current_app.logger.warning(
                        f'Journal credit mismatch for transaction {transaction.transaction_id}: '
                        f'expected {transaction.amount}, actual {total_credit}'
                    )
                    return False
            
            for journal in journals:
                if journal.journal_type in ['debit', 'fee']:
                    expected_balance_after = journal.balance_before - journal.amount
                    if abs(journal.balance_after - expected_balance_after) > Decimal('0.01'):
                        current_app.logger.warning(
                            f'Journal balance mismatch for transaction {transaction.transaction_id}: '
                            f'expected {expected_balance_after}, actual {journal.balance_after}'
                        )
                        return False
                elif journal.journal_type == 'credit':
                    expected_balance_after = journal.balance_before + journal.amount
                    if abs(journal.balance_after - expected_balance_after) > Decimal('0.01'):
                        current_app.logger.warning(
                            f'Journal balance mismatch for transaction {transaction.transaction_id}: '
                            f'expected {expected_balance_after}, actual {journal.balance_after}'
                        )
                        return False
            
            return True
            
        except Exception as e:
            current_app.logger.error(
                f'_verify_journal_consistency error: {str(e)}\n{traceback.format_exc()}'
            )
            return False
    
    @classmethod
    def _verify_account_balances(cls, recon_log, reconciliation_date):
        try:
            accounts = Account.query.all()
            
            for account in accounts:
                journals = TransactionJournal.query.filter_by(
                    account_id=account.id
                ).order_by(TransactionJournal.created_at).all()
                
                if not journals:
                    continue
                
                calculated_balance = Decimal('0')
                last_journal = journals[-1]
                
                for journal in journals:
                    if journal.journal_type in ['debit', 'fee']:
                        calculated_balance -= journal.amount
                    elif journal.journal_type == 'credit':
                        calculated_balance += journal.amount
                    elif journal.journal_type == 'reversal':
                        calculated_balance += journal.amount
                
                if abs(account.balance - last_journal.balance_after) > Decimal('0.01'):
                    current_app.logger.warning(
                        f'Account balance mismatch for account {account.account_number}: '
                        f'account balance {account.balance}, last journal after {last_journal.balance_after}'
                    )
                    
                    record = ReconciliationRecord(
                        reconciliation_log_id=recon_log.id,
                        transaction_id=None,
                        record_type='debit',
                        amount=abs(account.balance - last_journal.balance_after),
                        match_status=ReconciliationRecord.MATCH_STATUS_DISCREPANCY,
                        discrepancy_type='account_balance_mismatch',
                        discrepancy_description=f'账户余额与日记账不一致: {account.account_number}'
                    )
                    db.session.add(record)
                    
                    recon_log.discrepancy_count += 1
                    recon_log.discrepancy_amount += abs(account.balance - last_journal.balance_after)
            
        except Exception as e:
            current_app.logger.error(
                f'_verify_account_balances error: {str(e)}\n{traceback.format_exc()}'
            )
    
    @classmethod
    def get_reconciliation_status(cls, reconciliation_id):
        recon_log = ReconciliationLog.query.filter_by(
            reconciliation_id=reconciliation_id
        ).first()
        
        if not recon_log:
            return {'success': False, 'error': '对账记录不存在'}
        
        records = ReconciliationRecord.query.filter_by(
            reconciliation_log_id=recon_log.id
        ).all()
        
        discrepancy_records = []
        for record in records:
            if record.match_status != ReconciliationRecord.MATCH_STATUS_MATCHED:
                discrepancy_records.append({
                    'id': record.id,
                    'transaction_id': record.transaction_id,
                    'record_type': record.record_type,
                    'amount': record.amount,
                    'match_status': record.match_status,
                    'discrepancy_type': record.discrepancy_type,
                    'discrepancy_description': record.discrepancy_description,
                    'is_resolved': record.is_resolved,
                    'resolved_at': record.resolved_at.isoformat() if record.resolved_at else None,
                    'resolved_by': record.resolved_by
                })
        
        return {
            'success': True,
            'data': {
                'reconciliation_id': recon_log.reconciliation_id,
                'reconciliation_date': str(recon_log.reconciliation_date),
                'status': recon_log.status,
                'summary': {
                    'total_transactions': recon_log.total_transactions,
                    'total_amount': recon_log.total_amount or Decimal('0'),
                    'matched_transactions': recon_log.matched_transactions,
                    'matched_amount': recon_log.matched_amount or Decimal('0'),
                    'unmatched_transactions': recon_log.unmatched_transactions,
                    'unmatched_amount': recon_log.unmatched_amount or Decimal('0'),
                    'discrepancy_count': recon_log.discrepancy_count,
                    'discrepancy_amount': recon_log.discrepancy_amount or Decimal('0')
                },
                'discrepancies': discrepancy_records,
                'started_at': recon_log.started_at.isoformat() if recon_log.started_at else None,
                'completed_at': recon_log.completed_at.isoformat() if recon_log.completed_at else None
            }
        }
    
    @classmethod
    def resolve_discrepancy(cls, record_id, resolved_by, resolution_notes=''):
        record = ReconciliationRecord.query.get(record_id)
        
        if not record:
            return {'success': False, 'error': '差异记录不存在'}
        
        if record.is_resolved:
            return {'success': False, 'error': '差异已处理'}
        
        record.is_resolved = True
        record.resolved_at = datetime.utcnow()
        record.resolved_by = resolved_by
        record.resolution_notes = resolution_notes
        
        db.session.commit()
        
        AuditLogger.log(
            'resolve_discrepancy',
            'reconciliation',
            str(record_id),
            'success'
        )
        
        return {
            'success': True,
            'message': '差异已标记为已处理'
        }


class IdempotencyService:
    
    @staticmethod
    def generate_idempotent_key(user_id, operation_type):
        from app.utils.security import SecurityUtils
        
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        random_part = SecurityUtils.generate_token(16)
        
        return f'{operation_type}_{user_id}_{timestamp}_{random_part}'
    
    @staticmethod
    def validate_idempotent_key(idempotent_key, user_id, operation_type=None):
        from app.models import IdempotentKey
        
        if not idempotent_key:
            return None
        
        key_parts = idempotent_key.split('_')
        
        if len(key_parts) >= 2 and operation_type:
            if key_parts[0] != operation_type:
                return None
        
        existing = IdempotentKey.query.filter_by(
            idempotent_key=idempotent_key,
            user_id=user_id
        ).first()
        
        return existing
    
    @staticmethod
    def create_idempotent_key(user_id, operation_type, transaction_id=None):
        from app.models import IdempotentKey
        from app import db
        
        idempotent_key = IdempotencyService.generate_idempotent_key(user_id, operation_type)
        
        record = IdempotentKey(
            idempotent_key=idempotent_key,
            user_id=user_id,
            transaction_id=transaction_id,
            status='pending',
            expires_at=datetime.utcnow() + timedelta(
                hours=current_app.config.get('IDEMPOTENT_KEY_EXPIRY_HOURS', 24)
            )
        )
        db.session.add(record)
        db.session.commit()
        
        return idempotent_key
    
    @staticmethod
    def update_idempotent_key_status(idempotent_key, status, result=None):
        from app.models import IdempotentKey
        from app import db
        import json
        
        record = IdempotentKey.query.filter_by(
            idempotent_key=idempotent_key
        ).first()
        
        if not record:
            return False
        
        record.status = status
        if result:
            record.result = json.dumps(result, ensure_ascii=False, default=str)
        
        db.session.commit()
        return True
    
    @staticmethod
    def cleanup_expired_keys():
        from app.models import IdempotentKey
        from app import db
        
        expired = IdempotentKey.query.filter(
            IdempotentKey.expires_at <= datetime.utcnow()
        ).delete()
        
        db.session.commit()
        
        current_app.logger.info(f'Cleaned up {expired} expired idempotent keys')
        
        return expired
