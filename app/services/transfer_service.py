from datetime import datetime, date, timedelta
from decimal import Decimal
from flask import current_app
from sqlalchemy.exc import SQLAlchemyError, OperationalError, IntegrityError
import json
import traceback
import hashlib
import uuid

from app import db
from app.models import (
    Account, 
    Transaction, 
    DailyLimit,
    TransactionJournal,
    InterbankSettlement,
    IdempotentKey
)
from app.exceptions import (
    BankBaseException,
    AccountNotFoundError,
    AccountInactiveError,
    InsufficientBalanceError,
    TransferLimitExceededError,
    OptimisticLockError,
    DistributedLockError,
    IdempotencyConflictError,
    TransactionNotFoundError,
    TransactionStatusError,
    InterbankSettlementError,
    RiskControlError,
    DatabaseTransactionError
)
from app.utils.security import SecurityUtils, risk_engine
from app.utils.two_factor import TransferSecurityService
from app.utils.logger import AuditLogger, SecurityLogger
from app.services.lock_service import distributed_lock_service
from app.services.outbox_service import outbox_service
from app.services.tracing_service import tracing_service
from app.services.compensation_service import compensation_service


class TransferService:
    
    MAX_OPTIMISTIC_LOCK_RETRIES = 3
    
    @classmethod
    def initiate_transfer(
        cls, 
        from_account_id, 
        to_account_number, 
        amount, 
        description='', 
        transaction_type='transfer', 
        is_real_time=True, 
        ip_address=None, 
        user_agent=None,
        idempotent_key=None, 
        user_id=None,
        trace_id=None
    ):
        transaction = None
        
        try:
            with tracing_service.span('initiate_transfer', trace_id=trace_id, tags={
                'from_account_id': from_account_id,
                'to_account_number': to_account_number,
                'amount': str(amount),
                'transaction_type': transaction_type
            }) as span_id:
                if idempotent_key and user_id:
                    with tracing_service.span('check_idempotency'):
                        cached_result = cls._check_and_get_idempotent(idempotent_key, user_id)
                        if cached_result:
                            tracing_service.add_tags(status='idempotent_hit')
                            return cached_result, None
                
                lock_key = f'account:{from_account_id}:transfer'
                
                with distributed_lock_service.lock(lock_key, timeout=30, raise_on_failure=False) as lock:
                    if not lock:
                        raise DistributedLockError(lock_key)
                    
                    from_account = Account.query.get(from_account_id)
                    if not from_account:
                        raise AccountNotFoundError(f'转出账户不存在: {from_account_id}')
                    
                    if from_account.status != 'active':
                        raise AccountInactiveError('转出账户已被冻结或注销')
                    
                    amount = cls._parse_amount(amount)
                    
                    if amount <= Decimal('0'):
                        raise ValueError('转账金额必须大于0')
                    
                    with tracing_service.span('validate_limits'):
                        can_transfer, msg = cls._validate_transfer_limits(from_account, amount)
                        if not can_transfer:
                            if '余额不足' in msg:
                                raise InsufficientBalanceError(amount, from_account.available_balance)
                            if '限额' in msg:
                                raise TransferLimitExceededError('转账', amount, from_account.daily_transfer_limit)
                            raise ValueError(msg)
                    
                    to_account = Account.query.filter_by(
                        account_number=to_account_number
                    ).first()
                    
                    is_interbank = to_account is None or to_account.bank_code != from_account.bank_code
                    
                    fee = cls._calculate_fee(amount, is_interbank)
                    total_amount = amount + fee
                    
                    if from_account.available_balance < total_amount:
                        raise InsufficientBalanceError(total_amount, from_account.available_balance)
                    
                    transaction_data = {
                        'user_id': from_account.user_id,
                        'from_account_id': from_account_id,
                        'to_account_number': to_account_number,
                        'amount': amount,
                        'is_interbank': is_interbank,
                        'ip_address': ip_address,
                        'user_agent': user_agent,
                        'timestamp': datetime.utcnow().isoformat()
                    }
                    
                    with tracing_service.span('risk_evaluation'):
                        risk_evaluation = risk_engine.evaluate_transaction_risk(transaction_data)
                    
                    needs_2fa = TransferSecurityService.requires_two_factor(
                        transaction_data, risk_evaluation
                    )
                    
                    transaction = Transaction(
                        transaction_id=Transaction.generate_transaction_id(),
                        from_account_id=from_account_id,
                        to_account_id=to_account.id if to_account else None,
                        from_account_number=from_account.account_number,
                        to_account_number=to_account_number,
                        from_bank_code=from_account.bank_code,
                        to_bank_code=to_account.bank_code if to_account else None,
                        amount=amount,
                        fee=fee,
                        transaction_type=transaction_type,
                        transaction_status='pending',
                        is_interbank=is_interbank,
                        is_real_time=is_real_time,
                        description=description,
                        reference_number=SecurityUtils.generate_transaction_reference(),
                        ip_address=ip_address,
                        risk_score=risk_evaluation['risk_score'],
                        risk_verified=False,
                        two_factor_verified=False,
                        trace_id=tracing_service.get_current_trace_id()
                    )
                    
                    if idempotent_key and user_id:
                        idempotent_record = IdempotentKey(
                            idempotent_key=idempotent_key,
                            user_id=user_id,
                            transaction_id=transaction.transaction_id,
                            status='processing',
                            expires_at=datetime.utcnow() + timedelta(
                                hours=current_app.config.get('IDEMPOTENT_KEY_EXPIRY_HOURS', 24)
                            )
                        )
                        db.session.add(idempotent_record)
                    
                    db.session.add(transaction)
                    
                    if risk_evaluation['should_block']:
                        transaction.transaction_status = 'blocked'
                        transaction.failure_reason = '高风险交易已被系统拦截'
                        db.session.commit()
                        
                        SecurityLogger.log_suspicious_transaction(
                            transaction=transaction,
                            risk_score=risk_evaluation['risk_score'],
                            risk_details=risk_evaluation['risk_details']
                        )
                        
                        result = {
                            'success': False,
                            'error': '交易被系统拦截，请联系客服',
                            'transaction_id': transaction.transaction_id,
                            'risk_level': risk_evaluation['risk_level']
                        }
                        
                        if idempotent_key and user_id:
                            cls._cache_idempotent_result(idempotent_key, user_id, result, 'failed')
                        
                        tracing_service.add_tags(status='blocked', risk_level=risk_evaluation['risk_level'])
                        
                        raise RiskControlError(
                            reason='高风险交易已被系统拦截',
                            risk_score=risk_evaluation['risk_score']
                        )
                    
                    outbox_service.create_transaction_created_event(
                        transaction_id=transaction.transaction_id,
                        from_account=from_account.account_number,
                        to_account=to_account_number,
                        amount=amount,
                        fee=fee,
                        transaction_type=transaction_type,
                        is_interbank=is_interbank,
                        trace_id=tracing_service.get_current_trace_id()
                    )
                    
                    db.session.commit()
                    
                    response = {
                        'success': True,
                        'transaction_id': transaction.transaction_id,
                        'reference_number': transaction.reference_number,
                        'amount': amount,
                        'fee': fee,
                        'total_amount': total_amount,
                        'needs_two_factor': needs_2fa,
                        'risk_level': risk_evaluation['risk_level'],
                        'risk_score': risk_evaluation['risk_score'],
                        'trace_id': tracing_service.get_current_trace_id(),
                        'message': '交易已创建' + ('，请完成双重验证' if needs_2fa else '')
                    }
                    
                    if needs_2fa:
                        response['two_factor_purpose'] = 'transfer'
                    else:
                        response['message'] = '交易正在处理中'
                    
                    if idempotent_key and user_id:
                        cls._cache_idempotent_result(idempotent_key, user_id, response, 'processing')
                    
                    tracing_service.add_tags(
                        status='initiated',
                        transaction_id=transaction.transaction_id,
                        total_amount=str(total_amount)
                    )
                    
                    return response, transaction
                
        except BankBaseException as e:
            current_app.logger.error(f'initiate_transfer business error: {str(e)}\n{traceback.format_exc()}')
            tracing_service.set_error(error_message=str(e))
            raise
        
        except Exception as e:
            current_app.logger.error(f'initiate_transfer error: {str(e)}\n{traceback.format_exc()}')
            
            if transaction:
                try:
                    transaction.transaction_status = 'failed'
                    transaction.failure_reason = str(e)
                    db.session.commit()
                except:
                    db.session.rollback()
            
            tracing_service.set_error(error_message=str(e))
            
            raise DatabaseTransactionError(operation='initiate_transfer', original_error=e)
    
    @classmethod
    def confirm_transfer(cls, transaction_id, two_factor_verified=False, trace_id=None):
        try:
            with tracing_service.span('confirm_transfer', trace_id=trace_id, tags={
                'transaction_id': transaction_id
            }) as span_id:
                
                if not db.session.is_active:
                    db.session.rollback()
                
                for retry_count in range(cls.MAX_OPTIMISTIC_LOCK_RETRIES):
                    try:
                        return cls._execute_confirm_transfer(
                            transaction_id, 
                            two_factor_verified,
                            retry_count
                        )
                    except OptimisticLockError:
                        tracing_service.add_log(
                            message=f'乐观锁冲突，重试 {retry_count + 1}/{cls.MAX_OPTIMISTIC_LOCK_RETRIES}',
                            retry_count=retry_count + 1
                        )
                        db.session.rollback()
                        continue
                
                raise OptimisticLockError(
                    entity='Transaction',
                    entity_id=transaction_id,
                    details={'retries': cls.MAX_OPTIMISTIC_LOCK_RETRIES}
                )
                
        except BankBaseException:
            raise
        
        except Exception as e:
            current_app.logger.error(
                f'confirm_transfer 外部异常: {str(e)}\n{traceback.format_exc()}'
            )
            try:
                db.session.rollback()
            except:
                pass
            
            tracing_service.set_error(error_message=str(e))
            
            raise DatabaseTransactionError(operation='confirm_transfer', original_error=e)
    
    @classmethod
    def _execute_confirm_transfer(
        cls, 
        transaction_id, 
        two_factor_verified=False,
        retry_count=0
    ):
        transaction = Transaction.query.filter_by(
            transaction_id=transaction_id
        ).with_for_update(skip_locked=True).first()
        
        if not transaction:
            raise TransactionNotFoundError(f'交易不存在: {transaction_id}')
        
        if transaction.transaction_status == 'completed':
            tracing_service.add_tags(status='already_completed')
            return {
                'success': True,
                'transaction_id': transaction.transaction_id,
                'status': 'completed',
                'completed_at': transaction.completed_at.isoformat() if transaction.completed_at else None
            }
        
        if transaction.transaction_status not in ['pending', 'processing']:
            raise TransactionStatusError(
                transaction_id=transaction_id,
                current_status=transaction.transaction_status,
                expected_status='pending/processing'
            )
        
        if two_factor_verified:
            transaction.two_factor_verified = True
        
        try:
            from_account = db.session.query(Account).filter(
                Account.id == transaction.from_account_id
            ).with_for_update(skip_locked=True).first()
        except OperationalError:
            db.session.rollback()
            raise OptimisticLockError(
                entity='Account',
                entity_id=str(transaction.from_account_id)
            )
        
        if not from_account:
            transaction.transaction_status = 'failed'
            transaction.failure_reason = '转出账户不存在'
            db.session.commit()
            raise AccountNotFoundError(f'转出账户不存在: {transaction.from_account_id}')
        
        total_amount = transaction.amount + transaction.fee
        
        if from_account.available_balance < total_amount:
            transaction.transaction_status = 'failed'
            transaction.failure_reason = '余额不足'
            db.session.commit()
            raise InsufficientBalanceError(total_amount, from_account.available_balance)
        
        if from_account.status != 'active':
            transaction.transaction_status = 'failed'
            transaction.failure_reason = '转出账户状态异常'
            db.session.commit()
            raise AccountInactiveError('转出账户已被冻结或注销')
        
        if retry_count > 0:
            expected_version = from_account.version
            from_account.lock_optimistic()
            
            version_check = db.session.query(Account).filter(
                Account.id == from_account.id,
                Account.version == expected_version
            ).update({
                'version': expected_version + 1
            }, synchronize_session=False)
            
            if version_check == 0:
                raise OptimisticLockError(
                    entity='Account',
                    entity_id=str(from_account.id)
                )
        
        transaction.transaction_status = 'processing'
        transaction.processed_at = datetime.utcnow()
        db.session.flush()
        
        try:
            with tracing_service.span('execute_transfer', tags={
                'is_interbank': transaction.is_interbank
            }):
                if transaction.is_interbank:
                    result = cls._execute_interbank_transfer(
                        transaction, from_account, total_amount
                    )
                else:
                    result = cls._execute_intra_transfer(
                        transaction, from_account, total_amount
                    )
            
            if result['success']:
                db.session.commit()
                
                idempotent_record = IdempotentKey.query.filter_by(
                    transaction_id=transaction.transaction_id
                ).first()
                if idempotent_record:
                    success_result = {
                        'success': True,
                        'transaction_id': transaction.transaction_id,
                        'status': 'completed'
                    }
                    cls._cache_idempotent_result(
                        idempotent_record.idempotent_key,
                        idempotent_record.user_id,
                        success_result,
                        'success'
                    )
                
                outbox_service.create_transaction_completed_event(
                    transaction_id=transaction.transaction_id,
                    trace_id=tracing_service.get_current_trace_id()
                )
                
                tracing_service.add_tags(status='success')
                
                return {
                    'success': True,
                    'transaction_id': transaction.transaction_id,
                    'status': 'completed',
                    'trace_id': tracing_service.get_current_trace_id(),
                    'completed_at': transaction.completed_at.isoformat() if transaction.completed_at else None
                }
            else:
                db.session.rollback()
                
                try:
                    transaction_refresh = Transaction.query.filter_by(
                        transaction_id=transaction_id
                    ).first()
                    if transaction_refresh:
                        transaction_refresh.transaction_status = 'failed'
                        transaction_refresh.failure_reason = result.get('error', '转账失败')
                        db.session.commit()
                        
                        outbox_service.create_transaction_failed_event(
                            transaction_id=transaction_id,
                            failure_reason=result.get('error', '转账失败'),
                            trace_id=tracing_service.get_current_trace_id()
                        )
                except:
                    db.session.rollback()
                
                tracing_service.add_tags(status='failed', error=result.get('error'))
                
                return {
                    'success': False,
                    'transaction_id': transaction_id,
                    'status': 'failed',
                    'trace_id': tracing_service.get_current_trace_id(),
                    'error': result.get('error', '转账失败')
                }
                
        except OptimisticLockError:
            raise
        
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(
                f'转账执行异常: {str(e)}\n{traceback.format_exc()}'
            )
            
            try:
                transaction_refresh = Transaction.query.filter_by(
                    transaction_id=transaction_id
                ).first()
                if transaction_refresh:
                    transaction_refresh.transaction_status = 'failed'
                    transaction_refresh.failure_reason = f'系统异常: {str(e)}'
                    db.session.commit()
                    
                    outbox_service.create_transaction_failed_event(
                        transaction_id=transaction_id,
                        failure_reason=f'系统异常: {str(e)}',
                        trace_id=tracing_service.get_current_trace_id()
                    )
            except:
                pass
            
            tracing_service.set_error(error_message=str(e))
            
            raise DatabaseTransactionError(operation='execute_transfer', original_error=e)
    
    @classmethod
    def _execute_intra_transfer(cls, transaction, from_account, total_amount):
        try:
            to_account = db.session.query(Account).filter(
                Account.id == transaction.to_account_id
            ).with_for_update(skip_locked=True).first()
            
            if not to_account:
                return {'success': False, 'error': '转入账户不存在'}
            
            if to_account.status != 'active':
                return {'success': False, 'error': '转入账户已被冻结或注销'}
            
            balance_before_from = from_account.balance
            balance_before_to = to_account.balance
            
            from_account.available_balance -= total_amount
            from_account.frozen_balance += total_amount
            db.session.flush()
            
            hash_debit = cls._generate_journal_hash(
                transaction_id=transaction.transaction_id,
                account_id=from_account.id,
                journal_type='debit',
                amount=transaction.amount,
                balance_before=balance_before_from,
                balance_after=from_account.balance - total_amount
            )
            
            journal_debit = TransactionJournal(
                journal_id=TransactionJournal.generate_journal_id(),
                transaction_id=transaction.transaction_id,
                account_id=from_account.id,
                journal_type='debit',
                amount=transaction.amount,
                balance_before=balance_before_from,
                balance_after=from_account.balance - total_amount,
                description=f'转账扣款 - {to_account.account_number}',
                hash_value=hash_debit,
                trace_id=transaction.trace_id
            )
            db.session.add(journal_debit)
            
            if transaction.fee > Decimal('0'):
                hash_fee = cls._generate_journal_hash(
                    transaction_id=transaction.transaction_id,
                    account_id=from_account.id,
                    journal_type='fee',
                    amount=transaction.fee,
                    balance_before=balance_before_from,
                    balance_after=from_account.balance - total_amount
                )
                
                journal_fee = TransactionJournal(
                    journal_id=TransactionJournal.generate_journal_id(),
                    transaction_id=transaction.transaction_id,
                    account_id=from_account.id,
                    journal_type='fee',
                    amount=transaction.fee,
                    balance_before=balance_before_from,
                    balance_after=from_account.balance - total_amount,
                    description='转账手续费',
                    hash_value=hash_fee,
                    trace_id=transaction.trace_id
                )
                db.session.add(journal_fee)
            
            from_account.frozen_balance -= total_amount
            from_account.balance -= total_amount
            
            to_account.balance += transaction.amount
            to_account.available_balance += transaction.amount
            
            hash_credit = cls._generate_journal_hash(
                transaction_id=transaction.transaction_id,
                account_id=to_account.id,
                journal_type='credit',
                amount=transaction.amount,
                balance_before=balance_before_to,
                balance_after=balance_before_to + transaction.amount
            )
            
            journal_credit = TransactionJournal(
                journal_id=TransactionJournal.generate_journal_id(),
                transaction_id=transaction.transaction_id,
                account_id=to_account.id,
                journal_type='credit',
                amount=transaction.amount,
                balance_before=balance_before_to,
                balance_after=balance_before_to + transaction.amount,
                description=f'转账入账 - {from_account.account_number}',
                hash_value=hash_credit,
                trace_id=transaction.trace_id
            )
            db.session.add(journal_credit)
            
            cls._update_daily_limit(from_account.id, transaction.amount)
            
            transaction.transaction_status = 'completed'
            transaction.completed_at = datetime.utcnow()
            
            AuditLogger.log_transaction(transaction, 'transfer', 'success')
            
            return {'success': True}
            
        except Exception as e:
            current_app.logger.error(
                f'_execute_intra_transfer error: {str(e)}\n{traceback.format_exc()}'
            )
            raise
    
    @classmethod
    def _execute_interbank_transfer(cls, transaction, from_account, total_amount):
        try:
            balance_before = from_account.balance
            
            from_account.available_balance -= total_amount
            from_account.frozen_balance += total_amount
            db.session.flush()
            
            hash_debit = cls._generate_journal_hash(
                transaction_id=transaction.transaction_id,
                account_id=from_account.id,
                journal_type='debit',
                amount=transaction.amount,
                balance_before=balance_before,
                balance_after=from_account.balance - total_amount
            )
            
            journal_debit = TransactionJournal(
                journal_id=TransactionJournal.generate_journal_id(),
                transaction_id=transaction.transaction_id,
                account_id=from_account.id,
                journal_type='debit',
                amount=transaction.amount,
                balance_before=balance_before,
                balance_after=from_account.balance - total_amount,
                description=f'跨行转账扣款 - {transaction.to_account_number}',
                hash_value=hash_debit,
                trace_id=transaction.trace_id
            )
            db.session.add(journal_debit)
            
            if transaction.fee > Decimal('0'):
                hash_fee = cls._generate_journal_hash(
                    transaction_id=transaction.transaction_id,
                    account_id=from_account.id,
                    journal_type='fee',
                    amount=transaction.fee,
                    balance_before=balance_before,
                    balance_after=from_account.balance - total_amount
                )
                
                journal_fee = TransactionJournal(
                    journal_id=TransactionJournal.generate_journal_id(),
                    transaction_id=transaction.transaction_id,
                    account_id=from_account.id,
                    journal_type='fee',
                    amount=transaction.fee,
                    balance_before=balance_before,
                    balance_after=from_account.balance - total_amount,
                    description='跨行转账手续费',
                    hash_value=hash_fee,
                    trace_id=transaction.trace_id
                )
                db.session.add(journal_fee)
            
            settlement = InterbankSettlement(
                settlement_id=InterbankSettlement.generate_settlement_id(),
                transaction_id=transaction.transaction_id,
                from_bank_code=transaction.from_bank_code,
                to_bank_code=transaction.to_bank_code,
                amount=transaction.amount,
                fee=transaction.fee,
                status=InterbankSettlement.SETTLEMENT_STATUS_PENDING,
                next_retry_at=datetime.utcnow() + timedelta(minutes=1)
            )
            db.session.add(settlement)
            db.session.flush()
            
            outbox_service.create_interbank_settlement_event(
                settlement_id=settlement.settlement_id,
                transaction_id=transaction.transaction_id,
                from_bank=transaction.from_bank_code,
                to_bank=transaction.to_bank_code,
                amount=transaction.amount,
                status='pending',
                trace_id=transaction.trace_id
            )
            
            cls._update_daily_limit(from_account.id, transaction.amount)
            
            if current_app.config.get('REAL_TIME_TRANSFER_ENABLED', True):
                real_time_result = cls._execute_real_time_settlement(
                    settlement, transaction, from_account, total_amount
                )
                
                if real_time_result['success']:
                    transaction.transaction_status = 'completed'
                    transaction.completed_at = datetime.utcnow()
                    
                    AuditLogger.log_transaction(transaction, 'transfer', 'success')
                    
                    return {'success': True}
                else:
                    if settlement.can_retry():
                        transaction.transaction_status = 'processing'
                        return {
                            'success': True,
                            'status': 'processing',
                            'message': '跨行转账处理中，请稍后查询状态'
                        }
                    else:
                        cls._reverse_interbank_transaction(
                            transaction, from_account, total_amount
                        )
                        
                        compensation_service.create_reversal_compensation(
                            transaction_id=transaction.transaction_id,
                            reason='跨行清算失败，自动冲正',
                            reason_code='INTERBANK_SETTLEMENT_FAILED',
                            settlement_id=settlement.settlement_id
                        )
                        
                        outbox_service.create_transaction_failed_event(
                            transaction_id=transaction.transaction_id,
                            failure_reason='跨行转账失败，资金已退回',
                            trace_id=transaction.trace_id
                        )
                        
                        return {'success': False, 'error': '跨行转账失败，资金已退回'}
            
            transaction.transaction_status = 'processing'
            
            return {
                'success': True,
                'status': 'processing',
                'message': '跨行转账已提交，等待清算'
            }
            
        except Exception as e:
            current_app.logger.error(
                f'_execute_interbank_transfer error: {str(e)}\n{traceback.format_exc()}'
            )
            raise
    
    @classmethod
    def _execute_real_time_settlement(cls, settlement, transaction, from_account, total_amount):
        try:
            settlement.status = InterbankSettlement.SETTLEMENT_STATUS_PROCESSING
            settlement.processed_at = datetime.utcnow()
            settlement.retry_count += 1
            db.session.flush()
            
            to_account = Account.query.filter_by(
                account_number=transaction.to_account_number
            ).first()
            
            if to_account and to_account.bank_code == transaction.to_bank_code:
                to_account_balance_before = to_account.balance
                
                from_account.frozen_balance -= total_amount
                from_account.balance -= total_amount
                
                to_account.balance += transaction.amount
                to_account.available_balance += transaction.amount
                
                hash_credit = cls._generate_journal_hash(
                    transaction_id=transaction.transaction_id,
                    account_id=to_account.id,
                    journal_type='credit',
                    amount=transaction.amount,
                    balance_before=to_account_balance_before,
                    balance_after=to_account_balance_before + transaction.amount
                )
                
                journal_credit = TransactionJournal(
                    journal_id=TransactionJournal.generate_journal_id(),
                    transaction_id=transaction.transaction_id,
                    account_id=to_account.id,
                    journal_type='credit',
                    amount=transaction.amount,
                    balance_before=to_account_balance_before,
                    balance_after=to_account_balance_before + transaction.amount,
                    description=f'跨行转账入账 - {from_account.account_number}',
                    hash_value=hash_credit,
                    trace_id=transaction.trace_id
                )
                db.session.add(journal_credit)
                
                settlement.status = InterbankSettlement.SETTLEMENT_STATUS_SUCCESS
                settlement.completed_at = datetime.utcnow()
                settlement.is_notified = True
                
                outbox_service.create_interbank_settlement_event(
                    settlement_id=settlement.settlement_id,
                    transaction_id=transaction.transaction_id,
                    from_bank=settlement.from_bank_code,
                    to_bank=settlement.to_bank_code,
                    amount=settlement.amount,
                    status='success',
                    trace_id=transaction.trace_id
                )
                
                return {'success': True}
            else:
                from_account.frozen_balance -= total_amount
                from_account.balance -= total_amount
                
                settlement.status = InterbankSettlement.SETTLEMENT_STATUS_PENDING
                settlement.external_reference = f'EXT_{transaction.transaction_id}'
                settlement.next_retry_at = datetime.utcnow() + timedelta(
                    hours=current_app.config.get('INTERBANK_CLEARING_INTERVAL_HOURS', 1)
                )
                
                return {
                    'success': True,
                    'status': 'pending',
                    'message': '跨行转账已提交，等待对方银行确认'
                }
                
        except Exception as e:
            current_app.logger.error(
                f'_execute_real_time_settlement error: {str(e)}\n{traceback.format_exc()}'
            )
            
            settlement.status = InterbankSettlement.SETTLEMENT_STATUS_FAILED
            settlement.error_message = str(e)
            
            if settlement.can_retry():
                settlement.next_retry_at = datetime.utcnow() + timedelta(
                    minutes=min(settlement.retry_count * 5, 30)
                )
            
            raise InterbankSettlementError(
                settlement_id=settlement.settlement_id,
                error_message=str(e)
            )
    
    @classmethod
    def _reverse_interbank_transaction(cls, transaction, from_account, total_amount):
        try:
            from_account.available_balance += total_amount
            from_account.frozen_balance -= total_amount
            
            hash_reversal = cls._generate_journal_hash(
                transaction_id=transaction.transaction_id,
                account_id=from_account.id,
                journal_type='reversal',
                amount=total_amount,
                balance_before=from_account.balance,
                balance_after=from_account.balance + total_amount
            )
            
            journal_reversal = TransactionJournal(
                journal_id=TransactionJournal.generate_journal_id(),
                transaction_id=transaction.transaction_id,
                account_id=from_account.id,
                journal_type='reversal',
                amount=total_amount,
                balance_before=from_account.balance,
                balance_after=from_account.balance + total_amount,
                description='转账失败，资金退回',
                hash_value=hash_reversal,
                trace_id=transaction.trace_id
            )
            db.session.add(journal_reversal)
            
            cls._reverse_daily_limit(from_account.id, transaction.amount)
            
        except Exception as e:
            current_app.logger.error(
                f'_reverse_interbank_transaction error: {str(e)}\n{traceback.format_exc()}'
            )
    
    @classmethod
    def _generate_journal_hash(
        cls,
        transaction_id: str,
        account_id: int,
        journal_type: str,
        amount: Decimal,
        balance_before: Decimal,
        balance_after: Decimal
    ) -> str:
        import hashlib
        
        content = (
            f'{transaction_id}:{account_id}:{journal_type}:{amount}:'
            f'{balance_before}:{balance_after}:{datetime.utcnow().isoformat()}'
        )
        
        return hashlib.sha256(content.encode()).hexdigest()
    
    @classmethod
    def _update_daily_limit(cls, account_id, amount):
        today = date.today()
        
        daily_limit = DailyLimit.query.filter_by(
            account_id=account_id,
            date=today
        ).with_for_update().first()
        
        if not daily_limit:
            daily_limit = DailyLimit(
                account_id=account_id,
                date=today,
                total_transferred=Decimal('0'),
                transaction_count=0
            )
            db.session.add(daily_limit)
            db.session.flush()
        
        daily_limit.total_transferred += amount
        daily_limit.transaction_count += 1
        
        account = Account.query.get(account_id)
        if account:
            account.today_transferred += amount
            account.last_transfer_date = today
    
    @classmethod
    def _reverse_daily_limit(cls, account_id, amount):
        today = date.today()
        
        daily_limit = DailyLimit.query.filter_by(
            account_id=account_id,
            date=today
        ).first()
        
        if daily_limit:
            daily_limit.total_transferred -= amount
            daily_limit.transaction_count -= 1
        
        account = Account.query.get(account_id)
        if account:
            account.today_transferred -= amount
    
    @classmethod
    def _validate_transfer_limits(cls, account, amount):
        if account.status != 'active':
            return False, '账户状态异常'
        
        if amount > account.single_transfer_limit:
            return False, f'单笔转账限额为{account.single_transfer_limit}元'
        
        today = date.today()
        if account.last_transfer_date != today:
            account.today_transferred = Decimal('0')
        
        if account.today_transferred + amount > account.daily_transfer_limit:
            remaining = account.daily_transfer_limit - account.today_transferred
            return False, f'今日转账限额剩余{remaining}元'
        
        return True, None
    
    @classmethod
    def _calculate_fee(cls, amount, is_interbank):
        return current_app.config['Config'].calculate_fee(amount, is_interbank)
    
    @classmethod
    def _parse_amount(cls, amount) -> Decimal:
        try:
            if isinstance(amount, (int, float)):
                return Decimal(str(amount))
            elif isinstance(amount, str):
                return Decimal(amount)
            elif isinstance(amount, Decimal):
                return amount
            else:
                raise ValueError(f'无效的金额格式: {type(amount)}')
        except (ValueError, TypeError) as e:
            raise ValueError(f'无效的金额格式: {str(e)}')
    
    @classmethod
    def _check_and_get_idempotent(cls, idempotent_key, user_id):
        if not idempotent_key:
            return None
        
        existing = IdempotentKey.query.filter_by(
            idempotent_key=idempotent_key,
            user_id=user_id
        ).first()
        
        if not existing:
            return None
        
        if existing.status == 'processing':
            raise IdempotencyConflictError(
                idempotent_key=idempotent_key,
                status='processing'
            )
        
        return cls._get_cached_idempotent_result(existing)
    
    @classmethod
    def _get_cached_idempotent_result(cls, idempotent_record):
        try:
            if idempotent_record.result:
                result = json.loads(idempotent_record.result)
                return result
        except:
            pass
        
        if idempotent_record.status == 'success':
            return {
                'success': True,
                'transaction_id': idempotent_record.transaction_id,
                'status': 'completed',
                'from_cache': True
            }
        elif idempotent_record.status == 'failed':
            return {
                'success': False,
                'error': '交易处理失败',
                'from_cache': True
            }
        else:
            return {
                'success': False,
                'error': '交易正在处理中，请稍后查询',
                'from_cache': True
            }
    
    @classmethod
    def _cache_idempotent_result(cls, idempotent_key, user_id, result, status):
        try:
            record = IdempotentKey.query.filter_by(
                idempotent_key=idempotent_key,
                user_id=user_id
            ).first()
            
            if record:
                record.status = status
                record.result = json.dumps(result, ensure_ascii=False, default=str)
                db.session.commit()
        except Exception as e:
            current_app.logger.error(f'cache idempotent result error: {str(e)}')
    
    @classmethod
    def get_transaction_status(cls, transaction_id, user_id=None):
        try:
            transaction = Transaction.query.filter_by(
                transaction_id=transaction_id
            ).first()
            
            if not transaction:
                raise TransactionNotFoundError(f'交易不存在: {transaction_id}')
            
            if user_id:
                from_account = Account.query.get(transaction.from_account_id)
                if not from_account or from_account.user_id != user_id:
                    to_account = Account.query.get(transaction.to_account_id)
                    if not to_account or to_account.user_id != user_id:
                        return {'success': False, 'error': '无权查看此交易'}
            
            return {
                'success': True,
                'transaction_id': transaction.transaction_id,
                'reference_number': transaction.reference_number,
                'from_account': SecurityUtils.mask_sensitive_info(
                    transaction.from_account_number, 'account'
                ),
                'to_account': SecurityUtils.mask_sensitive_info(
                    transaction.to_account_number, 'account'
                ),
                'amount': transaction.amount,
                'fee': transaction.fee,
                'total_amount': transaction.amount + transaction.fee,
                'status': transaction.transaction_status,
                'type': transaction.transaction_type,
                'is_interbank': transaction.is_interbank,
                'description': transaction.description,
                'failure_reason': transaction.failure_reason,
                'trace_id': transaction.trace_id,
                'created_at': transaction.created_at.isoformat(),
                'processed_at': transaction.processed_at.isoformat() if transaction.processed_at else None,
                'completed_at': transaction.completed_at.isoformat() if transaction.completed_at else None
            }
            
        except BankBaseException:
            raise
        
        except Exception as e:
            current_app.logger.error(f'get_transaction_status error: {str(e)}')
            return {'success': False, 'error': f'查询失败: {str(e)}'}
    
    @classmethod
    def cancel_transaction(cls, transaction_id, user_id):
        try:
            if not db.session.is_active:
                db.session.rollback()
            
            transaction = Transaction.query.filter_by(
                transaction_id=transaction_id
            ).with_for_update().first()
            
            if not transaction:
                raise TransactionNotFoundError(f'交易不存在: {transaction_id}')
            
            from_account = Account.query.get(transaction.from_account_id)
            if not from_account or from_account.user_id != user_id:
                return {'success': False, 'error': '无权操作此交易'}
            
            if transaction.transaction_status not in ['pending']:
                raise TransactionStatusError(
                    transaction_id=transaction_id,
                    current_status=transaction.transaction_status,
                    expected_status='pending'
                )
            
            transaction.transaction_status = 'cancelled'
            transaction.failure_reason = '用户主动取消'
            db.session.commit()
            
            AuditLogger.log_transaction(transaction, 'cancel', 'success')
            
            outbox_service.create_transaction_failed_event(
                transaction_id=transaction_id,
                failure_reason='用户主动取消',
                trace_id=tracing_service.get_current_trace_id()
            )
            
            return {
                'success': True,
                'transaction_id': transaction.transaction_id,
                'status': 'cancelled'
            }
            
        except BankBaseException:
            raise
        
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f'cancel_transaction error: {str(e)}')
            return {'success': False, 'error': f'取消失败: {str(e)}'}
    
    @classmethod
    def process_pending_settlements(cls):
        try:
            pending_settlements = InterbankSettlement.query.filter(
                InterbankSettlement.status.in_([
                    InterbankSettlement.SETTLEMENT_STATUS_PENDING,
                    InterbankSettlement.SETTLEMENT_STATUS_FAILED,
                    InterbankSettlement.SETTLEMENT_STATUS_TIMEOUT
                ]),
                InterbankSettlement.next_retry_at <= datetime.utcnow()
            ).all()
            
            processed_count = 0
            failed_count = 0
            
            for settlement in pending_settlements:
                try:
                    with tracing_service.span('process_settlement', tags={
                        'settlement_id': settlement.settlement_id,
                        'transaction_id': settlement.transaction_id
                    }):
                        transaction = Transaction.query.filter_by(
                            transaction_id=settlement.transaction_id
                        ).first()
                        
                        if not transaction:
                            continue
                        
                        from_account = Account.query.get(transaction.from_account_id)
                        if not from_account:
                            continue
                        
                        total_amount = transaction.amount + transaction.fee
                        
                        result = cls._execute_real_time_settlement(
                            settlement, transaction, from_account, total_amount
                        )
                        
                        if result['success']:
                            transaction.transaction_status = 'completed'
                            transaction.completed_at = datetime.utcnow()
                            processed_count += 1
                            
                            outbox_service.create_transaction_completed_event(
                                transaction_id=transaction.transaction_id
                            )
                        
                        db.session.commit()
                        
                except Exception as e:
                    current_app.logger.error(
                        f'process settlement {settlement.settlement_id} error: {str(e)}'
                    )
                    db.session.rollback()
                    failed_count += 1
                    
                    if not settlement.can_retry():
                        compensation_service.create_reversal_compensation(
                            transaction_id=settlement.transaction_id,
                            reason='跨行清算重试失败',
                            reason_code='SETTLEMENT_RETRY_FAILED',
                            settlement_id=settlement.settlement_id
                        )
            
            return {
                'success': True, 
                'processed_count': processed_count,
                'failed_count': failed_count
            }
            
        except Exception as e:
            current_app.logger.error(f'process_pending_settlements error: {str(e)}')
            return {'success': False, 'error': str(e)}


class ReceiptService:
    
    @classmethod
    def generate_receipt(cls, transaction):
        from app.utils.security import SecurityUtils
        
        if transaction.transaction_status != 'completed':
            return None
        
        receipt_data = {
            'receipt_id': f'RCP{transaction.transaction_id[3:]}',
            'transaction_id': transaction.transaction_id,
            'reference_number': transaction.reference_number,
            'transaction_type': cls._get_transaction_type_text(transaction),
            'from_account': SecurityUtils.mask_sensitive_info(
                transaction.from_account_number, 'account'
            ),
            'from_bank': cls._get_bank_name(transaction.from_bank_code),
            'to_account': SecurityUtils.mask_sensitive_info(
                transaction.to_account_number, 'account'
            ),
            'to_bank': cls._get_bank_name(transaction.to_bank_code),
            'amount': transaction.amount,
            'fee': transaction.fee,
            'total_amount': transaction.amount + transaction.fee,
            'currency': transaction.currency,
            'status': '交易成功',
            'description': transaction.description or '',
            'transaction_time': transaction.completed_at.isoformat() if transaction.completed_at 
                               else transaction.created_at.isoformat(),
            'print_time': datetime.utcnow().isoformat(),
            'is_interbank': transaction.is_interbank,
            'is_real_time': transaction.is_real_time,
            'trace_id': transaction.trace_id
        }
        
        receipt_data['verify_code'] = SecurityUtils.hash_data(
            f"{receipt_data['receipt_id']}{receipt_data['amount']}{receipt_data['transaction_time']}"
        )[:16]
        
        return receipt_data
    
    @staticmethod
    def _get_transaction_type_text(transaction):
        type_config = current_app.config.get('TRANSACTION_TYPE_CONFIG', {})
        return type_config.get(transaction.transaction_type, {}).get('name', '转账')
    
    @staticmethod
    def _get_bank_name(bank_code):
        return current_app.config['Config'].get_bank_name(bank_code)
