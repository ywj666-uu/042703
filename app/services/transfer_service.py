from datetime import datetime, date
from decimal import Decimal
from flask import current_app
from app import db
from app.models import Account, Transaction, DailyLimit
from app.utils.security import SecurityUtils, risk_engine
from app.utils.two_factor import TransferSecurityService
from app.utils.logger import AuditLogger, SecurityLogger

class TransferService:
    
    FEE_RATE = Decimal('0.001')
    MIN_FEE = Decimal('1.00')
    MAX_FEE = Decimal('50.00')
    
    @classmethod
    def initiate_transfer(cls, from_account_id, to_account_number, amount, 
                          description='', transaction_type='transfer', 
                          is_real_time=True, ip_address=None, user_agent=None):
        from app.models import User
        
        from_account = Account.query.get(from_account_id)
        if not from_account:
            return {'success': False, 'error': '转出账户不存在'}, None
        
        if from_account.status != 'active':
            return {'success': False, 'error': '转出账户已被冻结或注销'}, None
        
        amount = Decimal(str(amount))
        if amount <= Decimal('0'):
            return {'success': False, 'error': '转账金额必须大于0'}, None
        
        can_transfer, msg = from_account.can_transfer(amount)
        if not can_transfer:
            return {'success': False, 'error': msg}, None
        
        to_account = Account.query.filter_by(
            account_number=to_account_number
        ).first()
        
        is_interbank = to_account is None or to_account.bank_code != from_account.bank_code
        
        fee = cls._calculate_fee(amount, is_interbank)
        total_amount = amount + fee
        
        if from_account.available_balance < total_amount:
            return {'success': False, 'error': '余额不足（含手续费）'}, None
        
        transaction_data = {
            'user_id': from_account.user_id,
            'from_account_id': from_account_id,
            'to_account_number': to_account_number,
            'amount': float(amount),
            'is_interbank': is_interbank,
            'ip_address': ip_address,
            'user_agent': user_agent,
            'timestamp': datetime.utcnow().isoformat()
        }
        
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
            two_factor_verified=False
        )
        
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
            
            return {
                'success': False,
                'error': '交易被系统拦截，请联系客服',
                'transaction_id': transaction.transaction_id,
                'risk_level': risk_evaluation['risk_level']
            }, transaction
        
        db.session.commit()
        
        response = {
            'success': True,
            'transaction_id': transaction.transaction_id,
            'reference_number': transaction.reference_number,
            'amount': float(amount),
            'fee': float(fee),
            'total_amount': float(total_amount),
            'needs_two_factor': needs_2fa,
            'risk_level': risk_evaluation['risk_level'],
            'risk_score': risk_evaluation['risk_score'],
            'message': '交易已创建' + ('，请完成双重验证' if needs_2fa else '')
        }
        
        if needs_2fa:
            response['two_factor_purpose'] = 'transfer'
        else:
            response['message'] = '交易正在处理中'
        
        return response, transaction
    
    @classmethod
    def confirm_transfer(cls, transaction_id, two_factor_verified=False):
        transaction = Transaction.query.filter_by(
            transaction_id=transaction_id
        ).first()
        
        if not transaction:
            return {'success': False, 'error': '交易不存在'}
        
        if transaction.transaction_status != 'pending':
            return {
                'success': False, 
                'error': f'交易状态异常: {transaction.transaction_status}'
            }
        
        if two_factor_verified:
            transaction.two_factor_verified = True
        
        from_account = Account.query.get(transaction.from_account_id)
        to_account = Account.query.get(transaction.to_account_id) if transaction.to_account_id else None
        
        if not from_account:
            transaction.transaction_status = 'failed'
            transaction.failure_reason = '转出账户不存在'
            db.session.commit()
            return {'success': False, 'error': '转出账户不存在'}
        
        total_amount = transaction.amount + transaction.fee
        
        if from_account.available_balance < total_amount:
            transaction.transaction_status = 'failed'
            transaction.failure_reason = '余额不足'
            db.session.commit()
            return {'success': False, 'error': '余额不足'}
        
        transaction.transaction_status = 'processing'
        transaction.processed_at = datetime.utcnow()
        db.session.flush()
        
        from_account.available_balance -= total_amount
        from_account.frozen_balance += total_amount
        
        today = date.today()
        daily_limit = DailyLimit.query.filter_by(
            account_id=from_account.id,
            date=today
        ).first()
        
        if not daily_limit:
            daily_limit = DailyLimit(
                account_id=from_account.id,
                date=today,
                total_transferred=Decimal('0'),
                transaction_count=0
            )
            db.session.add(daily_limit)
        
        daily_limit.total_transferred += transaction.amount
        daily_limit.transaction_count += 1
        from_account.today_transferred += transaction.amount
        from_account.last_transfer_date = today
        
        db.session.flush()
        
        if transaction.is_interbank:
            result = cls._process_interbank_transfer(transaction, from_account, to_account)
        else:
            result = cls._process_intra_transfer(transaction, from_account, to_account)
        
        if result['success']:
            from_account.frozen_balance -= total_amount
            from_account.balance -= total_amount
            
            transaction.transaction_status = 'completed'
            transaction.completed_at = datetime.utcnow()
            
            AuditLogger.log_transaction(transaction, 'transfer', 'success')
        else:
            from_account.available_balance += total_amount
            from_account.frozen_balance -= total_amount
            
            daily_limit.total_transferred -= transaction.amount
            daily_limit.transaction_count -= 1
            from_account.today_transferred -= transaction.amount
            
            transaction.transaction_status = 'failed'
            transaction.failure_reason = result.get('error', '转账失败')
            
            AuditLogger.log_transaction(transaction, 'transfer', 'failure')
        
        db.session.commit()
        
        return {
            'success': result['success'],
            'transaction_id': transaction.transaction_id,
            'status': transaction.transaction_status,
            'completed_at': transaction.completed_at.isoformat() if transaction.completed_at else None,
            'error': result.get('error')
        }
    
    @classmethod
    def _process_intra_transfer(cls, transaction, from_account, to_account):
        if not to_account:
            return {'success': False, 'error': '转入账户不存在'}
        
        if to_account.status != 'active':
            return {'success': False, 'error': '转入账户已被冻结或注销'}
        
        to_account.balance += transaction.amount
        to_account.available_balance += transaction.amount
        
        return {'success': True}
    
    @classmethod
    def _process_interbank_transfer(cls, transaction, from_account, to_account):
        if to_account and to_account.bank_code == from_account.bank_code:
            to_account.balance += transaction.amount
            to_account.available_balance += transaction.amount
            return {'success': True}
        
        current_app.logger.info(
            f'处理跨行转账 - 交易ID: {transaction.transaction_id}, '
            f'金额: {transaction.amount}, '
            f'收款行: {transaction.to_bank_code}'
        )
        
        return {'success': True, 'message': '跨行转账已提交'}
    
    @classmethod
    def _calculate_fee(cls, amount, is_interbank):
        if not is_interbank:
            return Decimal('0')
        
        fee = amount * cls.FEE_RATE
        
        if fee < cls.MIN_FEE:
            fee = cls.MIN_FEE
        elif fee > cls.MAX_FEE:
            fee = cls.MAX_FEE
        
        return fee.quantize(Decimal('0.01'))
    
    @classmethod
    def get_transaction_status(cls, transaction_id, user_id=None):
        transaction = Transaction.query.filter_by(
            transaction_id=transaction_id
        ).first()
        
        if not transaction:
            return {'success': False, 'error': '交易不存在'}
        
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
            'amount': float(transaction.amount),
            'fee': float(transaction.fee),
            'total_amount': float(transaction.amount + transaction.fee),
            'status': transaction.transaction_status,
            'type': transaction.transaction_type,
            'is_interbank': transaction.is_interbank,
            'description': transaction.description,
            'failure_reason': transaction.failure_reason,
            'created_at': transaction.created_at.isoformat(),
            'processed_at': transaction.processed_at.isoformat() if transaction.processed_at else None,
            'completed_at': transaction.completed_at.isoformat() if transaction.completed_at else None
        }
    
    @classmethod
    def cancel_transaction(cls, transaction_id, user_id):
        transaction = Transaction.query.filter_by(
            transaction_id=transaction_id
        ).first()
        
        if not transaction:
            return {'success': False, 'error': '交易不存在'}
        
        from_account = Account.query.get(transaction.from_account_id)
        if not from_account or from_account.user_id != user_id:
            return {'success': False, 'error': '无权操作此交易'}
        
        if transaction.transaction_status not in ['pending']:
            return {'success': False, 'error': f'无法取消{transaction.transaction_status}状态的交易'}
        
        transaction.transaction_status = 'cancelled'
        transaction.failure_reason = '用户主动取消'
        db.session.commit()
        
        AuditLogger.log_transaction(transaction, 'cancel', 'success')
        
        return {
            'success': True,
            'transaction_id': transaction.transaction_id,
            'status': 'cancelled'
        }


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
            'amount': float(transaction.amount),
            'fee': float(transaction.fee),
            'total_amount': float(transaction.amount + transaction.fee),
            'currency': transaction.currency,
            'status': '交易成功',
            'description': transaction.description or '',
            'transaction_time': transaction.completed_at.isoformat() if transaction.completed_at 
                               else transaction.created_at.isoformat(),
            'print_time': datetime.utcnow().isoformat(),
            'is_interbank': transaction.is_interbank,
            'is_real_time': transaction.is_real_time
        }
        
        receipt_data['verify_code'] = SecurityUtils.hash_data(
            f"{receipt_data['receipt_id']}{receipt_data['amount']}{receipt_data['transaction_time']}"
        )[:16]
        
        return receipt_data
    
    @staticmethod
    def _get_transaction_type_text(transaction):
        type_map = {
            'transfer': '转账',
            'interbank_transfer': '跨行转账',
            'real_time_transfer': '实时转账',
            'deposit': '存款',
            'withdraw': '取款'
        }
        return type_map.get(transaction.transaction_type, '转账')
    
    @staticmethod
    def _get_bank_name(bank_code):
        bank_map = {
            '000001': '本行',
            '1021000': '中国工商银行',
            '1031000': '中国农业银行',
            '1041000': '中国银行',
            '1051000': '中国建设银行',
            '3012900': '交通银行',
            '3021000': '中信银行',
            '3031000': '中国光大银行',
            '3041000': '华夏银行',
            '3051000': '中国民生银行',
            '3065810': '广发银行',
            '3075840': '平安银行',
            '3085840': '招商银行',
            '3093910': '兴业银行',
            '3102900': '上海浦东发展银行'
        }
        return bank_map.get(bank_code, f'银行{bank_code}')
