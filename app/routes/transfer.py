from flask import Blueprint, request, jsonify, session
from flask_login import login_required, current_user
from flask import current_app
from app import db
from app.models import Account, Transaction
from app.services.transfer_service import TransferService, ReceiptService
from app.services.user_service import AuthService
from app.services.reconciliation_service import IdempotencyService
from app.utils.security import SecurityUtils, login_required_api
from app.utils.logger import AuditLogger, SecurityLogger
from app.utils.two_factor import TransferSecurityService
from decimal import Decimal

transfer = Blueprint('transfer', __name__)

@transfer.route('/idempotent-key', methods=['GET'])
@login_required_api
def get_idempotent_key():
    operation_type = request.args.get('operation_type', 'transfer')
    
    idempotent_key = IdempotencyService.create_idempotent_key(
        user_id=current_user.id,
        operation_type=operation_type
    )
    
    return jsonify({
        'success': True,
        'data': {
            'idempotent_key': idempotent_key,
            'expires_at': (datetime.utcnow() + timedelta(
                hours=current_app.config.get('IDEMPOTENT_KEY_EXPIRY_HOURS', 24)
            )).isoformat()
        }
    }), 200

from datetime import datetime, timedelta

@transfer.route('/initiate', methods=['POST'])
@login_required_api
def initiate_transfer():
    data = request.get_json() if request.is_json else request.form
    
    idempotent_key = data.get('idempotent_key')
    
    if idempotent_key:
        existing = IdempotencyService.validate_idempotent_key(
            idempotent_key=idempotent_key,
            user_id=current_user.id,
            operation_type='transfer'
        )
        
        if existing:
            import json
            if existing.result:
                try:
                    result = json.loads(existing.result)
                    return jsonify(result), 200 if result.get('success') else 400
                except:
                    pass
    
    from_account_id = data.get('from_account_id')
    to_account_number = data.get('to_account_number')
    amount = data.get('amount')
    description = data.get('description', '')
    transaction_type = data.get('transaction_type', 'transfer')
    is_real_time = data.get('is_real_time', True)
    
    if not from_account_id:
        accounts = Account.query.filter_by(user_id=current_user.id).limit(1).first()
        if accounts:
            from_account_id = accounts.id
        else:
            return jsonify({'success': False, 'error': '没有可用的账户'}), 400
    
    if not to_account_number:
        return jsonify({'success': False, 'error': '请输入收款账号'}), 400
    
    if not amount:
        return jsonify({'success': False, 'error': '请输入转账金额'}), 400
    
    try:
        if isinstance(amount, (int, float)):
            amount = Decimal(str(amount))
        elif isinstance(amount, str):
            amount = Decimal(amount)
        else:
            amount = Decimal(str(amount))
        
        if amount <= Decimal('0'):
            raise ValueError()
    except:
        return jsonify({'success': False, 'error': '请输入有效的转账金额'}), 400
    
    from_account = Account.query.filter_by(
        id=from_account_id,
        user_id=current_user.id
    ).first()
    
    if not from_account:
        return jsonify({'success': False, 'error': '转出账户不存在或无权访问'}), 404
    
    if from_account.status != 'active':
        return jsonify({'success': False, 'error': '转出账户已被冻结或注销'}), 400
    
    ip_address = SecurityUtils.get_client_ip()
    user_agent = request.user_agent.string if request.user_agent else None
    
    result, transaction = TransferService.initiate_transfer(
        from_account_id=from_account_id,
        to_account_number=to_account_number,
        amount=amount,
        description=description,
        transaction_type=transaction_type,
        is_real_time=is_real_time,
        ip_address=ip_address,
        user_agent=user_agent,
        idempotent_key=idempotent_key,
        user_id=current_user.id
    )
    
    if not result['success']:
        return jsonify(result), 400
    
    if result.get('needs_two_factor'):
        session['pending_transaction_id'] = transaction.transaction_id
        session['transfer_2fa_verified'] = False
        
        AuthService.generate_two_factor_code(current_user.id, 'transfer')
        
        result['message'] = '请输入验证码完成转账'
        result['two_factor_purpose'] = 'transfer'
        
        return jsonify(result), 200
    
    confirm_result = TransferService.confirm_transfer(
        transaction_id=transaction.transaction_id,
        two_factor_verified=False
    )
    
    return jsonify(confirm_result), 200 if confirm_result['success'] else 400

@transfer.route('/confirm', methods=['POST'])
@login_required_api
def confirm_transfer():
    data = request.get_json() if request.is_json else request.form
    
    transaction_id = data.get('transaction_id') or session.get('pending_transaction_id')
    verification_code = data.get('verification_code')
    two_factor_verified = data.get('two_factor_verified', False)
    
    if not transaction_id:
        return jsonify({'success': False, 'error': '缺少交易ID'}), 400
    
    transaction = Transaction.query.filter_by(
        transaction_id=transaction_id
    ).first()
    
    if not transaction:
        return jsonify({'success': False, 'error': '交易不存在'}), 404
    
    from_account = Account.query.get(transaction.from_account_id)
    if not from_account or from_account.user_id != current_user.id:
        return jsonify({'success': False, 'error': '无权操作此交易'}), 403
    
    if transaction.transaction_status != 'pending':
        return jsonify({
            'success': False, 
            'error': f'交易状态为 {transaction.transaction_status}，无法确认'
        }), 400
    
    if verification_code:
        verify_result = AuthService.verify_two_factor_code(
            current_user.id, verification_code, 'transfer'
        )
        
        if not verify_result['success']:
            return jsonify(verify_result), 400
        
        two_factor_verified = True
        session.pop('pending_transaction_id', None)
        session['transfer_2fa_verified'] = True
    
    result = TransferService.confirm_transfer(
        transaction_id=transaction_id,
        two_factor_verified=two_factor_verified
    )
    
    if result['success']:
        AuditLogger.log('transfer_confirm', 'transaction', transaction_id, 'success')
    else:
        AuditLogger.log('transfer_confirm', 'transaction', transaction_id, 'failure')
    
    return jsonify(result), 200 if result['success'] else 400

@transfer.route('/cancel', methods=['POST'])
@login_required_api
def cancel_transfer():
    data = request.get_json() if request.is_json else request.form
    transaction_id = data.get('transaction_id')
    
    if not transaction_id:
        return jsonify({'success': False, 'error': '缺少交易ID'}), 400
    
    result = TransferService.cancel_transfer(
        transaction_id=transaction_id,
        user_id=current_user.id
    )
    
    return jsonify(result), 200 if result['success'] else 400

@transfer.route('/status/<transaction_id>', methods=['GET'])
@login_required_api
def get_transfer_status(transaction_id):
    result = TransferService.get_transaction_status(
        transaction_id=transaction_id,
        user_id=current_user.id
    )
    
    return jsonify(result), 200 if result['success'] else 404

@transfer.route('/preview', methods=['POST'])
@login_required_api
def preview_transfer():
    data = request.get_json() if request.is_json else request.form
    
    from_account_id = data.get('from_account_id')
    to_account_number = data.get('to_account_number')
    amount = data.get('amount')
    
    if not from_account_id:
        accounts = Account.query.filter_by(user_id=current_user.id).limit(1).first()
        if accounts:
            from_account_id = accounts.id
        else:
            return jsonify({'success': False, 'error': '没有可用的账户'}), 400
    
    if not to_account_number or not amount:
        return jsonify({'success': False, 'error': '请输入收款账号和金额'}), 400
    
    try:
        if isinstance(amount, (int, float)):
            amount = Decimal(str(amount))
        elif isinstance(amount, str):
            amount = Decimal(amount)
        else:
            amount = Decimal(str(amount))
        
        if amount <= Decimal('0'):
            raise ValueError()
    except:
        return jsonify({'success': False, 'error': '请输入有效的转账金额'}), 400
    
    from_account = Account.query.filter_by(
        id=from_account_id,
        user_id=current_user.id
    ).first()
    
    if not from_account:
        return jsonify({'success': False, 'error': '转出账户不存在'}), 404
    
    to_account = Account.query.filter_by(account_number=to_account_number).first()
    
    is_interbank = to_account is None or to_account.bank_code != from_account.bank_code
    
    fee = current_app.config['Config'].calculate_fee(amount, is_interbank)
    total_amount = amount + fee
    
    can_transfer, msg = from_account.can_transfer(total_amount)
    
    return jsonify({
        'success': True,
        'data': {
            'from_account': {
                'id': from_account.id,
                'number': SecurityUtils.mask_sensitive_info(from_account.account_number, 'account'),
                'available_balance': from_account.available_balance
            },
            'to_account': {
                'number': SecurityUtils.mask_sensitive_info(to_account_number, 'account'),
                'exists': to_account is not None,
                'is_owner': to_account and to_account.user_id == current_user.id
            },
            'amount': amount,
            'fee': fee,
            'total_amount': total_amount,
            'is_interbank': is_interbank,
            'can_transfer': can_transfer,
            'error': msg,
            'limits': {
                'single_limit': from_account.single_transfer_limit,
                'daily_limit': from_account.daily_transfer_limit,
                'today_used': from_account.today_transferred
            }
        }
    }), 200

@transfer.route('/receipt/<transaction_id>', methods=['GET'])
@login_required_api
def get_receipt(transaction_id):
    transaction = Transaction.query.filter_by(
        transaction_id=transaction_id
    ).first()
    
    if not transaction:
        return jsonify({'success': False, 'error': '交易不存在'}), 404
    
    from_account = Account.query.get(transaction.from_account_id)
    to_account = Account.query.get(transaction.to_account_id)
    
    is_authorized = False
    if from_account and from_account.user_id == current_user.id:
        is_authorized = True
    if to_account and to_account.user_id == current_user.id:
        is_authorized = True
    
    if not is_authorized:
        return jsonify({'success': False, 'error': '无权查看此交易回单'}), 403
    
    if transaction.transaction_status != 'completed':
        return jsonify({
            'success': False, 
            'error': f'交易状态为 {transaction.transaction_status}，无法生成回单'
        }), 400
    
    receipt = ReceiptService.generate_receipt(transaction)
    
    AuditLogger.log('view_receipt', 'transaction', transaction_id, 'success')
    
    return jsonify({
        'success': True,
        'data': receipt
    }), 200

@transfer.route('/interbank/banks', methods=['GET'])
@login_required_api
def get_supported_banks():
    bank_config = current_app.config.get('BANK_CONFIG', {})
    
    banks = []
    for code, config in bank_config.items():
        if config.get('is_interbank', False):
            banks.append({
                'code': code,
                'name': config.get('name', f'银行{code}')
            })
    
    return jsonify({
        'success': True,
        'data': banks
    }), 200
