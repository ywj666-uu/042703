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


from app.services.risk_engine_service import advanced_risk_engine
from app.services.mfa_service import mfa_service, transfer_mfa_helper
from app.services.payee_whitelist_service import payee_whitelist_service
from app.services.virtual_account_service import virtual_account_service
from app.services.exchange_rate_service import (
    exchange_rate_service,
    currency_conversion_service,
    cross_border_transfer_service
)


@transfer.route('/risk/evaluate', methods=['POST'])
@login_required_api
def evaluate_risk():
    data = request.get_json() if request.is_json else request.form
    
    from_account_id = data.get('from_account_id')
    to_account_number = data.get('to_account_number')
    amount = data.get('amount')
    
    if not amount:
        return jsonify({'success': False, 'error': '请输入转账金额'}), 400
    
    try:
        if isinstance(amount, (int, float)):
            amount = Decimal(str(amount))
        elif isinstance(amount, str):
            amount = Decimal(amount)
        else:
            amount = Decimal(str(amount))
    except:
        return jsonify({'success': False, 'error': '请输入有效的转账金额'}), 400
    
    if not from_account_id:
        accounts = Account.query.filter_by(user_id=current_user.id).limit(1).first()
        if accounts:
            from_account_id = accounts.id
    
    ip_address = SecurityUtils.get_client_ip()
    user_agent = request.user_agent.string if request.user_agent else None
    
    transaction_data = {
        'user_id': current_user.id,
        'from_account_id': from_account_id,
        'to_account_number': to_account_number,
        'amount': amount,
        'ip_address': ip_address,
        'user_agent': user_agent,
        'hour': datetime.utcnow().hour
    }
    
    result = advanced_risk_engine.evaluate_transaction_risk(transaction_data)
    
    return jsonify({
        'success': True,
        'data': result
    }), 200


@transfer.route('/risk/user-summary', methods=['GET'])
@login_required_api
def get_user_risk_summary():
    summary = advanced_risk_engine.get_user_risk_summary(current_user.id)
    
    return jsonify({
        'success': True,
        'data': summary
    }), 200


@transfer.route('/mfa/send-code', methods=['POST'])
@login_required_api
def send_mfa_code():
    data = request.get_json() if request.is_json else request.form
    
    purpose = data.get('purpose', 'transfer')
    method = data.get('method', 'sms')
    transaction_id = data.get('transaction_id')
    
    ip_address = SecurityUtils.get_client_ip()
    user_agent = request.user_agent.string if request.user_agent else None
    
    context = {}
    if transaction_id:
        context['transaction_id'] = transaction_id
    
    result = mfa_service.generate_verification(
        user_id=current_user.id,
        purpose=purpose,
        method=method,
        transaction_id=transaction_id,
        context=context,
        ip_address=ip_address,
        user_agent=user_agent
    )
    
    return jsonify(result), 200 if result.get('success') else 400


@transfer.route('/mfa/verify', methods=['POST'])
@login_required_api
def verify_mfa():
    data = request.get_json() if request.is_json else request.form
    
    verification_id = data.get('verification_id')
    code = data.get('code')
    transaction_id = data.get('transaction_id')
    
    if not code:
        return jsonify({'success': False, 'error': '请输入验证码'}), 400
    
    if transaction_id and not verification_id:
        success, message, verification = transfer_mfa_helper.verify_transfer_mfa_without_id(
            user_id=current_user.id,
            transaction_id=transaction_id,
            code=code
        )
    elif verification_id:
        success, message, verification = mfa_service.verify(
            user_id=current_user.id,
            verification_id=verification_id,
            code=code
        )
    else:
        return jsonify({'success': False, 'error': '缺少必要参数'}), 400
    
    result = {
        'success': success,
        'message': message
    }
    
    if verification and verification.transaction_id:
        result['transaction_id'] = verification.transaction_id
    
    return jsonify(result), 200 if success else 400


@transfer.route('/mfa/status', methods=['GET'])
@login_required_api
def get_mfa_status():
    status = mfa_service.get_user_mfa_status(current_user)
    
    return jsonify({
        'success': True,
        'data': status
    }), 200


@transfer.route('/mfa/available-methods', methods=['GET'])
@login_required_api
def get_available_mfa_methods():
    methods = mfa_service.get_available_methods(current_user)
    
    return jsonify({
        'success': True,
        'data': methods
    }), 200


@transfer.route('/payees', methods=['GET'])
@login_required_api
def get_payees():
    status = request.args.get('status')
    
    payees = payee_whitelist_service.get_user_payees(
        user_id=current_user.id,
        status=status
    )
    
    summary = payee_whitelist_service.get_user_payee_summary(current_user.id)
    
    return jsonify({
        'success': True,
        'data': payees,
        'summary': summary
    }), 200


@transfer.route('/payees', methods=['POST'])
@login_required_api
def add_payee():
    data = request.get_json() if request.is_json else request.form
    
    payee_account_number = data.get('payee_account_number')
    payee_name = data.get('payee_name', '')
    payee_bank_code = data.get('payee_bank_code')
    alias = data.get('alias')
    
    if not payee_account_number:
        return jsonify({'success': False, 'error': '请输入收款账号'}), 400
    
    if not payee_name:
        return jsonify({'success': False, 'error': '请输入收款人姓名'}), 400
    
    existing = payee_whitelist_service.get_payee_detail(
        user_id=current_user.id,
        payee_account_number=payee_account_number
    )
    
    if existing:
        return jsonify({
            'success': False,
            'error': '该收款人已存在',
            'data': existing
        }), 400
    
    payee = payee_whitelist_service.get_or_create_whitelist_entry(
        user_id=current_user.id,
        payee_account_number=payee_account_number,
        payee_name=payee_name,
        payee_bank_code=payee_bank_code,
        alias=alias
    )
    
    detail = payee_whitelist_service.get_payee_detail(
        user_id=current_user.id,
        whitelist_id=payee.whitelist_id
    )
    
    return jsonify({
        'success': True,
        'message': '收款人添加成功',
        'data': detail
    }), 201


@transfer.route('/payees/<whitelist_id>', methods=['GET'])
@login_required_api
def get_payee_detail(whitelist_id):
    detail = payee_whitelist_service.get_payee_detail(
        user_id=current_user.id,
        whitelist_id=whitelist_id
    )
    
    if not detail:
        return jsonify({'success': False, 'error': '收款人不存在'}), 404
    
    return jsonify({
        'success': True,
        'data': detail
    }), 200


@transfer.route('/payees/<whitelist_id>', methods=['PUT'])
@login_required_api
def update_payee(whitelist_id):
    data = request.get_json() if request.is_json else request.form
    
    alias = data.get('alias')
    
    if alias is not None:
        success, message = payee_whitelist_service.update_payee_alias(
            user_id=current_user.id,
            whitelist_id=whitelist_id,
            alias=alias
        )
        
        if not success:
            return jsonify({'success': False, 'error': message}), 400
    
    detail = payee_whitelist_service.get_payee_detail(
        user_id=current_user.id,
        whitelist_id=whitelist_id
    )
    
    return jsonify({
        'success': True,
        'message': '更新成功',
        'data': detail
    }), 200


@transfer.route('/payees/<whitelist_id>', methods=['DELETE'])
@login_required_api
def delete_payee(whitelist_id):
    success, message = payee_whitelist_service.delete_payee(
        user_id=current_user.id,
        whitelist_id=whitelist_id
    )
    
    if not success:
        return jsonify({'success': False, 'error': message}), 400
    
    return jsonify({
        'success': True,
        'message': message
    }), 200


@transfer.route('/payees/cooldown/list', methods=['GET'])
@login_required_api
def get_cooldown_payees():
    payees = payee_whitelist_service.get_cooldown_payees(current_user.id)
    
    return jsonify({
        'success': True,
        'data': payees
    }), 200


@transfer.route('/payees/check', methods=['POST'])
@login_required_api
def check_payee_transfer():
    data = request.get_json() if request.is_json else request.form
    
    payee_account_number = data.get('payee_account_number')
    amount = data.get('amount')
    from_account_id = data.get('from_account_id')
    
    if not payee_account_number:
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
    except:
        return jsonify({'success': False, 'error': '请输入有效的转账金额'}), 400
    
    can_transfer, message, info = payee_whitelist_service.can_transfer_to_payee(
        user_id=current_user.id,
        payee_account_number=payee_account_number,
        amount=amount,
        from_account_id=from_account_id
    )
    
    return jsonify({
        'success': can_transfer,
        'message': message,
        'info': info
    }), 200


@transfer.route('/virtual-accounts', methods=['GET'])
@login_required_api
def get_virtual_accounts():
    parent_account_id = request.args.get('parent_account_id', type=int)
    
    if not parent_account_id:
        accounts = Account.query.filter_by(user_id=current_user.id).limit(1).first()
        if accounts:
            parent_account_id = accounts.id
    
    accounts = virtual_account_service.get_user_virtual_accounts(
        user_id=current_user.id,
        parent_account_id=parent_account_id
    )
    
    summary = virtual_account_service.get_account_summary(
        user_id=current_user.id,
        parent_account_id=parent_account_id
    )
    
    return jsonify({
        'success': True,
        'data': accounts,
        'summary': summary
    }), 200


@transfer.route('/virtual-accounts', methods=['POST'])
@login_required_api
def create_virtual_account():
    data = request.get_json() if request.is_json else request.form
    
    parent_account_id = data.get('parent_account_id')
    account_name = data.get('account_name')
    account_type = data.get('account_type', 'custom')
    color = data.get('color')
    icon = data.get('icon')
    
    target_amount = data.get('target_amount')
    if target_amount:
        try:
            target_amount = Decimal(str(target_amount))
        except:
            target_amount = None
    
    description = data.get('description')
    
    if not parent_account_id:
        accounts = Account.query.filter_by(user_id=current_user.id).limit(1).first()
        if accounts:
            parent_account_id = accounts.id
        else:
            return jsonify({'success': False, 'error': '没有可用的主账户'}), 400
    
    if not account_name:
        return jsonify({'success': False, 'error': '请输入账户名称'}), 400
    
    success, message, account = virtual_account_service.create_virtual_account(
        user_id=current_user.id,
        parent_account_id=parent_account_id,
        account_name=account_name,
        account_type=account_type,
        color=color,
        icon=icon,
        target_amount=target_amount,
        description=description
    )
    
    if not success:
        return jsonify({'success': False, 'error': message}), 400
    
    detail = virtual_account_service.get_virtual_account(
        virtual_account_id=account.virtual_account_id,
        user_id=current_user.id
    )
    
    return jsonify({
        'success': True,
        'message': message,
        'data': detail
    }), 201


@transfer.route('/virtual-accounts/<virtual_account_id>', methods=['GET'])
@login_required_api
def get_virtual_account_detail(virtual_account_id):
    detail = virtual_account_service.get_virtual_account(
        virtual_account_id=virtual_account_id,
        user_id=current_user.id
    )
    
    if not detail:
        return jsonify({'success': False, 'error': '虚拟账户不存在'}), 404
    
    return jsonify({
        'success': True,
        'data': detail
    }), 200


@transfer.route('/virtual-accounts/<virtual_account_id>', methods=['PUT'])
@login_required_api
def update_virtual_account(virtual_account_id):
    data = request.get_json() if request.is_json else request.form
    
    account_name = data.get('account_name')
    color = data.get('color')
    icon = data.get('icon')
    
    target_amount = data.get('target_amount')
    if target_amount is not None:
        try:
            target_amount = Decimal(str(target_amount)) if target_amount else None
        except:
            target_amount = None
    
    description = data.get('description')
    
    success, message = virtual_account_service.update_virtual_account(
        virtual_account_id=virtual_account_id,
        user_id=current_user.id,
        account_name=account_name,
        color=color,
        icon=icon,
        target_amount=target_amount,
        description=description
    )
    
    if not success:
        return jsonify({'success': False, 'error': message}), 400
    
    detail = virtual_account_service.get_virtual_account(
        virtual_account_id=virtual_account_id,
        user_id=current_user.id
    )
    
    return jsonify({
        'success': True,
        'message': message,
        'data': detail
    }), 200


@transfer.route('/virtual-accounts/<virtual_account_id>/set-default', methods=['POST'])
@login_required_api
def set_default_virtual_account(virtual_account_id):
    success, message = virtual_account_service.set_default_account(
        virtual_account_id=virtual_account_id,
        user_id=current_user.id
    )
    
    if not success:
        return jsonify({'success': False, 'error': message}), 400
    
    return jsonify({
        'success': True,
        'message': message
    }), 200


@transfer.route('/virtual-accounts/<virtual_account_id>/deactivate', methods=['POST'])
@login_required_api
def deactivate_virtual_account(virtual_account_id):
    success, message = virtual_account_service.deactivate_account(
        virtual_account_id=virtual_account_id,
        user_id=current_user.id
    )
    
    if not success:
        return jsonify({'success': False, 'error': message}), 400
    
    return jsonify({
        'success': True,
        'message': message
    }), 200


@transfer.route('/virtual-accounts/transfer', methods=['POST'])
@login_required_api
def internal_transfer():
    data = request.get_json() if request.is_json else request.form
    
    from_account_type = data.get('from_account_type', 'virtual')
    from_account_id = data.get('from_account_id')
    to_account_type = data.get('to_account_type', 'virtual')
    to_account_id = data.get('to_account_id')
    amount = data.get('amount')
    description = data.get('description')
    
    if not from_account_id or not to_account_id:
        return jsonify({'success': False, 'error': '请选择转出和转入账户'}), 400
    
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
    
    success, message, transfer = virtual_account_service.internal_transfer(
        user_id=current_user.id,
        from_account_type=from_account_type,
        from_account_id=from_account_id,
        to_account_type=to_account_type,
        to_account_id=to_account_id,
        amount=amount,
        description=description
    )
    
    if not success:
        return jsonify({'success': False, 'error': message}), 400
    
    return jsonify({
        'success': True,
        'message': message,
        'data': {
            'transfer_id': transfer.transfer_id if transfer else None
        }
    }), 200


@transfer.route('/virtual-accounts/transfers', methods=['GET'])
@login_required_api
def get_internal_transfers():
    virtual_account_id = request.args.get('virtual_account_id')
    limit = request.args.get('limit', 50, type=int)
    
    transfers = virtual_account_service.get_internal_transfers(
        user_id=current_user.id,
        virtual_account_id=virtual_account_id,
        limit=limit
    )
    
    return jsonify({
        'success': True,
        'data': transfers
    }), 200


@transfer.route('/exchange-rates', methods=['GET'])
@login_required_api
def get_exchange_rates():
    base_currency = request.args.get('base_currency', 'CNY')
    
    rates = exchange_rate_service.get_all_latest_rates(base_currency)
    
    return jsonify({
        'success': True,
        'data': rates
    }), 200


@transfer.route('/exchange-rates/convert', methods=['POST'])
@login_required_api
def convert_currency():
    data = request.get_json() if request.is_json else request.form
    
    from_currency = data.get('from_currency', 'CNY')
    to_currency = data.get('to_currency')
    amount = data.get('amount')
    
    if not to_currency:
        return jsonify({'success': False, 'error': '请输入目标货币'}), 400
    
    if not amount:
        return jsonify({'success': False, 'error': '请输入金额'}), 400
    
    try:
        if isinstance(amount, (int, float)):
            amount = Decimal(str(amount))
        elif isinstance(amount, str):
            amount = Decimal(amount)
        else:
            amount = Decimal(str(amount))
    except:
        return jsonify({'success': False, 'error': '请输入有效的金额'}), 400
    
    converted, rate, msg = exchange_rate_service.convert_currency(
        amount=amount,
        from_currency=from_currency,
        to_currency=to_currency
    )
    
    if converted is None:
        return jsonify({'success': False, 'error': msg or '无法获取汇率'}), 400
    
    return jsonify({
        'success': True,
        'data': {
            'from_currency': from_currency,
            'to_currency': to_currency,
            'from_amount': str(amount),
            'to_amount': str(converted),
            'exchange_rate': str(rate) if rate else None,
            'message': msg
        }
    }), 200


@transfer.route('/exchange-rates/supported-currencies', methods=['GET'])
@login_required_api
def get_supported_currencies():
    currencies = exchange_rate_service.get_supported_currencies()
    
    return jsonify({
        'success': True,
        'data': currencies
    }), 200


@transfer.route('/exchange-rates/refresh', methods=['POST'])
@login_required_api
def refresh_exchange_rates():
    if not current_app.config.get('EXCHANGE_RATE_API_PROVIDER') or current_app.config.get('EXCHANGE_RATE_API_PROVIDER') == 'mock':
        return jsonify({
            'success': True,
            'message': '使用模拟汇率，无需刷新'
        }), 200
    
    result = exchange_rate_service.refresh_rates()
    
    return jsonify(result), 200


@transfer.route('/cross-border/initiate', methods=['POST'])
@login_required_api
def initiate_cross_border_transfer():
    data = request.get_json() if request.is_json else request.form
    
    from_account_id = data.get('from_account_id')
    to_account_number = data.get('to_account_number')
    amount = data.get('amount')
    from_currency = data.get('from_currency', 'CNY')
    to_currency = data.get('to_currency')
    to_country = data.get('to_country')
    from_country = data.get('from_country', 'CN')
    
    beneficiary_info = data.get('beneficiary_info', {})
    purpose_code = data.get('purpose_code')
    declaration = data.get('declaration')
    description = data.get('description', '')
    
    if not to_country:
        return jsonify({'success': False, 'error': '请输入目标国家/地区'}), 400
    
    if not to_currency:
        return jsonify({'success': False, 'error': '请输入目标货币'}), 400
    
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
    
    if not from_account_id:
        accounts = Account.query.filter_by(user_id=current_user.id).limit(1).first()
        if accounts:
            from_account_id = accounts.id
        else:
            return jsonify({'success': False, 'error': '没有可用的账户'}), 400
    
    from_account = Account.query.filter_by(
        id=from_account_id,
        user_id=current_user.id
    ).first()
    
    if not from_account:
        return jsonify({'success': False, 'error': '转出账户不存在'}), 404
    
    ip_address = SecurityUtils.get_client_ip()
    user_agent = request.user_agent.string if request.user_agent else None
    
    transaction_data = {
        'user_id': current_user.id,
        'from_account_id': from_account_id,
        'to_account_number': to_account_number,
        'amount': amount,
        'ip_address': ip_address,
        'user_agent': user_agent,
        'hour': datetime.utcnow().hour,
        'is_cross_border': True
    }
    
    risk_result = advanced_risk_engine.evaluate_transaction_risk(transaction_data)
    
    if risk_result.get('should_block'):
        return jsonify({
            'success': False,
            'error': '高风险交易已被系统拦截',
            'risk': risk_result
        }), 403
    
    result, transaction = TransferService.initiate_transfer(
        from_account_id=from_account_id,
        to_account_number=to_account_number,
        amount=amount,
        description=description,
        transaction_type='cross_border',
        ip_address=ip_address,
        user_agent=user_agent,
        user_id=current_user.id
    )
    
    if not result['success']:
        return jsonify(result), 400
    
    cbt_success, cbt_message, cbt = cross_border_transfer_service.create_cross_border_transfer(
        transaction_id=transaction.transaction_id if transaction else result.get('transaction_id'),
        user_id=current_user.id,
        from_country=from_country,
        to_country=to_country,
        from_currency=from_currency,
        to_currency=to_currency,
        original_amount=amount,
        beneficiary_info=beneficiary_info,
        purpose_code=purpose_code,
        declaration=declaration
    )
    
    result['cross_border_data'] = {
        'cbt_id': cbt.cbt_id if cbt else None,
        'from_country': from_country,
        'to_country': to_country,
        'from_currency': from_currency,
        'to_currency': to_currency,
        'risk_evaluation': risk_result
    }
    
    if risk_result.get('needs_verification'):
        mfa_result = mfa_service.generate_verification(
            user_id=current_user.id,
            purpose='transfer',
            transaction_id=transaction.transaction_id if transaction else result.get('transaction_id'),
            ip_address=ip_address,
            user_agent=user_agent
        )
        result['mfa_required'] = True
        result['mfa'] = mfa_result
    
    return jsonify(result), 200


@transfer.route('/cross-border/transfers', methods=['GET'])
@login_required_api
def get_cross_border_transfers():
    status = request.args.get('status')
    limit = request.args.get('limit', 50, type=int)
    
    transfers = cross_border_transfer_service.get_cross_border_transfers(
        user_id=current_user.id,
        status=status,
        limit=limit
    )
    
    return jsonify({
        'success': True,
        'data': transfers
    }), 200
