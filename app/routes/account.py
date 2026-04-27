from flask import Blueprint, request, jsonify
from flask_login import login_required, current_user
from app import db
from app.models import Account, Transaction
from app.utils.security import SecurityUtils, login_required_api
from app.utils.logger import AuditLogger
from datetime import datetime, timedelta
from decimal import Decimal

account = Blueprint('account', __name__)

@account.route('/dashboard', methods=['GET'])
@login_required_api
def dashboard():
    accounts = Account.query.filter_by(user_id=current_user.id).all()
    
    today = datetime.utcnow().date()
    today_start = datetime.combine(today, datetime.min.time())
    today_end = datetime.combine(today, datetime.max.time())
    
    today_transactions = Transaction.query.join(
        Account, Account.id == Transaction.from_account_id
    ).filter(
        Account.user_id == current_user.id,
        Transaction.created_at >= today_start,
        Transaction.created_at <= today_end
    ).count()
    
    total_balance = sum(acc.balance for acc in accounts)
    total_available = sum(acc.available_balance for acc in accounts)
    
    recent_transactions = Transaction.query.join(
        Account, (Account.id == Transaction.from_account_id) | 
                  (Account.id == Transaction.to_account_id)
    ).filter(
        Account.user_id == current_user.id
    ).order_by(
        Transaction.created_at.desc()
    ).limit(10).all()
    
    account_list = []
    for acc in accounts:
        account_list.append({
            'id': acc.id,
            'account_number': SecurityUtils.mask_sensitive_info(acc.account_number, 'account'),
            'full_account_number': acc.account_number,
            'account_type': acc.account_type,
            'currency': acc.currency,
            'balance': float(acc.balance),
            'available_balance': float(acc.available_balance),
            'frozen_balance': float(acc.frozen_balance),
            'status': acc.status,
            'bank_code': acc.bank_code,
            'branch_name': acc.branch_name,
            'created_at': acc.created_at.isoformat()
        })
    
    transaction_list = []
    for txn in recent_transactions:
        is_outgoing = (txn.from_account and txn.from_account.user_id == current_user.id)
        transaction_list.append({
            'transaction_id': txn.transaction_id,
            'type': txn.transaction_type,
            'amount': float(txn.amount),
            'direction': 'out' if is_outgoing else 'in',
            'status': txn.transaction_status,
            'counterparty': SecurityUtils.mask_sensitive_info(
                txn.to_account_number if is_outgoing else txn.from_account_number, 'account'
            ),
            'description': txn.description,
            'created_at': txn.created_at.isoformat()
        })
    
    return jsonify({
        'success': True,
        'data': {
            'summary': {
                'total_accounts': len(accounts),
                'total_balance': float(total_balance),
                'total_available': float(total_available),
                'today_transactions': today_transactions
            },
            'accounts': account_list,
            'recent_transactions': transaction_list
        }
    }), 200

@account.route('/list', methods=['GET'])
@login_required_api
def list_accounts():
    accounts = Account.query.filter_by(user_id=current_user.id).all()
    
    account_list = []
    for acc in accounts:
        account_list.append({
            'id': acc.id,
            'account_number': SecurityUtils.mask_sensitive_info(acc.account_number, 'account'),
            'full_account_number': acc.account_number,
            'account_type': acc.account_type,
            'currency': acc.currency,
            'balance': float(acc.balance),
            'available_balance': float(acc.available_balance),
            'frozen_balance': float(acc.frozen_balance),
            'status': acc.status,
            'single_transfer_limit': float(acc.single_transfer_limit),
            'daily_transfer_limit': float(acc.daily_transfer_limit),
            'today_transferred': float(acc.today_transferred),
            'bank_code': acc.bank_code,
            'branch_name': acc.branch_name,
            'created_at': acc.created_at.isoformat()
        })
    
    return jsonify({
        'success': True,
        'data': account_list
    }), 200

@account.route('/<int:account_id>', methods=['GET'])
@login_required_api
def get_account(account_id):
    acc = Account.query.filter_by(id=account_id, user_id=current_user.id).first()
    
    if not acc:
        return jsonify({'success': False, 'error': '账户不存在或无权访问'}), 404
    
    return jsonify({
        'success': True,
        'data': {
            'id': acc.id,
            'account_number': SecurityUtils.mask_sensitive_info(acc.account_number, 'account'),
            'full_account_number': acc.account_number,
            'account_type': acc.account_type,
            'currency': acc.currency,
            'balance': float(acc.balance),
            'available_balance': float(acc.available_balance),
            'frozen_balance': float(acc.frozen_balance),
            'status': acc.status,
            'single_transfer_limit': float(acc.single_transfer_limit),
            'daily_transfer_limit': float(acc.daily_transfer_limit),
            'today_transferred': float(acc.today_transferred),
            'remaining_daily_limit': float(acc.daily_transfer_limit - acc.today_transferred),
            'bank_code': acc.bank_code,
            'branch_name': acc.branch_name,
            'created_at': acc.created_at.isoformat()
        }
    }), 200

@account.route('/<int:account_id>/balance', methods=['GET'])
@login_required_api
def get_balance(account_id):
    acc = Account.query.filter_by(id=account_id, user_id=current_user.id).first()
    
    if not acc:
        return jsonify({'success': False, 'error': '账户不存在或无权访问'}), 404
    
    AuditLogger.log('query_balance', 'account', str(account_id), 'success')
    
    return jsonify({
        'success': True,
        'data': {
            'account_id': acc.id,
            'account_number': SecurityUtils.mask_sensitive_info(acc.account_number, 'account'),
            'balance': float(acc.balance),
            'available_balance': float(acc.available_balance),
            'frozen_balance': float(acc.frozen_balance),
            'currency': acc.currency,
            'as_of': datetime.utcnow().isoformat()
        }
    }), 200

@account.route('/<int:account_id>/transactions', methods=['GET'])
@login_required_api
def get_account_transactions(account_id):
    acc = Account.query.filter_by(id=account_id, user_id=current_user.id).first()
    
    if not acc:
        return jsonify({'success': False, 'error': '账户不存在或无权访问'}), 404
    
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    status = request.args.get('status')
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    
    query = Transaction.query.filter(
        (Transaction.from_account_id == account_id) | 
        (Transaction.to_account_id == account_id)
    )
    
    if status:
        query = query.filter(Transaction.transaction_status == status)
    
    if start_date:
        try:
            start = datetime.fromisoformat(start_date)
            query = query.filter(Transaction.created_at >= start)
        except:
            pass
    
    if end_date:
        try:
            end = datetime.fromisoformat(end_date)
            query = query.filter(Transaction.created_at <= end)
        except:
            pass
    
    pagination = query.order_by(Transaction.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    
    transaction_list = []
    for txn in pagination.items:
        is_outgoing = (txn.from_account_id == account_id)
        transaction_list.append({
            'transaction_id': txn.transaction_id,
            'reference_number': txn.reference_number,
            'type': txn.transaction_type,
            'amount': float(txn.amount),
            'fee': float(txn.fee),
            'direction': 'out' if is_outgoing else 'in',
            'status': txn.transaction_status,
            'from_account': SecurityUtils.mask_sensitive_info(txn.from_account_number, 'account'),
            'to_account': SecurityUtils.mask_sensitive_info(txn.to_account_number, 'account'),
            'is_interbank': txn.is_interbank,
            'description': txn.description,
            'failure_reason': txn.failure_reason,
            'created_at': txn.created_at.isoformat(),
            'processed_at': txn.processed_at.isoformat() if txn.processed_at else None,
            'completed_at': txn.completed_at.isoformat() if txn.completed_at else None
        })
    
    return jsonify({
        'success': True,
        'data': {
            'transactions': transaction_list,
            'pagination': {
                'page': pagination.page,
                'per_page': pagination.per_page,
                'total': pagination.total,
                'pages': pagination.pages
            }
        }
    }), 200

@account.route('/<int:account_id>/limits', methods=['GET'])
@login_required_api
def get_transfer_limits(account_id):
    acc = Account.query.filter_by(id=account_id, user_id=current_user.id).first()
    
    if not acc:
        return jsonify({'success': False, 'error': '账户不存在或无权访问'}), 404
    
    today = datetime.utcnow().date()
    if acc.last_transfer_date != today:
        acc.today_transferred = Decimal('0')
        db.session.commit()
    
    return jsonify({
        'success': True,
        'data': {
            'account_id': acc.id,
            'single_transfer_limit': float(acc.single_transfer_limit),
            'daily_transfer_limit': float(acc.daily_transfer_limit),
            'today_transferred': float(acc.today_transferred),
            'remaining_daily_limit': float(acc.daily_transfer_limit - acc.today_transferred),
            'last_transfer_date': acc.last_transfer_date.isoformat() if acc.last_transfer_date else None
        }
    }), 200

@account.route('/validate-account', methods=['POST'])
@login_required_api
def validate_account():
    data = request.get_json() if request.is_json else request.form
    account_number = data.get('account_number')
    bank_code = data.get('bank_code')
    
    if not account_number:
        return jsonify({'success': False, 'error': '请输入账号'}), 400
    
    account = Account.query.filter_by(account_number=account_number).first()
    
    if not account:
        return jsonify({
            'success': True,
            'valid': False,
            'is_interbank': True,
            'message': '账号验证通过（跨行）'
        }), 200
    
    if account.status != 'active':
        return jsonify({'success': False, 'error': '收款账户已被冻结或注销'}), 400
    
    is_owner = (account.user_id == current_user.id)
    
    return jsonify({
        'success': True,
        'valid': True,
        'is_owner': is_owner,
        'is_interbank': account.bank_code != '000001',
        'account_info': {
            'account_number': SecurityUtils.mask_sensitive_info(account.account_number, 'account'),
            'bank_code': account.bank_code,
            'branch_name': account.branch_name
        },
        'message': '账号验证通过'
    }), 200
