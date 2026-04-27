from flask import Blueprint, request, jsonify
from flask_login import login_required, current_user
from app import db
from app.models import Transaction, Account, DailyLimit
from app.services.transfer_service import TransferService, ReceiptService
from app.utils.security import SecurityUtils, login_required_api
from app.utils.logger import AuditLogger
from datetime import datetime, timedelta, date
from decimal import Decimal
from sqlalchemy import or_, and_, func

transaction = Blueprint('transaction', __name__)

@transaction.route('/list', methods=['GET'])
@login_required_api
def list_transactions():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    status = request.args.get('status')
    transaction_type = request.args.get('type')
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    direction = request.args.get('direction')
    min_amount = request.args.get('min_amount', type=float)
    max_amount = request.args.get('max_amount', type=float)
    
    accounts = Account.query.filter_by(user_id=current_user.id).all()
    account_ids = [acc.id for acc in accounts]
    
    if not account_ids:
        return jsonify({
            'success': True,
            'data': {
                'transactions': [],
                'pagination': {
                    'page': 1,
                    'per_page': per_page,
                    'total': 0,
                    'pages': 0
                }
            }
        }), 200
    
    query = Transaction.query.filter(
        or_(
            Transaction.from_account_id.in_(account_ids),
            Transaction.to_account_id.in_(account_ids)
        )
    )
    
    if status:
        query = query.filter(Transaction.transaction_status == status)
    
    if transaction_type:
        query = query.filter(Transaction.transaction_type == transaction_type)
    
    if start_date:
        try:
            start = datetime.fromisoformat(start_date.replace('Z', '+00:00'))
            query = query.filter(Transaction.created_at >= start)
        except:
            pass
    
    if end_date:
        try:
            end = datetime.fromisoformat(end_date.replace('Z', '+00:00'))
            query = query.filter(Transaction.created_at <= end)
        except:
            pass
    
    if direction == 'out':
        query = query.filter(Transaction.from_account_id.in_(account_ids))
    elif direction == 'in':
        query = query.filter(Transaction.to_account_id.in_(account_ids))
    
    if min_amount is not None:
        query = query.filter(Transaction.amount >= min_amount)
    
    if max_amount is not None:
        query = query.filter(Transaction.amount <= max_amount)
    
    query = query.order_by(Transaction.created_at.desc())
    
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)
    
    transaction_list = []
    for txn in pagination.items:
        is_outgoing = txn.from_account_id in account_ids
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
            'is_real_time': txn.is_real_time,
            'description': txn.description,
            'failure_reason': txn.failure_reason,
            'risk_score': txn.risk_score,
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

@transaction.route('/<transaction_id>', methods=['GET'])
@login_required_api
def get_transaction_detail(transaction_id):
    accounts = Account.query.filter_by(user_id=current_user.id).all()
    account_ids = [acc.id for acc in accounts]
    
    txn = Transaction.query.filter_by(transaction_id=transaction_id).first()
    
    if not txn:
        return jsonify({'success': False, 'error': '交易不存在'}), 404
    
    if txn.from_account_id not in account_ids and txn.to_account_id not in account_ids:
        return jsonify({'success': False, 'error': '无权查看此交易'}), 403
    
    is_outgoing = txn.from_account_id in account_ids
    
    AuditLogger.log('view_transaction', 'transaction', transaction_id, 'success')
    
    return jsonify({
        'success': True,
        'data': {
            'transaction_id': txn.transaction_id,
            'reference_number': txn.reference_number,
            'type': txn.transaction_type,
            'amount': float(txn.amount),
            'fee': float(txn.fee),
            'total_amount': float(txn.amount + txn.fee),
            'currency': txn.currency,
            'direction': 'out' if is_outgoing else 'in',
            'status': txn.transaction_status,
            'from_account': SecurityUtils.mask_sensitive_info(txn.from_account_number, 'account'),
            'to_account': SecurityUtils.mask_sensitive_info(txn.to_account_number, 'account'),
            'from_bank_code': txn.from_bank_code,
            'to_bank_code': txn.to_bank_code,
            'is_interbank': txn.is_interbank,
            'is_real_time': txn.is_real_time,
            'description': txn.description,
            'failure_reason': txn.failure_reason,
            'risk_score': txn.risk_score,
            'risk_verified': txn.risk_verified,
            'two_factor_verified': txn.two_factor_verified,
            'ip_address': txn.ip_address,
            'created_at': txn.created_at.isoformat(),
            'processed_at': txn.processed_at.isoformat() if txn.processed_at else None,
            'completed_at': txn.completed_at.isoformat() if txn.completed_at else None
        }
    }), 200

@transaction.route('/statistics', methods=['GET'])
@login_required_api
def get_transaction_statistics():
    period = request.args.get('period', 'month')
    account_id = request.args.get('account_id', type=int)
    
    accounts = Account.query.filter_by(user_id=current_user.id)
    if account_id:
        accounts = accounts.filter_by(id=account_id)
    
    account_ids = [acc.id for acc in accounts.all()]
    
    if not account_ids:
        return jsonify({
            'success': True,
            'data': {
                'total_transactions': 0,
                'total_outgoing': 0,
                'total_incoming': 0,
                'outgoing_count': 0,
                'incoming_count': 0,
                'by_type': [],
                'daily_stats': []
            }
        }), 200
    
    today = datetime.utcnow().date()
    
    if period == 'week':
        start_date = today - timedelta(days=7)
    elif period == 'month':
        start_date = today - timedelta(days=30)
    elif period == 'year':
        start_date = today - timedelta(days=365)
    else:
        start_date = today - timedelta(days=30)
    
    start_datetime = datetime.combine(start_date, datetime.min.time())
    
    total_transactions = Transaction.query.filter(
        or_(
            Transaction.from_account_id.in_(account_ids),
            Transaction.to_account_id.in_(account_ids)
        ),
        Transaction.created_at >= start_datetime
    ).count()
    
    outgoing_query = Transaction.query.filter(
        Transaction.from_account_id.in_(account_ids),
        Transaction.created_at >= start_datetime,
        Transaction.transaction_status == 'completed'
    )
    
    incoming_query = Transaction.query.filter(
        Transaction.to_account_id.in_(account_ids),
        Transaction.created_at >= start_datetime,
        Transaction.transaction_status == 'completed'
    )
    
    outgoing_total = outgoing_query.with_entities(
        func.sum(Transaction.amount + Transaction.fee)
    ).scalar() or Decimal('0')
    
    incoming_total = incoming_query.with_entities(
        func.sum(Transaction.amount)
    ).scalar() or Decimal('0')
    
    outgoing_count = outgoing_query.count()
    incoming_count = incoming_query.count()
    
    by_type = db.session.query(
        Transaction.transaction_type,
        func.count(Transaction.id),
        func.sum(Transaction.amount)
    ).filter(
        or_(
            Transaction.from_account_id.in_(account_ids),
            Transaction.to_account_id.in_(account_ids)
        ),
        Transaction.created_at >= start_datetime
    ).group_by(Transaction.transaction_type).all()
    
    type_stats = []
    for row in by_type:
        type_stats.append({
            'type': row[0],
            'count': row[1],
            'total_amount': float(row[2] or 0)
        })
    
    return jsonify({
        'success': True,
        'data': {
            'period': period,
            'start_date': start_date.isoformat(),
            'end_date': today.isoformat(),
            'total_transactions': total_transactions,
            'total_outgoing': float(outgoing_total),
            'total_incoming': float(incoming_total),
            'net_flow': float(incoming_total - outgoing_total),
            'outgoing_count': outgoing_count,
            'incoming_count': incoming_count,
            'by_type': type_stats
        }
    }), 200

@transaction.route('/history', methods=['GET'])
@login_required_api
def get_transaction_history():
    account_id = request.args.get('account_id', type=int)
    days = request.args.get('days', 90, type=int)
    
    accounts = Account.query.filter_by(user_id=current_user.id)
    if account_id:
        accounts = accounts.filter_by(id=account_id)
    
    account_ids = [acc.id for acc in accounts.all()]
    
    if not account_ids:
        return jsonify({
            'success': True,
            'data': []
        }), 200
    
    start_date = datetime.utcnow() - timedelta(days=days)
    
    transactions = Transaction.query.filter(
        or_(
            Transaction.from_account_id.in_(account_ids),
            Transaction.to_account_id.in_(account_ids)
        ),
        Transaction.created_at >= start_date
    ).order_by(Transaction.created_at.desc()).all()
    
    history = []
    for txn in transactions:
        is_outgoing = txn.from_account_id in account_ids
        history.append({
            'id': txn.transaction_id,
            'date': txn.created_at.isoformat(),
            'type': txn.transaction_type,
            'amount': float(txn.amount),
            'direction': '支出' if is_outgoing else '收入',
            'counterparty': SecurityUtils.mask_sensitive_info(
                txn.to_account_number if is_outgoing else txn.from_account_number, 'account'
            ),
            'status': txn.transaction_status,
            'description': txn.description
        })
    
    AuditLogger.log('view_history', 'transaction', None, 'success')
    
    return jsonify({
        'success': True,
        'data': history
    }), 200

@transaction.route('/pending', methods=['GET'])
@login_required_api
def get_pending_transactions():
    accounts = Account.query.filter_by(user_id=current_user.id).all()
    account_ids = [acc.id for acc in accounts]
    
    if not account_ids:
        return jsonify({
            'success': True,
            'data': []
        }), 200
    
    transactions = Transaction.query.filter(
        Transaction.from_account_id.in_(account_ids),
        Transaction.transaction_status.in_(['pending', 'processing'])
    ).order_by(Transaction.created_at.desc()).all()
    
    result = []
    for txn in transactions:
        result.append({
            'transaction_id': txn.transaction_id,
            'to_account': SecurityUtils.mask_sensitive_info(txn.to_account_number, 'account'),
            'amount': float(txn.amount),
            'status': txn.transaction_status,
            'created_at': txn.created_at.isoformat(),
            'needs_verification': not txn.two_factor_verified
        })
    
    return jsonify({
        'success': True,
        'data': result
    }), 200

@transaction.route('/daily-limit', methods=['GET'])
@login_required_api
def get_daily_limit():
    account_id = request.args.get('account_id', type=int)
    
    accounts = Account.query.filter_by(user_id=current_user.id)
    if account_id:
        accounts = accounts.filter_by(id=account_id)
    
    accounts = accounts.all()
    
    result = []
    today = date.today()
    
    for acc in accounts:
        daily_limit = DailyLimit.query.filter_by(
            account_id=acc.id,
            date=today
        ).first()
        
        total_transferred = daily_limit.total_transferred if daily_limit else Decimal('0')
        transaction_count = daily_limit.transaction_count if daily_limit else 0
        
        result.append({
            'account_id': acc.id,
            'account_number': SecurityUtils.mask_sensitive_info(acc.account_number, 'account'),
            'daily_limit': float(acc.daily_transfer_limit),
            'today_transferred': float(total_transferred),
            'remaining_limit': float(acc.daily_transfer_limit - total_transferred),
            'transaction_count': transaction_count,
            'date': today.isoformat()
        })
    
    return jsonify({
        'success': True,
        'data': result
    }), 200
