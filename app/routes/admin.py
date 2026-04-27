from flask import Blueprint, request, jsonify
from flask_login import login_required, current_user
from app import db
from app.models import User, Account, Transaction, AuditLog, SecurityLog, DailyLimit
from app.utils.security import SecurityUtils, role_required, login_required_api
from app.utils.logger import AuditLogger, SecurityLogger
from datetime import datetime, timedelta, date
from decimal import Decimal
from sqlalchemy import func

admin = Blueprint('admin', __name__)

@admin.route('/dashboard', methods=['GET'])
@login_required_api
@role_required('admin')
def dashboard():
    today = datetime.utcnow().date()
    today_start = datetime.combine(today, datetime.min.time())
    today_end = datetime.combine(today, datetime.max.time())
    
    total_users = User.query.count()
    active_users = User.query.filter_by(is_active=True).count()
    total_accounts = Account.query.count()
    
    today_transactions = Transaction.query.filter(
        Transaction.created_at >= today_start,
        Transaction.created_at <= today_end
    ).count()
    
    today_amount = Transaction.query.filter(
        Transaction.created_at >= today_start,
        Transaction.created_at <= today_end,
        Transaction.transaction_status == 'completed'
    ).with_entities(func.sum(Transaction.amount)).scalar() or Decimal('0')
    
    pending_transactions = Transaction.query.filter_by(
        transaction_status='pending'
    ).count()
    
    suspicious_logs = SecurityLog.query.filter_by(
        is_suspicious=True
    ).filter(
        SecurityLog.resolved_at == None
    ).count()
    
    return jsonify({
        'success': True,
        'data': {
            'overview': {
                'total_users': total_users,
                'active_users': active_users,
                'total_accounts': total_accounts,
                'today_transactions': today_transactions,
                'today_amount': float(today_amount),
                'pending_transactions': pending_transactions,
                'suspicious_logs': suspicious_logs
            }
        }
    }), 200

@admin.route('/users', methods=['GET'])
@login_required_api
@role_required('admin')
def list_users():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    search = request.args.get('search')
    status = request.args.get('status')
    
    query = User.query
    
    if search:
        query = query.filter(
            (User.username.like(f'%{search}%')) |
            (User.email.like(f'%{search}%')) |
            (User.full_name.like(f'%{search}%'))
        )
    
    if status == 'active':
        query = query.filter_by(is_active=True, is_locked=False)
    elif status == 'locked':
        query = query.filter_by(is_locked=True)
    elif status == 'inactive':
        query = query.filter_by(is_active=False)
    
    pagination = query.order_by(User.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    
    user_list = []
    for user in pagination.items:
        account_count = Account.query.filter_by(user_id=user.id).count()
        user_list.append({
            'id': user.id,
            'username': user.username,
            'email': SecurityUtils.mask_sensitive_info(user.email, 'email'),
            'full_name': user.full_name,
            'phone_number': SecurityUtils.mask_sensitive_info(user.phone_number, 'phone'),
            'role': user.role,
            'is_active': user.is_active,
            'is_locked': user.is_locked,
            'login_attempts': user.login_attempts,
            'two_factor_enabled': user.two_factor_enabled,
            'last_login_at': user.last_login_at.isoformat() if user.last_login_at else None,
            'account_count': account_count,
            'created_at': user.created_at.isoformat()
        })
    
    return jsonify({
        'success': True,
        'data': {
            'users': user_list,
            'pagination': {
                'page': pagination.page,
                'per_page': pagination.per_page,
                'total': pagination.total,
                'pages': pagination.pages
            }
        }
    }), 200

@admin.route('/users/<int:user_id>', methods=['GET'])
@login_required_api
@role_required('admin')
def get_user_detail(user_id):
    user = User.query.get(user_id)
    
    if not user:
        return jsonify({'success': False, 'error': '用户不存在'}), 404
    
    accounts = Account.query.filter_by(user_id=user_id).all()
    account_list = []
    for acc in accounts:
        account_list.append({
            'id': acc.id,
            'account_number': acc.account_number,
            'account_type': acc.account_type,
            'balance': float(acc.balance),
            'available_balance': float(acc.available_balance),
            'status': acc.status,
            'created_at': acc.created_at.isoformat()
        })
    
    recent_audits = AuditLog.query.filter_by(
        user_id=user_id
    ).order_by(AuditLog.created_at.desc()).limit(10).all()
    
    audit_list = []
    for audit in recent_audits:
        audit_list.append({
            'id': audit.id,
            'action': audit.action,
            'resource': audit.resource,
            'status': audit.status,
            'ip_address': audit.ip_address,
            'created_at': audit.created_at.isoformat()
        })
    
    return jsonify({
        'success': True,
        'data': {
            'user': {
                'id': user.id,
                'username': user.username,
                'email': user.email,
                'full_name': user.full_name,
                'phone_number': user.phone_number,
                'id_card_number': user.id_card_number,
                'role': user.role,
                'is_active': user.is_active,
                'is_locked': user.is_locked,
                'login_attempts': user.login_attempts,
                'locked_until': user.locked_until.isoformat() if user.locked_until else None,
                'two_factor_enabled': user.two_factor_enabled,
                'last_login_at': user.last_login_at.isoformat() if user.last_login_at else None,
                'last_login_ip': user.last_login_ip,
                'created_at': user.created_at.isoformat()
            },
            'accounts': account_list,
            'recent_audits': audit_list
        }
    }), 200

@admin.route('/users/<int:user_id>/lock', methods=['POST'])
@login_required_api
@role_required('admin')
def lock_user(user_id):
    user = User.query.get(user_id)
    
    if not user:
        return jsonify({'success': False, 'error': '用户不存在'}), 404
    
    if user.is_admin():
        return jsonify({'success': False, 'error': '无法锁定管理员账户'}), 400
    
    user.is_locked = True
    user.locked_until = datetime.utcnow() + timedelta(hours=24)
    db.session.commit()
    
    SecurityLogger.log(
        'account_locked_by_admin',
        'warning',
        {'locked_by': current_user.username},
        user=user,
        is_suspicious=True
    )
    
    AuditLogger.log('admin_lock_user', 'user', str(user_id), 'success')
    
    return jsonify({
        'success': True,
        'message': '用户已锁定',
        'locked_until': user.locked_until.isoformat()
    }), 200

@admin.route('/users/<int:user_id>/unlock', methods=['POST'])
@login_required_api
@role_required('admin')
def unlock_user(user_id):
    user = User.query.get(user_id)
    
    if not user:
        return jsonify({'success': False, 'error': '用户不存在'}), 404
    
    user.is_locked = False
    user.login_attempts = 0
    user.locked_until = None
    db.session.commit()
    
    SecurityLogger.log(
        'account_unlocked_by_admin',
        'info',
        {'unlocked_by': current_user.username},
        user=user
    )
    
    AuditLogger.log('admin_unlock_user', 'user', str(user_id), 'success')
    
    return jsonify({
        'success': True,
        'message': '用户已解锁'
    }), 200

@admin.route('/users/<int:user_id>/deactivate', methods=['POST'])
@login_required_api
@role_required('admin')
def deactivate_user(user_id):
    user = User.query.get(user_id)
    
    if not user:
        return jsonify({'success': False, 'error': '用户不存在'}), 404
    
    if user.is_admin():
        return jsonify({'success': False, 'error': '无法禁用管理员账户'}), 400
    
    user.is_active = False
    db.session.commit()
    
    SecurityLogger.log(
        'account_deactivated_by_admin',
        'high',
        {'deactivated_by': current_user.username},
        user=user
    )
    
    AuditLogger.log('admin_deactivate_user', 'user', str(user_id), 'success')
    
    return jsonify({
        'success': True,
        'message': '用户已禁用'
    }), 200

@admin.route('/transactions', methods=['GET'])
@login_required_api
@role_required('admin')
def list_transactions():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    status = request.args.get('status')
    transaction_type = request.args.get('type')
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    is_suspicious = request.args.get('is_suspicious', type=bool)
    
    query = Transaction.query
    
    if status:
        query = query.filter_by(transaction_status=status)
    
    if transaction_type:
        query = query.filter_by(transaction_type=transaction_type)
    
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
    
    if is_suspicious:
        query = query.filter(Transaction.risk_score >= 30)
    
    pagination = query.order_by(Transaction.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    
    transaction_list = []
    for txn in pagination.items:
        transaction_list.append({
            'transaction_id': txn.transaction_id,
            'from_account': txn.from_account_number,
            'to_account': txn.to_account_number,
            'amount': float(txn.amount),
            'fee': float(txn.fee),
            'type': txn.transaction_type,
            'status': txn.transaction_status,
            'is_interbank': txn.is_interbank,
            'risk_score': txn.risk_score,
            'ip_address': txn.ip_address,
            'created_at': txn.created_at.isoformat()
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

@admin.route('/audit-logs', methods=['GET'])
@login_required_api
@role_required('admin')
def list_audit_logs():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    action = request.args.get('action')
    user_id = request.args.get('user_id', type=int)
    status = request.args.get('status')
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    
    query = AuditLog.query
    
    if action:
        query = query.filter_by(action=action)
    
    if user_id:
        query = query.filter_by(user_id=user_id)
    
    if status:
        query = query.filter_by(status=status)
    
    if start_date:
        try:
            start = datetime.fromisoformat(start_date)
            query = query.filter(AuditLog.created_at >= start)
        except:
            pass
    
    if end_date:
        try:
            end = datetime.fromisoformat(end_date)
            query = query.filter(AuditLog.created_at <= end)
        except:
            pass
    
    pagination = query.order_by(AuditLog.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    
    log_list = []
    for log in pagination.items:
        log_list.append({
            'id': log.id,
            'user_id': log.user_id,
            'username': log.username,
            'action': log.action,
            'resource': log.resource,
            'resource_id': log.resource_id,
            'ip_address': log.ip_address,
            'status': log.status,
            'request_method': log.request_method,
            'request_path': log.request_path,
            'response_status': log.response_status,
            'execution_time_ms': log.execution_time_ms,
            'created_at': log.created_at.isoformat()
        })
    
    return jsonify({
        'success': True,
        'data': {
            'logs': log_list,
            'pagination': {
                'page': pagination.page,
                'per_page': pagination.per_page,
                'total': pagination.total,
                'pages': pagination.pages
            }
        }
    }), 200

@admin.route('/security-logs', methods=['GET'])
@login_required_api
@role_required('admin')
def list_security_logs():
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    event_type = request.args.get('event_type')
    severity = request.args.get('severity')
    is_suspicious = request.args.get('is_suspicious', type=bool)
    is_resolved = request.args.get('is_resolved', type=bool)
    
    query = SecurityLog.query
    
    if event_type:
        query = query.filter_by(event_type=event_type)
    
    if severity:
        query = query.filter_by(severity=severity)
    
    if is_suspicious is not None:
        query = query.filter_by(is_suspicious=is_suspicious)
    
    if is_resolved is not None:
        if is_resolved:
            query = query.filter(SecurityLog.resolved_at != None)
        else:
            query = query.filter(SecurityLog.resolved_at == None)
    
    pagination = query.order_by(SecurityLog.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    
    log_list = []
    for log in pagination.items:
        log_list.append({
            'id': log.id,
            'user_id': log.user_id,
            'username': log.username,
            'event_type': log.event_type,
            'severity': log.severity,
            'ip_address': log.ip_address,
            'location': log.location,
            'is_suspicious': log.is_suspicious,
            'risk_score': log.risk_score,
            'transaction_id': log.transaction_id,
            'action_taken': log.action_taken,
            'resolved_at': log.resolved_at.isoformat() if log.resolved_at else None,
            'resolved_by': log.resolved_by,
            'created_at': log.created_at.isoformat()
        })
    
    return jsonify({
        'success': True,
        'data': {
            'logs': log_list,
            'pagination': {
                'page': pagination.page,
                'per_page': pagination.per_page,
                'total': pagination.total,
                'pages': pagination.pages
            }
        }
    }), 200

@admin.route('/security-logs/<int:log_id>/resolve', methods=['POST'])
@login_required_api
@role_required('admin')
def resolve_security_log(log_id):
    data = request.get_json() if request.is_json else request.form
    notes = data.get('notes', '')
    action_taken = data.get('action_taken', '')
    
    log = SecurityLog.query.get(log_id)
    
    if not log:
        return jsonify({'success': False, 'error': '安全日志不存在'}), 404
    
    log.resolved_at = datetime.utcnow()
    log.resolved_by = current_user.username
    log.resolution_notes = notes
    if action_taken:
        log.action_taken = action_taken
    
    db.session.commit()
    
    AuditLogger.log('admin_resolve_security_log', 'security_log', str(log_id), 'success')
    
    return jsonify({
        'success': True,
        'message': '安全日志已标记为已处理'
    }), 200

@admin.route('/statistics', methods=['GET'])
@login_required_api
@role_required('admin')
def get_statistics():
    period = request.args.get('period', '30')
    
    try:
        days = int(period)
    except:
        days = 30
    
    start_date = datetime.utcnow() - timedelta(days=days)
    
    total_transactions = Transaction.query.filter(
        Transaction.created_at >= start_date
    ).count()
    
    completed_transactions = Transaction.query.filter(
        Transaction.created_at >= start_date,
        Transaction.transaction_status == 'completed'
    )
    
    total_amount = completed_transactions.with_entities(
        func.sum(Transaction.amount)
    ).scalar() or Decimal('0')
    
    total_fees = completed_transactions.with_entities(
        func.sum(Transaction.fee)
    ).scalar() or Decimal('0')
    
    interbank_count = Transaction.query.filter(
        Transaction.created_at >= start_date,
        Transaction.is_interbank == True
    ).count()
    
    failed_count = Transaction.query.filter(
        Transaction.created_at >= start_date,
        Transaction.transaction_status == 'failed'
    ).count()
    
    new_users = User.query.filter(
        User.created_at >= start_date
    ).count()
    
    security_events = SecurityLog.query.filter(
        SecurityLog.created_at >= start_date,
        SecurityLog.is_suspicious == True
    ).count()
    
    return jsonify({
        'success': True,
        'data': {
            'period_days': days,
            'transactions': {
                'total': total_transactions,
                'completed': completed_transactions.count(),
                'failed': failed_count,
                'interbank': interbank_count,
                'total_amount': float(total_amount),
                'total_fees': float(total_fees)
            },
            'users': {
                'new_users': new_users
            },
            'security': {
                'suspicious_events': security_events
            }
        }
    }), 200
