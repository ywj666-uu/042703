from flask import Blueprint, request, jsonify
from flask_login import login_required, current_user
from flask_jwt_extended import (
    create_access_token, create_refresh_token,
    jwt_required, get_jwt_identity, get_jwt
)
from app import db
from app.models import User, Account, Transaction
from app.services.user_service import UserService, AuthService
from app.services.transfer_service import TransferService
from app.utils.security import SecurityUtils
from app.utils.logger import AuditLogger
from datetime import datetime, timedelta
from decimal import Decimal

api = Blueprint('api', __name__)

@api.route('/auth/register', methods=['POST'])
def api_register():
    data = request.get_json()
    
    required_fields = ['username', 'email', 'password', 'full_name', 'phone_number']
    for field in required_fields:
        if not data.get(field):
            return jsonify({
                'code': 400,
                'message': f'{field} 不能为空',
                'data': None
            }), 400
    
    if len(data.get('password', '')) < 8:
        return jsonify({
            'code': 400,
            'message': '密码长度至少8位',
            'data': None
        }), 400
    
    result = UserService.register(
        username=data.get('username'),
        email=data.get('email'),
        password=data.get('password'),
        full_name=data.get('full_name'),
        phone_number=data.get('phone_number'),
        id_card_number=data.get('id_card_number')
    )
    
    if result['success']:
        return jsonify({
            'code': 201,
            'message': '注册成功',
            'data': {
                'user_id': result['user_id'],
                'username': result['username'],
                'account_number': result['account_number']
            }
        }), 201
    else:
        return jsonify({
            'code': 400,
            'message': result['error'],
            'data': None
        }), 400

@api.route('/auth/login', methods=['POST'])
def api_login():
    data = request.get_json()
    
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({
            'code': 400,
            'message': '用户名和密码不能为空',
            'data': None
        }), 400
    
    result = UserService.login(
        username=username,
        password=password,
        ip_address=SecurityUtils.get_client_ip(),
        user_agent=request.user_agent.string if request.user_agent else None
    )
    
    if not result['success']:
        return jsonify({
            'code': 401,
            'message': result['error'],
            'data': None
        }), 401
    
    user = User.query.get(result['user_id'])
    
    if result.get('needs_two_factor'):
        return jsonify({
            'code': 202,
            'message': '需要双重验证',
            'data': {
                'needs_two_factor': True,
                'two_factor_purpose': 'login',
                'user_id': user.id
            }
        }), 202
    
    access_token = create_access_token(identity=user)
    refresh_token = create_refresh_token(identity=user)
    
    return jsonify({
        'code': 200,
        'message': '登录成功',
        'data': {
            'access_token': access_token,
            'refresh_token': refresh_token,
            'token_type': 'Bearer',
            'expires_in': 7200,
            'user': {
                'id': user.id,
                'username': user.username,
                'full_name': user.full_name,
                'email': user.email,
                'role': user.role,
                'two_factor_enabled': user.two_factor_enabled
            }
        }
    }), 200

@api.route('/auth/refresh', methods=['POST'])
@jwt_required(refresh=True)
def api_refresh_token():
    identity = get_jwt_identity()
    user = User.query.get(identity)
    
    if not user:
        return jsonify({
            'code': 401,
            'message': '用户不存在',
            'data': None
        }), 401
    
    access_token = create_access_token(identity=user)
    
    return jsonify({
        'code': 200,
        'message': '刷新成功',
        'data': {
            'access_token': access_token,
            'token_type': 'Bearer',
            'expires_in': 7200
        }
    }), 200

@api.route('/auth/logout', methods=['POST'])
@jwt_required()
def api_logout():
    return jsonify({
        'code': 200,
        'message': '已退出登录',
        'data': None
    }), 200

@api.route('/user/profile', methods=['GET'])
@jwt_required()
def api_get_profile():
    user_id = get_jwt_identity()
    result = UserService.get_user_profile(user_id)
    
    if result['success']:
        return jsonify({
            'code': 200,
            'message': '获取成功',
            'data': result['user']
        }), 200
    else:
        return jsonify({
            'code': 404,
            'message': result['error'],
            'data': None
        }), 404

@api.route('/user/accounts', methods=['GET'])
@jwt_required()
def api_get_accounts():
    user_id = get_jwt_identity()
    accounts = Account.query.filter_by(user_id=user_id).all()
    
    account_list = []
    for acc in accounts:
        account_list.append({
            'id': acc.id,
            'account_number': acc.account_number,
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
        'code': 200,
        'message': '获取成功',
        'data': account_list
    }), 200

@api.route('/user/accounts/<int:account_id>', methods=['GET'])
@jwt_required()
def api_get_account_detail(account_id):
    user_id = get_jwt_identity()
    acc = Account.query.filter_by(id=account_id, user_id=user_id).first()
    
    if not acc:
        return jsonify({
            'code': 404,
            'message': '账户不存在或无权访问',
            'data': None
        }), 404
    
    return jsonify({
        'code': 200,
        'message': '获取成功',
        'data': {
            'id': acc.id,
            'account_number': acc.account_number,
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

@api.route('/transfer/initiate', methods=['POST'])
@jwt_required()
def api_initiate_transfer():
    user_id = get_jwt_identity()
    data = request.get_json()
    
    from_account_id = data.get('from_account_id')
    to_account_number = data.get('to_account_number')
    amount = data.get('amount')
    description = data.get('description', '')
    is_real_time = data.get('is_real_time', True)
    
    if not from_account_id:
        accounts = Account.query.filter_by(user_id=user_id).limit(1).first()
        if accounts:
            from_account_id = accounts.id
        else:
            return jsonify({
                'code': 400,
                'message': '没有可用的账户',
                'data': None
            }), 400
    
    if not to_account_number or not amount:
        return jsonify({
            'code': 400,
            'message': '请输入收款账号和金额',
            'data': None
        }), 400
    
    try:
        amount = Decimal(str(amount))
        if amount <= Decimal('0'):
            raise ValueError()
    except:
        return jsonify({
            'code': 400,
            'message': '请输入有效的转账金额',
            'data': None
        }), 400
    
    from_account = Account.query.filter_by(id=from_account_id, user_id=user_id).first()
    
    if not from_account:
        return jsonify({
            'code': 404,
            'message': '转出账户不存在或无权访问',
            'data': None
        }), 404
    
    if from_account.status != 'active':
        return jsonify({
            'code': 400,
            'message': '转出账户已被冻结或注销',
            'data': None
        }), 400
    
    result, transaction = TransferService.initiate_transfer(
        from_account_id=from_account_id,
        to_account_number=to_account_number,
        amount=amount,
        description=description,
        transaction_type='transfer',
        is_real_time=is_real_time,
        ip_address=SecurityUtils.get_client_ip(),
        user_agent=request.user_agent.string if request.user_agent else None
    )
    
    if not result['success']:
        return jsonify({
            'code': 400,
            'message': result['error'],
            'data': result
        }), 400
    
    if result.get('needs_two_factor'):
        return jsonify({
            'code': 202,
            'message': '需要双重验证',
            'data': {
                'transaction_id': result['transaction_id'],
                'needs_two_factor': True,
                'two_factor_purpose': 'transfer',
                'amount': result['amount'],
                'fee': result['fee'],
                'total_amount': result['total_amount']
            }
        }), 202
    
    confirm_result = TransferService.confirm_transfer(
        transaction_id=transaction.transaction_id,
        two_factor_verified=False
    )
    
    if confirm_result['success']:
        return jsonify({
            'code': 200,
            'message': '转账成功',
            'data': confirm_result
        }), 200
    else:
        return jsonify({
            'code': 400,
            'message': confirm_result.get('error', '转账失败'),
            'data': confirm_result
        }), 400

@api.route('/transfer/confirm', methods=['POST'])
@jwt_required()
def api_confirm_transfer():
    user_id = get_jwt_identity()
    data = request.get_json()
    
    transaction_id = data.get('transaction_id')
    verification_code = data.get('verification_code')
    
    if not transaction_id:
        return jsonify({
            'code': 400,
            'message': '缺少交易ID',
            'data': None
        }), 400
    
    transaction = Transaction.query.filter_by(transaction_id=transaction_id).first()
    
    if not transaction:
        return jsonify({
            'code': 404,
            'message': '交易不存在',
            'data': None
        }), 404
    
    from_account = Account.query.get(transaction.from_account_id)
    if not from_account or from_account.user_id != user_id:
        return jsonify({
            'code': 403,
            'message': '无权操作此交易',
            'data': None
        }), 403
    
    two_factor_verified = False
    if verification_code:
        verify_result = AuthService.verify_two_factor_code(
            user_id, verification_code, 'transfer'
        )
        
        if not verify_result['success']:
            return jsonify({
                'code': 400,
                'message': verify_result['message'],
                'data': None
            }), 400
        
        two_factor_verified = True
    
    result = TransferService.confirm_transfer(
        transaction_id=transaction_id,
        two_factor_verified=two_factor_verified
    )
    
    if result['success']:
        return jsonify({
            'code': 200,
            'message': '转账成功',
            'data': result
        }), 200
    else:
        return jsonify({
            'code': 400,
            'message': result.get('error', '转账失败'),
            'data': result
        }), 400

@api.route('/transfer/status/<transaction_id>', methods=['GET'])
@jwt_required()
def api_get_transfer_status(transaction_id):
    user_id = get_jwt_identity()
    result = TransferService.get_transaction_status(
        transaction_id=transaction_id,
        user_id=user_id
    )
    
    if result['success']:
        return jsonify({
            'code': 200,
            'message': '获取成功',
            'data': result
        }), 200
    else:
        return jsonify({
            'code': 404,
            'message': result['error'],
            'data': None
        }), 404

@api.route('/transactions', methods=['GET'])
@jwt_required()
def api_list_transactions():
    user_id = get_jwt_identity()
    
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    status = request.args.get('status')
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    direction = request.args.get('direction')
    
    accounts = Account.query.filter_by(user_id=user_id).all()
    account_ids = [acc.id for acc in accounts]
    
    if not account_ids:
        return jsonify({
            'code': 200,
            'message': '获取成功',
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
    
    from sqlalchemy import or_
    
    query = Transaction.query.filter(
        or_(
            Transaction.from_account_id.in_(account_ids),
            Transaction.to_account_id.in_(account_ids)
        )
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
    
    if direction == 'out':
        query = query.filter(Transaction.from_account_id.in_(account_ids))
    elif direction == 'in':
        query = query.filter(Transaction.to_account_id.in_(account_ids))
    
    from flask_sqlalchemy.pagination import Pagination
    
    pagination = query.order_by(Transaction.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    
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
            'from_account': txn.from_account_number,
            'to_account': txn.to_account_number,
            'is_interbank': txn.is_interbank,
            'description': txn.description,
            'created_at': txn.created_at.isoformat(),
            'completed_at': txn.completed_at.isoformat() if txn.completed_at else None
        })
    
    return jsonify({
        'code': 200,
        'message': '获取成功',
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

@api.route('/two-factor/send', methods=['POST'])
@jwt_required()
def api_send_two_factor():
    user_id = get_jwt_identity()
    data = request.get_json()
    
    purpose = data.get('purpose', 'transfer')
    
    if purpose not in ['login', 'transfer', 'password_reset', 'account_verification']:
        return jsonify({
            'code': 400,
            'message': '无效的验证用途',
            'data': None
        }), 400
    
    result = AuthService.generate_two_factor_code(user_id, purpose)
    
    return jsonify({
        'code': 200,
        'message': '验证码已发送',
        'data': {
            'expires_at': result['expires_at']
        }
    }), 200

@api.route('/two-factor/verify', methods=['POST'])
@jwt_required()
def api_verify_two_factor():
    user_id = get_jwt_identity()
    data = request.get_json()
    
    code = data.get('code')
    purpose = data.get('purpose', 'transfer')
    
    if not code:
        return jsonify({
            'code': 400,
            'message': '验证码不能为空',
            'data': None
        }), 400
    
    result = AuthService.verify_two_factor_code(user_id, code, purpose)
    
    if result['success']:
        return jsonify({
            'code': 200,
            'message': '验证成功',
            'data': {'verified': True}
        }), 200
    else:
        return jsonify({
            'code': 400,
            'message': result['message'],
            'data': None
        }), 400

@api.route('/health', methods=['GET'])
def api_health():
    return jsonify({
        'code': 200,
        'message': '服务正常',
        'data': {
            'service': 'bank_transfer_api',
            'version': '1.0.0',
            'timestamp': datetime.utcnow().isoformat()
        }
    }), 200
