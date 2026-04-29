from flask import Blueprint, request, jsonify, session, redirect, url_for, flash
from flask_login import login_user, logout_user, login_required, current_user
from werkzeug.security import check_password_hash
from app import db
from app.models import User
from app.services.user_service import UserService, AuthService
from app.utils.security import SecurityUtils, login_required_api
from app.utils.logger import AuditLogger, SecurityLogger

auth = Blueprint('auth', __name__)

@auth.route('/register', methods=['POST'])
def register():
    data = request.get_json() if request.is_json else request.form
    
    required_fields = ['username', 'email', 'password', 'full_name', 'phone_number']
    for field in required_fields:
        if not data.get(field):
            return jsonify({'success': False, 'error': f'{field} 不能为空'}), 400
    
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    full_name = data.get('full_name')
    phone_number = data.get('phone_number')
    id_card_number = data.get('id_card_number')
    
    if len(password) < 8:
        return jsonify({'success': False, 'error': '密码长度至少8位'}), 400
    
    result = UserService.register(
        username=username,
        email=email,
        password=password,
        full_name=full_name,
        phone_number=phone_number,
        id_card_number=id_card_number
    )
    
    if result['success']:
        return jsonify(result), 201
    else:
        return jsonify(result), 400

@auth.route('/login', methods=['POST'])
def login():
    data = request.get_json() if request.is_json else request.form
    
    username = data.get('username')
    password = data.get('password')
    
    if not username or not password:
        return jsonify({'success': False, 'error': '用户名和密码不能为空'}), 400
    
    ip_address = SecurityUtils.get_client_ip()
    user_agent = request.user_agent.string if request.user_agent else None
    
    result = UserService.login(
        username=username,
        password=password,
        ip_address=ip_address,
        user_agent=user_agent
    )
    
    if not result['success']:
        return jsonify(result), 401
    
    user = User.query.get(result['user_id'])
    
    if result.get('needs_two_factor'):
        session['pending_user_id'] = user.id
        session['two_factor_purpose'] = 'login'
        
        AuthService.generate_two_factor_code(user.id, 'login')
        
        return jsonify({
            'success': True,
            'needs_two_factor': True,
            'message': '请输入验证码完成登录',
            'two_factor_purpose': 'login'
        }), 200
    
    login_user(user, remember=False)
    session.permanent = True
    
    return jsonify({
        'success': True,
        'message': '登录成功',
        'user': {
            'id': user.id,
            'username': user.username,
            'full_name': user.full_name,
            'role': user.role
        }
    }), 200

@auth.route('/two-factor/verify', methods=['POST'])
def verify_two_factor():
    data = request.get_json() if request.is_json else request.form
    
    code = data.get('code')
    purpose = data.get('purpose')
    
    if not code:
        return jsonify({'success': False, 'error': '验证码不能为空'}), 400
    
    user_id = None
    
    if purpose == 'login' and 'pending_user_id' in session:
        user_id = session.get('pending_user_id')
    elif current_user.is_authenticated:
        user_id = current_user.id
    
    if not user_id:
        return jsonify({'success': False, 'error': '请先登录'}), 401
    
    result = AuthService.verify_two_factor_code(user_id, code, purpose)
    
    if not result['success']:
        return jsonify(result), 400
    
    if purpose == 'login':
        user = User.query.get(user_id)
        login_user(user, remember=False)
        session.pop('pending_user_id', None)
        session.pop('two_factor_purpose', None)
        
        return jsonify({
            'success': True,
            'message': '登录成功',
            'user': {
                'id': user.id,
                'username': user.username,
                'full_name': user.full_name,
                'role': user.role
            }
        }), 200
    
    return jsonify({
        'success': True,
        'message': '验证成功',
        'verified': True
    }), 200

@auth.route('/two-factor/send', methods=['POST'])
@login_required_api
def send_two_factor():
    data = request.get_json() if request.is_json else request.form
    purpose = data.get('purpose', 'transfer')
    
    if purpose not in ['login', 'transfer', 'password_reset', 'account_verification']:
        return jsonify({'success': False, 'error': '无效的验证用途'}), 400
    
    result = AuthService.generate_two_factor_code(current_user.id, purpose)
    
    return jsonify({
        'success': True,
        'message': '验证码已发送',
        'expires_at': result['expires_at']
    }), 200

@auth.route('/logout', methods=['POST', 'GET'])
@login_required
def logout():
    username = current_user.username
    logout_user()
    session.clear()
    
    AuditLogger.log('logout', 'user', None, 'success')
    
    return jsonify({
        'success': True,
        'message': '已退出登录'
    }), 200

@auth.route('/me', methods=['GET'])
@login_required_api
def get_current_user():
    result = UserService.get_user_profile(current_user.id)
    
    if result['success']:
        return jsonify(result), 200
    else:
        return jsonify(result), 404

@auth.route('/password/change', methods=['POST'])
@login_required_api
def change_password():
    data = request.get_json() if request.is_json else request.form
    
    old_password = data.get('old_password')
    new_password = data.get('new_password')
    
    if not old_password or not new_password:
        return jsonify({'success': False, 'error': '请输入原密码和新密码'}), 400
    
    result = UserService.update_password(
        user_id=current_user.id,
        old_password=old_password,
        new_password=new_password
    )
    
    if result['success']:
        return jsonify(result), 200
    else:
        return jsonify(result), 400

@auth.route('/password/reset-request', methods=['POST'])
def reset_password_request():
    data = request.get_json() if request.is_json else request.form
    email = data.get('email')
    
    if not email:
        return jsonify({'success': False, 'error': '请输入邮箱地址'}), 400
    
    result = UserService.reset_password_request(email)
    return jsonify(result), 200

@auth.route('/password/reset', methods=['POST'])
def reset_password():
    data = request.get_json() if request.is_json else request.form
    
    token = data.get('token')
    new_password = data.get('new_password')
    
    if not token or not new_password:
        return jsonify({'success': False, 'error': '缺少必要参数'}), 400
    
    result = UserService.reset_password(token, new_password)
    
    if result['success']:
        return jsonify(result), 200
    else:
        return jsonify(result), 400

@auth.route('/two-factor/enable', methods=['POST'])
@login_required_api
def enable_two_factor():
    result = AuthService.enable_two_factor(current_user.id)
    
    if result['success']:
        return jsonify(result), 200
    else:
        return jsonify(result), 400

@auth.route('/two-factor/disable', methods=['POST'])
@login_required_api
def disable_two_factor():
    data = request.get_json() if request.is_json else request.form
    code = data.get('code')
    
    if code:
        verify_result = AuthService.verify_two_factor_code(
            current_user.id, code, 'account_verification'
        )
        if not verify_result['success']:
            return jsonify(verify_result), 400
    
    result = AuthService.disable_two_factor(current_user.id)
    
    if result['success']:
        return jsonify(result), 200
    else:
        return jsonify(result), 400

@auth.route('/profile', methods=['PUT'])
@login_required_api
def update_profile():
    data = request.get_json() if request.is_json else request.form
    
    update_fields = {}
    if 'email' in data:
        update_fields['email'] = data.get('email')
    if 'phone_number' in data:
        update_fields['phone_number'] = data.get('phone_number')
    if 'full_name' in data:
        update_fields['full_name'] = data.get('full_name')
    
    if not update_fields:
        return jsonify({'success': False, 'error': '没有可更新的字段'}), 400
    
    result = UserService.update_profile(current_user.id, **update_fields)
    
    if result['success']:
        return jsonify(result), 200
    else:
        return jsonify(result), 400
