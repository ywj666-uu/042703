from flask import Blueprint, render_template, redirect, url_for, jsonify
from flask_login import current_user, login_required

main = Blueprint('main', __name__)

@main.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('account.dashboard'))
    return redirect(url_for('auth.login'))

@main.route('/health')
def health_check():
    return jsonify({
        'status': 'healthy',
        'service': 'bank_transfer_system',
        'version': '1.0.0'
    }), 200

@main.route('/dashboard')
@login_required
def dashboard():
    return redirect(url_for('account.dashboard'))
