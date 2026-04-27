import os
import ssl
from app import create_app, db
from app.models import User, Account, Transaction, AuditLog, SecurityLog, TwoFactorCode, DailyLimit
from flask_migrate import Migrate
from werkzeug.middleware.proxy_fix import ProxyFix

app = create_app(os.environ.get('FLASK_ENV') or 'development')
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

migrate = Migrate(app, db)

@app.shell_context_processor
def make_shell_context():
    return {
        'db': db,
        'User': User,
        'Account': Account,
        'Transaction': Transaction,
        'AuditLog': AuditLog,
        'SecurityLog': SecurityLog,
        'TwoFactorCode': TwoFactorCode,
        'DailyLimit': DailyLimit
    }

@app.cli.command('init-db')
def init_db():
    db.create_all()
    print('数据库初始化完成')

@app.cli.command('create-admin')
def create_admin():
    admin_username = os.environ.get('ADMIN_USERNAME') or 'admin'
    admin_email = os.environ.get('ADMIN_EMAIL') or 'admin@bank.com'
    admin_password = os.environ.get('ADMIN_PASSWORD') or 'Admin123!'
    
    if User.query.filter_by(username=admin_username).first():
        print('管理员账户已存在')
        return
    
    admin = User(
        username=admin_username,
        email=admin_email,
        full_name='系统管理员',
        phone_number='13800138000',
        role='admin',
        is_active=True
    )
    admin.set_password(admin_password)
    db.session.add(admin)
    db.session.commit()
    
    print(f'管理员账户创建成功')
    print(f'用户名: {admin_username}')
    print(f'邮箱: {admin_email}')
    print(f'密码: {admin_password}')

@app.cli.command('seed-data')
def seed_data():
    from decimal import Decimal
    import random
    
    test_user = User(
        username='testuser',
        email='test@example.com',
        full_name='测试用户',
        phone_number='13912345678',
        id_card_number='110101199001011234',
        role='user',
        is_active=True
    )
    test_user.set_password('Test123!')
    db.session.add(test_user)
    db.session.flush()
    
    test_account = Account(
        account_number='6228481234567890123',
        user_id=test_user.id,
        account_type='savings',
        currency='CNY',
        balance=Decimal('100000.00'),
        available_balance=Decimal('100000.00'),
        frozen_balance=Decimal('0.00'),
        status='active',
        bank_code='000001',
        branch_name='总行营业部'
    )
    db.session.add(test_account)
    
    test_user2 = User(
        username='testuser2',
        email='test2@example.com',
        full_name='测试用户2',
        phone_number='13987654321',
        role='user',
        is_active=True
    )
    test_user2.set_password('Test123!')
    db.session.add(test_user2)
    db.session.flush()
    
    test_account2 = Account(
        account_number='6228489876543210987',
        user_id=test_user2.id,
        account_type='savings',
        currency='CNY',
        balance=Decimal('50000.00'),
        available_balance=Decimal('50000.00'),
        frozen_balance=Decimal('0.00'),
        status='active',
        bank_code='000001',
        branch_name='北京分行'
    )
    db.session.add(test_account2)
    
    db.session.commit()
    
    print('测试数据创建成功')
    print('测试用户1: testuser / Test123!')
    print('测试用户2: testuser2 / Test123!')

def run_ssl(app, host='0.0.0.0', port=443):
    ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
    ssl_context.set_ciphers('ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256')
    
    cert_path = app.config.get('SSL_CERT_PATH', 'ssl/cert.pem')
    key_path = app.config.get('SSL_KEY_PATH', 'ssl/key.pem')
    
    if os.path.exists(cert_path) and os.path.exists(key_path):
        ssl_context.load_cert_chain(cert_path, key_path)
        app.run(host=host, port=port, ssl_context=ssl_context, threaded=True)
    else:
        print(f'SSL证书文件不存在 ({cert_path}, {key_path})')
        print('使用HTTP模式运行...')
        app.run(host=host, port=5000, threaded=True)

if __name__ == '__main__':
    use_ssl = os.environ.get('USE_SSL', 'false').lower() == 'true'
    
    if use_ssl:
        run_ssl(app)
    else:
        app.run(host='0.0.0.0', port=5000, debug=True, threaded=True)
