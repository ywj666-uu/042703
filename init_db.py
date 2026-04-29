import os
import sys
from datetime import datetime

print('='*50)
print('银行转账系统 - 数据库初始化脚本')
print('='*50)

print('\n正在初始化数据库...')

try:
    from app import create_app, db
    from app.models import User, Account, Transaction, AuditLog, SecurityLog, TwoFactorCode, DailyLimit
    
    app = create_app('development')
    
    with app.app_context():
        print('\n1. 检查数据库连接...')
        
        try:
            db.engine.connect()
            print('   [✓] 数据库连接成功')
        except Exception as e:
            print(f'   [✗] 数据库连接失败: {e}')
            print('\n请确保MySQL数据库已启动，并创建了相应的数据库。')
            print('默认数据库名称: bank_system')
            sys.exit(1)
        
        print('\n2. 创建数据库表...')
        
        db.create_all()
        
        tables = db.metadata.tables.keys()
        for table in tables:
            print(f'   [✓] 表 {table} 创建成功')
        
        print('\n3. 创建管理员账户...')
        
        admin_user = User.query.filter_by(username='admin').first()
        
        if not admin_user:
            admin = User(
                username='admin',
                email='admin@bank.com',
                full_name='系统管理员',
                phone_number='13800138000',
                role='admin',
                is_active=True
            )
            admin.set_password('Admin123!')
            db.session.add(admin)
            db.session.commit()
            
            print('   [✓] 管理员账户创建成功')
            print('   用户名: admin')
            print('   密码: Admin123!')
        else:
            print('   [i] 管理员账户已存在')
        
        print('\n4. 创建测试用户...')
        
        test_user = User.query.filter_by(username='testuser').first()
        
        if not test_user:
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
            
            def generate_account_num():
                import random
                prefix = '622848'
                middle = ''.join(random.choices('0123456789', k=10))
                check_digit = str(random.randint(0, 9))
                return prefix + middle + check_digit
            
            test_account = Account(
                account_number=generate_account_num(),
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
                account_number=generate_account_num(),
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
            
            print('   [✓] 测试用户创建成功')
            print('   测试用户1: testuser / Test123!')
            print('   测试用户2: testuser2 / Test123!')
        else:
            print('   [i] 测试用户已存在')
        
        print('\n' + '='*50)
        print('数据库初始化完成!')
        print('='*50)
        
        print('\n可用账户信息:')
        print('  管理员: admin / Admin123!')
        print('  测试用户1: testuser / Test123!')
        print('  测试用户2: testuser2 / Test123!')
        
        print('\n启动命令:')
        print('  python run.py')
        print('\n或者使用 Flask CLI:')
        print('  flask run')
        
except Exception as e:
    print(f'\n[错误] 初始化失败: {e}')
    import traceback
    traceback.print_exc()
    sys.exit(1)
