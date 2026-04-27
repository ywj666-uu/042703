import os
from datetime import timedelta
from dotenv import load_dotenv
from decimal import Decimal

load_dotenv()

BANK_CONFIG = {
    '000001': {
        'name': '本行',
        'is_interbank': False,
        'clearing_hours': ['09:00', '17:00']
    },
    '1021000': {
        'name': '中国工商银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    },
    '1031000': {
        'name': '中国农业银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    },
    '1041000': {
        'name': '中国银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    },
    '1051000': {
        'name': '中国建设银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    },
    '3012900': {
        'name': '交通银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    },
    '3021000': {
        'name': '中信银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    },
    '3031000': {
        'name': '中国光大银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    },
    '3041000': {
        'name': '华夏银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    },
    '3051000': {
        'name': '中国民生银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    },
    '3065810': {
        'name': '广发银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    },
    '3075840': {
        'name': '平安银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    },
    '3085840': {
        'name': '招商银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    },
    '3093910': {
        'name': '兴业银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    },
    '3102900': {
        'name': '上海浦东发展银行',
        'is_interbank': True,
        'clearing_hours': ['09:00', '17:00'],
        'api_endpoint': ''
    }
}

TRANSACTION_TYPE_CONFIG = {
    'transfer': {
        'name': '转账',
        'requires_approval': False,
        'max_amount': None
    },
    'interbank_transfer': {
        'name': '跨行转账',
        'requires_approval': False,
        'max_amount': None
    },
    'real_time_transfer': {
        'name': '实时转账',
        'requires_approval': False,
        'max_amount': Decimal('50000')
    }
}

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'bank_transfer_secure_key_2024_change_in_production'
    
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or \
        'mysql+pymysql://root:password@localhost/bank_system'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ECHO = False
    SQLALCHEMY_POOL_SIZE = 20
    SQLALCHEMY_MAX_OVERFLOW = 10
    SQLALCHEMY_POOL_TIMEOUT = 30
    SQLALCHEMY_POOL_RECYCLE = 3600
    SQLALCHEMY_COMMIT_ON_TEARDOWN = False
    
    JWT_SECRET_KEY = os.environ.get('JWT_SECRET_KEY') or 'jwt_bank_secure_key_2024_change_in_production'
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=2)
    JWT_REFRESH_TOKEN_EXPIRES = timedelta(days=7)
    
    SESSION_TYPE = 'filesystem'
    PERMANENT_SESSION_LIFETIME = timedelta(hours=2)
    SESSION_COOKIE_SECURE = True
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'
    
    SSL_CERT_PATH = os.environ.get('SSL_CERT_PATH') or 'ssl/cert.pem'
    SSL_KEY_PATH = os.environ.get('SSL_KEY_PATH') or 'ssl/key.pem'
    
    TRANSFER_LIMITS = {
        'single_transfer': Decimal('50000'),
        'daily_transfer': Decimal('200000'),
        'monthly_transfer': Decimal('5000000')
    }
    
    TWO_FACTOR_ENABLED = True
    TWO_FACTOR_CODE_LENGTH = 6
    TWO_FACTOR_EXPIRY_MINUTES = 5
    TWO_FACTOR_MAX_ATTEMPTS = 3
    
    LOGIN_ATTEMPTS_LIMIT = 5
    LOCKOUT_DURATION_MINUTES = 30
    
    LOG_LEVEL = 'INFO'
    LOG_FILE = 'logs/bank_system.log'
    LOG_MAX_BYTES = 10485760
    LOG_BACKUP_COUNT = 5
    
    FEE_RATE = Decimal('0.001')
    MIN_FEE = Decimal('1.00')
    MAX_FEE = Decimal('50.00')
    INTRABANK_FEE = Decimal('0.00')
    
    REAL_TIME_TRANSFER_ENABLED = True
    REAL_TIME_TRANSFER_MAX_AMOUNT = Decimal('50000')
    
    INTERBANK_SETTLEMENT_TIMEOUT_MINUTES = 30
    INTERBANK_MAX_RETRY_COUNT = 3
    INTERBANK_CLEARING_INTERVAL_HOURS = 1
    
    IDEMPOTENT_KEY_EXPIRY_HOURS = 24
    
    REDIS_URL = os.environ.get('REDIS_URL') or 'redis://localhost:6379/0'
    
    OPTIMISTIC_LOCK_ENABLED = True
    OPTIMISTIC_LOCK_MAX_RETRIES = 3
    
    DISTRIBUTED_LOCK_ENABLED = True
    DISTRIBUTED_LOCK_TIMEOUT = 30
    DISTRIBUTED_LOCK_TTL = 60
    
    OUTBOX_ENABLED = True
    OUTBOX_MAX_RETRY_COUNT = 5
    OUTBOX_RETRY_INTERVAL_MINUTES = 5
    
    COMPENSATION_ENABLED = True
    COMPENSATION_MAX_RETRIES = 3
    COMPENSATION_RETRY_INTERVAL_MINUTES = 10
    
    TRACING_ENABLED = True
    JOURNAL_SIGNATURE_ENABLED = True
    
    RECONCILIATION_TIME = '02:00'
    RECONCILIATION_AUTO_RUN = True
    
    BANK_CONFIG = BANK_CONFIG
    TRANSACTION_TYPE_CONFIG = TRANSACTION_TYPE_CONFIG
    
    @staticmethod
    def get_bank_name(bank_code):
        return BANK_CONFIG.get(bank_code, {}).get('name', f'银行{bank_code}')
    
    @staticmethod
    def is_interbank(bank_code):
        return BANK_CONFIG.get(bank_code, {}).get('is_interbank', True)
    
    @staticmethod
    def calculate_fee(amount, is_interbank):
        if not is_interbank:
            return Config.INTRABANK_FEE
        
        fee = amount * Config.FEE_RATE
        
        if fee < Config.MIN_FEE:
            fee = Config.MIN_FEE
        elif fee > Config.MAX_FEE:
            fee = Config.MAX_FEE
        
        return fee.quantize(Decimal('0.01'))

class DevelopmentConfig(Config):
    DEBUG = True
    SESSION_COOKIE_SECURE = False
    SQLALCHEMY_ECHO = False
    
    TRANSFER_LIMITS = {
        'single_transfer': Decimal('1000000'),
        'daily_transfer': Decimal('5000000'),
        'monthly_transfer': Decimal('50000000')
    }

class TestingConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    WTF_CSRF_ENABLED = False
    
    TRANSFER_LIMITS = {
        'single_transfer': Decimal('10000'),
        'daily_transfer': Decimal('50000'),
        'monthly_transfer': Decimal('500000')
    }

class ProductionConfig(Config):
    DEBUG = False
    TESTING = False
    
    SQLALCHEMY_ECHO = False
    TWO_FACTOR_ENABLED = True
    RECONCILIATION_AUTO_RUN = True

config = {
    'development': DevelopmentConfig,
    'testing': TestingConfig,
    'production': ProductionConfig,
    'default': DevelopmentConfig
}
