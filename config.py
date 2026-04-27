import os
from datetime import timedelta
from dotenv import load_dotenv

load_dotenv()

class Config:
    SECRET_KEY = os.environ.get('SECRET_KEY') or 'bank_transfer_secure_key_2024'
    
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or \
        'mysql+pymysql://root:password@localhost/bank_system'
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ECHO = False
    
    JWT_SECRET_KEY = os.environ.get('JWT_SECRET_KEY') or 'jwt_bank_secure_key_2024'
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
        'single_transfer': 50000,
        'daily_transfer': 200000,
        'monthly_transfer': 5000000
    }
    
    TWO_FACTOR_ENABLED = True
    LOGIN_ATTEMPTS_LIMIT = 5
    LOCKOUT_DURATION_MINUTES = 30
    
    LOG_LEVEL = 'INFO'
    LOG_FILE = 'logs/bank_system.log'
    LOG_MAX_BYTES = 10485760
    LOG_BACKUP_COUNT = 5
    
    INTERBANK_FEE = 0.001
    REAL_TIME_TRANSFER_ENABLED = True
    
class DevelopmentConfig(Config):
    DEBUG = True
    SESSION_COOKIE_SECURE = False
    SQLALCHEMY_ECHO = True

class TestingConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    WTF_CSRF_ENABLED = False

class ProductionConfig(Config):
    DEBUG = False
    TESTING = False

config = {
    'development': DevelopmentConfig,
    'testing': TestingConfig,
    'production': ProductionConfig,
    'default': DevelopmentConfig
}
