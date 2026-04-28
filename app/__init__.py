import os
import logging
import json
from decimal import Decimal
from logging.handlers import RotatingFileHandler
from flask import Flask, request, g
from flask.json.provider import DefaultJSONProvider
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, current_user
from flask_jwt_extended import JWTManager
from flask_wtf.csrf import CSRFProtect
from config import config


class DecimalJSONProvider(DefaultJSONProvider):
    
    def default(self, obj):
        if isinstance(obj, Decimal):
            return str(obj)
        return super().default(obj)


class DecimalJSONEncoder(json.JSONEncoder):
    
    def default(self, obj):
        if isinstance(obj, Decimal):
            return str(obj)
        return super().default(obj)

db = SQLAlchemy()
login_manager = LoginManager()
jwt = JWTManager()
csrf = CSRFProtect()

def create_app(config_name=None):
    if config_name is None:
        config_name = os.environ.get('FLASK_ENV') or 'default'
    
    app = Flask(__name__)
    app.config.from_object(config[config_name])
    app.json_provider_class = DecimalJSONProvider
    app.json = DecimalJSONProvider(app)
    
    db.init_app(app)
    login_manager.init_app(app)
    jwt.init_app(app)
    csrf.init_app(app)
    
    login_manager.login_view = 'auth.login'
    login_manager.login_message = '请先登录后再访问此页面'
    login_manager.session_protection = 'strong'
    
    if not app.debug and not app.testing:
        if not os.path.exists('logs'):
            os.mkdir('logs')
        
        file_handler = RotatingFileHandler(
            app.config['LOG_FILE'],
            maxBytes=app.config['LOG_MAX_BYTES'],
            backupCount=app.config['LOG_BACKUP_COUNT']
        )
        file_handler.setFormatter(logging.Formatter(
            '%(asctime)s %(levelname)s: %(message)s [in %(pathname)s:%(lineno)d]'
        ))
        file_handler.setLevel(getattr(logging, app.config['LOG_LEVEL']))
        app.logger.addHandler(file_handler)
        
        app.logger.setLevel(getattr(logging, app.config['LOG_LEVEL']))
        app.logger.info('银行转账系统启动')
    
    from app.routes.main import main as main_blueprint
    app.register_blueprint(main_blueprint)
    
    from app.routes.auth import auth as auth_blueprint
    app.register_blueprint(auth_blueprint, url_prefix='/auth')
    
    from app.routes.account import account as account_blueprint
    app.register_blueprint(account_blueprint, url_prefix='/account')
    
    from app.routes.transfer import transfer as transfer_blueprint
    app.register_blueprint(transfer_blueprint, url_prefix='/transfer')
    
    from app.routes.transaction import transaction as transaction_blueprint
    app.register_blueprint(transaction_blueprint, url_prefix='/transaction')
    
    from app.routes.admin import admin as admin_blueprint
    app.register_blueprint(admin_blueprint, url_prefix='/admin')
    
    from app.routes.api import api as api_blueprint
    app.register_blueprint(api_blueprint, url_prefix='/api')
    
    from app.utils.security import SecurityUtils
    
    @app.before_request
    def before_request():
        g.request_start_time = __import__('time').time()
        if current_user.is_authenticated:
            g.user = current_user
    
    @app.after_request
    def after_request(response):
        if hasattr(g, 'request_start_time'):
            execution_time = int((__import__('time').time() - g.request_start_time) * 1000)
            if current_user.is_authenticated:
                from app.models import AuditLog
                from app import db
                if request.method not in ['GET', 'HEAD', 'OPTIONS']:
                    pass
        SecurityUtils.add_security_headers(response)
        return response
    
    @login_manager.user_loader
    def load_user(user_id):
        from app.models import User
        return User.query.get(int(user_id))
    
    @jwt.user_identity_loader
    def user_identity_lookup(user):
        return user.id
    
    @jwt.user_lookup_loader
    def user_lookup_callback(_jwt_header, jwt_data):
        from app.models import User
        identity = jwt_data['sub']
        return User.query.filter_by(id=identity).one_or_none()
    
    return app
