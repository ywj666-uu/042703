from app.routes.main import main
from app.routes.auth import auth
from app.routes.account import account
from app.routes.transfer import transfer
from app.routes.transaction import transaction
from app.routes.admin import admin
from app.routes.api import api

__all__ = [
    'main',
    'auth',
    'account',
    'transfer',
    'transaction',
    'admin',
    'api'
]
