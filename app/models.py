from datetime import datetime
from decimal import Decimal
from werkzeug.security import generate_password_hash, check_password_hash
from flask_login import UserMixin
from app import db

class User(UserMixin, db.Model):
    __tablename__ = 'users'
    
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    full_name = db.Column(db.String(100), nullable=False)
    id_card_number = db.Column(db.String(18), unique=True, nullable=True)
    phone_number = db.Column(db.String(20), unique=True, nullable=False)
    role = db.Column(db.String(20), default='user', nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)
    is_locked = db.Column(db.Boolean, default=False, nullable=False)
    login_attempts = db.Column(db.Integer, default=0, nullable=False)
    locked_until = db.Column(db.DateTime, nullable=True)
    two_factor_enabled = db.Column(db.Boolean, default=False, nullable=False)
    two_factor_secret = db.Column(db.String(100), nullable=True)
    last_login_at = db.Column(db.DateTime, nullable=True)
    last_login_ip = db.Column(db.String(45), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    accounts = db.relationship('Account', backref='user', lazy='dynamic', 
                               cascade='all, delete-orphan')
    audit_logs = db.relationship('AuditLog', backref='user', lazy='dynamic',
                                  cascade='all, delete-orphan')
    security_logs = db.relationship('SecurityLog', backref='user', lazy='dynamic',
                                     cascade='all, delete-orphan')
    
    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)
    
    def has_role(self, role_name):
        return self.role == role_name
    
    def is_admin(self):
        return self.role == 'admin'
    
    def __repr__(self):
        return f'<User {self.username}>'

class Account(db.Model):
    __tablename__ = 'accounts'
    
    id = db.Column(db.Integer, primary_key=True)
    account_number = db.Column(db.String(20), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    account_type = db.Column(db.String(20), default='savings', nullable=False)
    currency = db.Column(db.String(10), default='CNY', nullable=False)
    balance = db.Column(db.Numeric(18, 2), default=0.00, nullable=False)
    available_balance = db.Column(db.Numeric(18, 2), default=0.00, nullable=False)
    frozen_balance = db.Column(db.Numeric(18, 2), default=0.00, nullable=False)
    status = db.Column(db.String(20), default='active', nullable=False)
    daily_transfer_limit = db.Column(db.Numeric(18, 2), default=200000.00, nullable=False)
    single_transfer_limit = db.Column(db.Numeric(18, 2), default=50000.00, nullable=False)
    today_transferred = db.Column(db.Numeric(18, 2), default=0.00, nullable=False)
    last_transfer_date = db.Column(db.Date, nullable=True)
    bank_code = db.Column(db.String(10), default='000001', nullable=False)
    branch_name = db.Column(db.String(100), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    version = db.Column(db.Integer, default=0, nullable=False)
    
    outgoing_transactions = db.relationship('Transaction', 
                                             foreign_keys='Transaction.from_account_id',
                                             backref='from_account', lazy='dynamic')
    incoming_transactions = db.relationship('Transaction',
                                             foreign_keys='Transaction.to_account_id',
                                             backref='to_account', lazy='dynamic')
    
    def lock_optimistic(self):
        old_version = self.version
        self.version = old_version + 1
        return old_version
    
    def can_transfer(self, amount):
        if self.status != 'active':
            return False, '账户状态异常'
        if amount > self.available_balance:
            return False, '余额不足'
        if amount > self.single_transfer_limit:
            return False, f'单笔转账限额为{self.single_transfer_limit}'
        today = datetime.utcnow().date()
        if self.last_transfer_date != today:
            self.today_transferred = Decimal('0')
        if self.today_transferred + amount > self.daily_transfer_limit:
            return False, f'今日转账已达限额，剩余可转{self.daily_transfer_limit - self.today_transferred}'
        return True, None
    
    def __repr__(self):
        return f'<Account {self.account_number}>'

class Transaction(db.Model):
    __tablename__ = 'transactions'
    
    id = db.Column(db.Integer, primary_key=True)
    transaction_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    from_account_id = db.Column(db.Integer, db.ForeignKey('accounts.id'), nullable=True, index=True)
    to_account_id = db.Column(db.Integer, db.ForeignKey('accounts.id'), nullable=True, index=True)
    from_account_number = db.Column(db.String(20), nullable=False)
    to_account_number = db.Column(db.String(20), nullable=False)
    from_bank_code = db.Column(db.String(10), nullable=True)
    to_bank_code = db.Column(db.String(10), nullable=True)
    amount = db.Column(db.Numeric(18, 2), nullable=False)
    fee = db.Column(db.Numeric(18, 2), default=0.00, nullable=False)
    currency = db.Column(db.String(10), default='CNY', nullable=False)
    transaction_type = db.Column(db.String(20), nullable=False)
    transaction_status = db.Column(db.String(20), default='pending', nullable=False)
    is_interbank = db.Column(db.Boolean, default=False, nullable=False)
    is_real_time = db.Column(db.Boolean, default=True, nullable=False)
    description = db.Column(db.String(200), nullable=True)
    reference_number = db.Column(db.String(50), nullable=True)
    failure_reason = db.Column(db.String(200), nullable=True)
    processed_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    device_info = db.Column(db.String(200), nullable=True)
    risk_score = db.Column(db.Integer, nullable=True)
    risk_verified = db.Column(db.Boolean, default=False, nullable=False)
    two_factor_verified = db.Column(db.Boolean, default=False, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    version = db.Column(db.Integer, default=0, nullable=False)
    trace_id = db.Column(db.String(64), nullable=True, index=True)
    span_id = db.Column(db.String(32), nullable=True)
    
    @staticmethod
    def generate_transaction_id():
        from datetime import datetime
        import random
        import string
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        random_chars = ''.join(random.choices(string.digits, k=6))
        return f'TXN{timestamp}{random_chars}'
    
    def __repr__(self):
        return f'<Transaction {self.transaction_id}>'

class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    username = db.Column(db.String(80), nullable=True)
    action = db.Column(db.String(50), nullable=False, index=True)
    resource = db.Column(db.String(100), nullable=True)
    resource_id = db.Column(db.String(50), nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(200), nullable=True)
    status = db.Column(db.String(20), nullable=False)
    details = db.Column(db.Text, nullable=True)
    request_method = db.Column(db.String(10), nullable=True)
    request_path = db.Column(db.String(200), nullable=True)
    response_status = db.Column(db.Integer, nullable=True)
    execution_time_ms = db.Column(db.Integer, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    def __repr__(self):
        return f'<AuditLog {self.action} - {self.username}>'

class SecurityLog(db.Model):
    __tablename__ = 'security_logs'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    username = db.Column(db.String(80), nullable=True)
    event_type = db.Column(db.String(50), nullable=False, index=True)
    severity = db.Column(db.String(20), default='info', nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    location = db.Column(db.String(100), nullable=True)
    user_agent = db.Column(db.String(200), nullable=True)
    device_id = db.Column(db.String(100), nullable=True)
    details = db.Column(db.Text, nullable=True)
    is_suspicious = db.Column(db.Boolean, default=False, nullable=False)
    risk_score = db.Column(db.Integer, default=0, nullable=False)
    action_taken = db.Column(db.String(100), nullable=True)
    transaction_id = db.Column(db.String(32), nullable=True, index=True)
    resolved_at = db.Column(db.DateTime, nullable=True)
    resolved_by = db.Column(db.String(80), nullable=True)
    resolution_notes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    SEVERITY_LEVELS = {
        'low': 1,
        'medium': 2,
        'high': 3,
        'critical': 4
    }
    
    def __repr__(self):
        return f'<SecurityLog {self.event_type} - {self.severity}>'

class TwoFactorCode(db.Model):
    __tablename__ = 'two_factor_codes'
    
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    code = db.Column(db.String(10), nullable=False)
    purpose = db.Column(db.String(50), nullable=False)
    attempts = db.Column(db.Integer, default=0, nullable=False)
    is_used = db.Column(db.Boolean, default=False, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    
    def is_valid(self, code):
        from datetime import datetime
        if self.is_used:
            return False
        if self.attempts >= 3:
            return False
        if datetime.utcnow() > self.expires_at:
            return False
        return self.code == code
    
    def __repr__(self):
        return f'<TwoFactorCode {self.user_id} - {self.purpose}>'

class DailyLimit(db.Model):
    __tablename__ = 'daily_limits'
    
    id = db.Column(db.Integer, primary_key=True)
    account_id = db.Column(db.Integer, db.ForeignKey('accounts.id'), nullable=False, index=True)
    date = db.Column(db.Date, nullable=False, index=True)
    total_transferred = db.Column(db.Numeric(18, 2), default=0.00, nullable=False)
    transaction_count = db.Column(db.Integer, default=0, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (db.UniqueConstraint('account_id', 'date'),)
    
    def __repr__(self):
        return f'<DailyLimit {self.account_id} - {self.date}>'

class IdempotentKey(db.Model):
    __tablename__ = 'idempotent_keys'
    
    id = db.Column(db.Integer, primary_key=True)
    idempotent_key = db.Column(db.String(128), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    transaction_id = db.Column(db.String(32), db.ForeignKey('transactions.transaction_id'), nullable=True, index=True)
    status = db.Column(db.String(20), default='pending', nullable=False)
    result = db.Column(db.Text, nullable=True)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (
        db.UniqueConstraint('idempotent_key', name='uq_idempotent_key'),
    )
    
    def __repr__(self):
        return f'<IdempotentKey {self.idempotent_key}>'

class InterbankSettlement(db.Model):
    __tablename__ = 'interbank_settlements'
    
    SETTLEMENT_STATUS_PENDING = 'pending'
    SETTLEMENT_STATUS_PROCESSING = 'processing'
    SETTLEMENT_STATUS_SUCCESS = 'success'
    SETTLEMENT_STATUS_FAILED = 'failed'
    SETTLEMENT_STATUS_TIMEOUT = 'timeout'
    
    id = db.Column(db.Integer, primary_key=True)
    settlement_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    transaction_id = db.Column(db.String(32), db.ForeignKey('transactions.transaction_id'), nullable=False, index=True)
    from_bank_code = db.Column(db.String(10), nullable=False)
    to_bank_code = db.Column(db.String(10), nullable=False)
    amount = db.Column(db.Numeric(18, 2), nullable=False)
    fee = db.Column(db.Numeric(18, 2), default=0.00, nullable=False)
    status = db.Column(db.String(20), default=SETTLEMENT_STATUS_PENDING, nullable=False, index=True)
    retry_count = db.Column(db.Integer, default=0, nullable=False)
    max_retry_count = db.Column(db.Integer, default=3, nullable=False)
    external_reference = db.Column(db.String(100), nullable=True)
    external_response = db.Column(db.Text, nullable=True)
    error_code = db.Column(db.String(50), nullable=True)
    error_message = db.Column(db.String(500), nullable=True)
    processed_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    next_retry_at = db.Column(db.DateTime, nullable=True, index=True)
    is_notified = db.Column(db.Boolean, default=False, nullable=False)
    notification_sent_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    @staticmethod
    def generate_settlement_id():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=8))
        return f'STL{timestamp}{random_suffix}'
    
    def can_retry(self):
        return (
            self.status in [self.SETTLEMENT_STATUS_PENDING, self.SETTLEMENT_STATUS_FAILED, self.SETTLEMENT_STATUS_TIMEOUT]
            and self.retry_count < self.max_retry_count
        )
    
    def __repr__(self):
        return f'<InterbankSettlement {self.settlement_id}>'

class ReconciliationLog(db.Model):
    __tablename__ = 'reconciliation_logs'
    
    RECONCILIATION_STATUS_PENDING = 'pending'
    RECONCILIATION_STATUS_PROCESSING = 'processing'
    RECONCILIATION_STATUS_SUCCESS = 'success'
    RECONCILIATION_STATUS_FAILED = 'failed'
    RECONCILIATION_STATUS_DISCREPANCY = 'discrepancy'
    
    id = db.Column(db.Integer, primary_key=True)
    reconciliation_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    reconciliation_date = db.Column(db.Date, nullable=False, index=True)
    status = db.Column(db.String(20), default=RECONCILIATION_STATUS_PENDING, nullable=False, index=True)
    total_transactions = db.Column(db.Integer, default=0, nullable=False)
    total_amount = db.Column(db.Numeric(18, 2), default=0.00, nullable=False)
    matched_transactions = db.Column(db.Integer, default=0, nullable=False)
    matched_amount = db.Column(db.Numeric(18, 2), default=0.00, nullable=False)
    unmatched_transactions = db.Column(db.Integer, default=0, nullable=False)
    unmatched_amount = db.Column(db.Numeric(18, 2), default=0.00, nullable=False)
    discrepancy_count = db.Column(db.Integer, default=0, nullable=False)
    discrepancy_amount = db.Column(db.Numeric(18, 2), default=0.00, nullable=False)
    error_message = db.Column(db.Text, nullable=True)
    started_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    @staticmethod
    def generate_reconciliation_id():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'REC{timestamp}{random_suffix}'
    
    def __repr__(self):
        return f'<ReconciliationLog {self.reconciliation_id}>'

class ReconciliationRecord(db.Model):
    __tablename__ = 'reconciliation_records'
    
    RECORD_TYPE_DEBIT = 'debit'
    RECORD_TYPE_CREDIT = 'credit'
    
    MATCH_STATUS_MATCHED = 'matched'
    MATCH_STATUS_UNMATCHED = 'unmatched'
    MATCH_STATUS_DISCREPANCY = 'discrepancy'
    
    id = db.Column(db.Integer, primary_key=True)
    reconciliation_log_id = db.Column(db.Integer, db.ForeignKey('reconciliation_logs.id'), nullable=False, index=True)
    transaction_id = db.Column(db.String(32), db.ForeignKey('transactions.transaction_id'), nullable=True, index=True)
    external_reference = db.Column(db.String(100), nullable=True)
    record_type = db.Column(db.String(20), nullable=False)
    amount = db.Column(db.Numeric(18, 2), nullable=False)
    match_status = db.Column(db.String(20), default=MATCH_STATUS_UNMATCHED, nullable=False, index=True)
    discrepancy_type = db.Column(db.String(50), nullable=True)
    discrepancy_description = db.Column(db.String(500), nullable=True)
    is_resolved = db.Column(db.Boolean, default=False, nullable=False)
    resolved_at = db.Column(db.DateTime, nullable=True)
    resolved_by = db.Column(db.String(80), nullable=True)
    resolution_notes = db.Column(db.Text, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    reconciliation_log = db.relationship('ReconciliationLog', backref='records')
    
    def __repr__(self):
        return f'<ReconciliationRecord {self.id}>'

class TransactionJournal(db.Model):
    __tablename__ = 'transaction_journals'
    
    JOURNAL_TYPE_DEBIT = 'debit'
    JOURNAL_TYPE_CREDIT = 'credit'
    JOURNAL_TYPE_FEE = 'fee'
    JOURNAL_TYPE_REVERSAL = 'reversal'
    
    id = db.Column(db.Integer, primary_key=True)
    journal_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    transaction_id = db.Column(db.String(32), db.ForeignKey('transactions.transaction_id'), nullable=False, index=True)
    account_id = db.Column(db.Integer, db.ForeignKey('accounts.id'), nullable=False, index=True)
    journal_type = db.Column(db.String(20), nullable=False, index=True)
    amount = db.Column(db.Numeric(18, 2), nullable=False)
    balance_before = db.Column(db.Numeric(18, 2), nullable=False)
    balance_after = db.Column(db.Numeric(18, 2), nullable=False)
    description = db.Column(db.String(200), nullable=True)
    signature = db.Column(db.String(256), nullable=True)
    hash_value = db.Column(db.String(128), nullable=True, index=True)
    trace_id = db.Column(db.String(64), nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    __table_args__ = (
        db.Index('idx_journal_account_date', 'account_id', 'created_at'),
    )
    
    @staticmethod
    def generate_journal_id():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=8))
        return f'JNL{timestamp}{random_suffix}'
    
    def __repr__(self):
        return f'<TransactionJournal {self.journal_id}>'

class Outbox(db.Model):
    __tablename__ = 'outbox'
    
    OUTBOX_STATUS_PENDING = 'pending'
    OUTBOX_STATUS_PROCESSING = 'processing'
    OUTBOX_STATUS_DELIVERED = 'delivered'
    OUTBOX_STATUS_FAILED = 'failed'
    
    EVENT_TYPE_TRANSACTION_CREATED = 'transaction_created'
    EVENT_TYPE_TRANSACTION_COMPLETED = 'transaction_completed'
    EVENT_TYPE_TRANSACTION_FAILED = 'transaction_failed'
    EVENT_TYPE_INTERBANK_SETTLEMENT = 'interbank_settlement'
    EVENT_TYPE_NOTIFICATION = 'notification'
    
    id = db.Column(db.Integer, primary_key=True)
    outbox_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    event_type = db.Column(db.String(50), nullable=False, index=True)
    aggregate_id = db.Column(db.String(64), nullable=False, index=True)
    aggregate_type = db.Column(db.String(50), nullable=False)
    payload = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(20), default=OUTBOX_STATUS_PENDING, nullable=False, index=True)
    retry_count = db.Column(db.Integer, default=0, nullable=False)
    max_retry_count = db.Column(db.Integer, default=5, nullable=False)
    error_message = db.Column(db.Text, nullable=True)
    delivered_at = db.Column(db.DateTime, nullable=True)
    next_retry_at = db.Column(db.DateTime, nullable=True, index=True)
    trace_id = db.Column(db.String(64), nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (
        db.Index('idx_outbox_status_created', 'status', 'created_at'),
    )
    
    @staticmethod
    def generate_outbox_id():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=8))
        return f'OUT{timestamp}{random_suffix}'
    
    def can_retry(self):
        return (
            self.status in [self.OUTBOX_STATUS_PENDING, self.OUTBOX_STATUS_FAILED]
            and self.retry_count < self.max_retry_count
        )
    
    def __repr__(self):
        return f'<Outbox {self.outbox_id} - {self.event_type}>'

class TraceRecord(db.Model):
    __tablename__ = 'trace_records'
    
    TRACE_STATUS_START = 'start'
    TRACE_STATUS_SUCCESS = 'success'
    TRACE_STATUS_ERROR = 'error'
    TRACE_STATUS_TIMEOUT = 'timeout'
    
    id = db.Column(db.Integer, primary_key=True)
    trace_id = db.Column(db.String(64), nullable=False, index=True)
    span_id = db.Column(db.String(32), nullable=False, index=True)
    parent_span_id = db.Column(db.String(32), nullable=True, index=True)
    operation_name = db.Column(db.String(100), nullable=False, index=True)
    service_name = db.Column(db.String(50), nullable=False)
    status = db.Column(db.String(20), default=TRACE_STATUS_START, nullable=False)
    tags = db.Column(db.Text, nullable=True)
    logs = db.Column(db.Text, nullable=True)
    duration_ms = db.Column(db.Integer, nullable=True)
    error_message = db.Column(db.Text, nullable=True)
    start_time = db.Column(db.DateTime, nullable=False)
    end_time = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    __table_args__ = (
        db.Index('idx_trace_span', 'trace_id', 'span_id'),
        db.UniqueConstraint('trace_id', 'span_id', name='uq_trace_span'),
    )
    
    @staticmethod
    def generate_trace_id():
        import uuid
        return uuid.uuid4().hex
    
    @staticmethod
    def generate_span_id():
        import uuid
        return uuid.uuid4().hex[:16]
    
    def __repr__(self):
        return f'<TraceRecord {self.trace_id}:{self.span_id}>'

class CompensationRecord(db.Model):
    __tablename__ = 'compensation_records'
    
    COMPENSATION_STATUS_PENDING = 'pending'
    COMPENSATION_STATUS_PROCESSING = 'processing'
    COMPENSATION_STATUS_SUCCESS = 'success'
    COMPENSATION_STATUS_FAILED = 'failed'
    COMPENSATION_STATUS_MANUAL = 'manual'
    
    COMPENSATION_TYPE_REVERSAL = 'reversal'
    COMPENSATION_TYPE_REFUND = 'refund'
    COMPENSATION_TYPE_ADJUSTMENT = 'adjustment'
    
    id = db.Column(db.Integer, primary_key=True)
    compensation_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    transaction_id = db.Column(db.String(32), db.ForeignKey('transactions.transaction_id'), nullable=False, index=True)
    settlement_id = db.Column(db.String(32), db.ForeignKey('interbank_settlements.settlement_id'), nullable=True, index=True)
    compensation_type = db.Column(db.String(30), nullable=False, index=True)
    status = db.Column(db.String(20), default=COMPENSATION_STATUS_PENDING, nullable=False, index=True)
    reason = db.Column(db.String(500), nullable=False)
    reason_code = db.Column(db.String(50), nullable=True)
    amount = db.Column(db.Numeric(18, 2), nullable=False)
    account_id = db.Column(db.Integer, db.ForeignKey('accounts.id'), nullable=False, index=True)
    journal_id = db.Column(db.String(32), db.ForeignKey('transaction_journals.journal_id'), nullable=True, index=True)
    retry_count = db.Column(db.Integer, default=0, nullable=False)
    max_retry_count = db.Column(db.Integer, default=3, nullable=False)
    error_message = db.Column(db.Text, nullable=True)
    next_retry_at = db.Column(db.DateTime, nullable=True, index=True)
    trace_id = db.Column(db.String(64), nullable=True, index=True)
    processed_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (
        db.Index('idx_compensation_transaction_status', 'transaction_id', 'status'),
    )
    
    @staticmethod
    def generate_compensation_id():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=8))
        return f'CMP{timestamp}{random_suffix}'
    
    def can_retry(self):
        return (
            self.status in [self.COMPENSATION_STATUS_PENDING, self.COMPENSATION_STATUS_FAILED]
            and self.retry_count < self.max_retry_count
        )
    
    def __repr__(self):
        return f'<CompensationRecord {self.compensation_id}>'

class DistributedLock(db.Model):
    __tablename__ = 'distributed_locks'
    
    LOCK_STATUS_LOCKED = 'locked'
    LOCK_STATUS_RELEASED = 'released'
    LOCK_STATUS_EXPIRED = 'expired'
    
    id = db.Column(db.Integer, primary_key=True)
    lock_key = db.Column(db.String(255), unique=True, nullable=False, index=True)
    lock_owner = db.Column(db.String(100), nullable=False)
    status = db.Column(db.String(20), default=LOCK_STATUS_LOCKED, nullable=False, index=True)
    acquired_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    released_at = db.Column(db.DateTime, nullable=True)
    trace_id = db.Column(db.String(64), nullable=True)
    
    __table_args__ = (
        db.Index('idx_distributed_lock_status_expiry', 'status', 'expires_at'),
    )
    
    def is_locked(self):
        from datetime import datetime as dt
        return (
            self.status == self.LOCK_STATUS_LOCKED
            and dt.utcnow() < self.expires_at
        )
    
    def __repr__(self):
        return f'<DistributedLock {self.lock_key}>'


class VirtualAccount(db.Model):
    __tablename__ = 'virtual_accounts'
    
    ACCOUNT_TYPE_SAVINGS = 'savings'
    ACCOUNT_TYPE_CONSUMPTION = 'consumption'
    ACCOUNT_TYPE_INVESTMENT = 'investment'
    ACCOUNT_TYPE_EMERGENCY = 'emergency'
    ACCOUNT_TYPE_EDUCATION = 'education'
    ACCOUNT_TYPE_TRAVEL = 'travel'
    ACCOUNT_TYPE_CUSTOM = 'custom'
    
    id = db.Column(db.Integer, primary_key=True)
    virtual_account_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    parent_account_id = db.Column(db.Integer, db.ForeignKey('accounts.id'), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    account_name = db.Column(db.String(100), nullable=False)
    account_type = db.Column(db.String(20), default=ACCOUNT_TYPE_CUSTOM, nullable=False, index=True)
    currency = db.Column(db.String(10), default='CNY', nullable=False)
    balance = db.Column(db.Numeric(18, 2), default=Decimal('0.00'), nullable=False)
    available_balance = db.Column(db.Numeric(18, 2), default=Decimal('0.00'), nullable=False)
    frozen_balance = db.Column(db.Numeric(18, 2), default=Decimal('0.00'), nullable=False)
    status = db.Column(db.String(20), default='active', nullable=False)
    is_default = db.Column(db.Boolean, default=False, nullable=False)
    color = db.Column(db.String(7), default='#3B82F6', nullable=True)
    icon = db.Column(db.String(50), default='folder', nullable=True)
    target_amount = db.Column(db.Numeric(18, 2), nullable=True)
    description = db.Column(db.String(500), nullable=True)
    version = db.Column(db.Integer, default=0, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    parent_account = db.relationship('Account', backref='virtual_accounts')
    
    __table_args__ = (
        db.UniqueConstraint('parent_account_id', 'account_name', name='uq_virtual_account_name'),
        db.Index('idx_virtual_account_parent_type', 'parent_account_id', 'account_type'),
    )
    
    @staticmethod
    def generate_virtual_account_id():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'V{timestamp}{random_suffix}'
    
    def lock_optimistic(self):
        old_version = self.version
        self.version = old_version + 1
        return old_version
    
    def can_transfer(self, amount):
        if self.status != 'active':
            return False, '虚拟账户状态异常'
        if amount > self.available_balance:
            return False, '余额不足'
        return True, None
    
    def __repr__(self):
        return f'<VirtualAccount {self.virtual_account_id} - {self.account_name}>'


class InternalTransfer(db.Model):
    __tablename__ = 'internal_transfers'
    
    TRANSFER_TYPE_VIRTUAL_TO_VIRTUAL = 'virtual_to_virtual'
    TRANSFER_TYPE_VIRTUAL_TO_MAIN = 'virtual_to_main'
    TRANSFER_TYPE_MAIN_TO_VIRTUAL = 'main_to_virtual'
    
    id = db.Column(db.Integer, primary_key=True)
    transfer_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    from_account_type = db.Column(db.String(20), nullable=False)
    from_account_id = db.Column(db.Integer, nullable=False)
    to_account_type = db.Column(db.String(20), nullable=False)
    to_account_id = db.Column(db.Integer, nullable=False)
    amount = db.Column(db.Numeric(18, 2), nullable=False)
    currency = db.Column(db.String(10), default='CNY', nullable=False)
    transfer_type = db.Column(db.String(30), nullable=False)
    description = db.Column(db.String(200), nullable=True)
    status = db.Column(db.String(20), default='pending', nullable=False)
    failure_reason = db.Column(db.String(200), nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    trace_id = db.Column(db.String(64), nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    @staticmethod
    def generate_transfer_id():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'IT{timestamp}{random_suffix}'
    
    def __repr__(self):
        return f'<InternalTransfer {self.transfer_id}>'


class PayeeWhitelist(db.Model):
    __tablename__ = 'payee_whitelist'
    
    STATUS_PENDING = 'pending'
    STATUS_APPROVED = 'approved'
    STATUS_REJECTED = 'rejected'
    STATUS_COOLDOWN = 'cooldown'
    
    id = db.Column(db.Integer, primary_key=True)
    whitelist_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    payee_account_number = db.Column(db.String(20), nullable=False, index=True)
    payee_name = db.Column(db.String(100), nullable=False)
    payee_bank_code = db.Column(db.String(10), nullable=True)
    payee_bank_name = db.Column(db.String(100), nullable=True)
    status = db.Column(db.String(20), default=STATUS_COOLDOWN, nullable=False, index=True)
    is_verified = db.Column(db.Boolean, default=False, nullable=False)
    cooldown_until = db.Column(db.DateTime, nullable=False, index=True)
    max_transfer_amount = db.Column(db.Numeric(18, 2), nullable=True)
    total_transfer_count = db.Column(db.Integer, default=0, nullable=False)
    total_transfer_amount = db.Column(db.Numeric(18, 2), default=Decimal('0.00'), nullable=False)
    last_transfer_at = db.Column(db.DateTime, nullable=True)
    alias = db.Column(db.String(50), nullable=True)
    notes = db.Column(db.String(500), nullable=True)
    approved_at = db.Column(db.DateTime, nullable=True)
    approved_by = db.Column(db.String(80), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (
        db.UniqueConstraint('user_id', 'payee_account_number', name='uq_user_payee'),
        db.Index('idx_user_payee_status', 'user_id', 'status'),
    )
    
    @staticmethod
    def generate_whitelist_id():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'PW{timestamp}{random_suffix}'
    
    def is_in_cooldown(self):
        if self.status != self.STATUS_COOLDOWN:
            return False
        return datetime.utcnow() < self.cooldown_until
    
    def can_transfer(self, amount):
        if self.status == self.STATUS_REJECTED:
            return False, '收款人已被拒绝'
        
        if self.is_in_cooldown():
            from flask import current_app
            cooldown_max = current_app.config.get('PAYEE_COOLDOWN_MAX_AMOUNT', Decimal('5000'))
            if amount > cooldown_max:
                return False, f'冷却期内单笔限额为{cooldown_max}元'
        
        if self.max_transfer_amount and amount > self.max_transfer_amount:
            return False, f'单笔限额为{self.max_transfer_amount}元'
        
        return True, None
    
    def __repr__(self):
        return f'<PayeeWhitelist {self.payee_account_number} - {self.status}>'


class RiskEvent(db.Model):
    __tablename__ = 'risk_events'
    
    EVENT_TYPE_ANOMALY = 'anomaly'
    EVENT_TYPE_HIGH_AMOUNT = 'high_amount'
    EVENT_TYPE_NEW_LOCATION = 'new_location'
    EVENT_TYPE_NEW_DEVICE = 'new_device'
    EVENT_TYPE_UNUSUAL_TIME = 'unusual_time'
    EVENT_TYPE_HIGH_FREQUENCY = 'high_frequency'
    EVENT_TYPE_NEW_PAYEE = 'new_payee'
    EVENT_TYPE_CROSS_BORDER = 'cross_border'
    
    SEVERITY_LOW = 'low'
    SEVERITY_MEDIUM = 'medium'
    SEVERITY_HIGH = 'high'
    SEVERITY_CRITICAL = 'critical'
    
    STATUS_PENDING = 'pending'
    STATUS_REVIEWED = 'reviewed'
    STATUS_APPROVED = 'approved'
    STATUS_REJECTED = 'rejected'
    STATUS_BLOCKED = 'blocked'
    
    id = db.Column(db.Integer, primary_key=True)
    risk_event_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    account_id = db.Column(db.Integer, db.ForeignKey('accounts.id'), nullable=True, index=True)
    transaction_id = db.Column(db.String(32), db.ForeignKey('transactions.transaction_id'), nullable=True, index=True)
    event_type = db.Column(db.String(30), nullable=False, index=True)
    severity = db.Column(db.String(20), default=SEVERITY_MEDIUM, nullable=False, index=True)
    risk_score = db.Column(db.Integer, nullable=False)
    status = db.Column(db.String(20), default=STATUS_PENDING, nullable=False, index=True)
    detection_method = db.Column(db.String(50), nullable=True)
    model_name = db.Column(db.String(100), nullable=True)
    model_version = db.Column(db.String(20), nullable=True)
    anomaly_score = db.Column(db.Float, nullable=True)
    confidence = db.Column(db.Float, nullable=True)
    event_details = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    location = db.Column(db.String(100), nullable=True)
    device_info = db.Column(db.String(200), nullable=True)
    amount = db.Column(db.Numeric(18, 2), nullable=True)
    reviewed_by = db.Column(db.String(80), nullable=True)
    reviewed_at = db.Column(db.DateTime, nullable=True)
    review_notes = db.Column(db.Text, nullable=True)
    action_taken = db.Column(db.String(100), nullable=True)
    trace_id = db.Column(db.String(64), nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (
        db.Index('idx_risk_user_status', 'user_id', 'status'),
        db.Index('idx_risk_severity_created', 'severity', 'created_at'),
    )
    
    @staticmethod
    def generate_risk_event_id():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'RE{timestamp}{random_suffix}'
    
    def get_details(self):
        if self.event_details:
            try:
                return json.loads(self.event_details)
            except:
                return {'raw': self.event_details}
        return {}
    
    def __repr__(self):
        return f'<RiskEvent {self.risk_event_id} - {self.event_type}>'


class MfaVerification(db.Model):
    __tablename__ = 'mfa_verifications'
    
    METHOD_SMS = 'sms'
    METHOD_TOTP = 'totp'
    METHOD_EMAIL = 'email'
    METHOD_BIOMETRIC = 'biometric'
    METHOD_HARDWARE_KEY = 'hardware_key'
    
    PURPOSE_LOGIN = 'login'
    PURPOSE_TRANSFER = 'transfer'
    PURPOSE_PASSWORD_RESET = 'password_reset'
    PURPOSE_ACCOUNT_SETUP = 'account_setup'
    PURPOSE_PROFILE_UPDATE = 'profile_update'
    
    STATUS_PENDING = 'pending'
    STATUS_VERIFIED = 'verified'
    STATUS_EXPIRED = 'expired'
    STATUS_FAILED = 'failed'
    STATUS_LOCKED = 'locked'
    
    id = db.Column(db.Integer, primary_key=True)
    verification_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    method = db.Column(db.String(20), nullable=False, index=True)
    purpose = db.Column(db.String(30), nullable=False, index=True)
    code = db.Column(db.String(100), nullable=True)
    challenge = db.Column(db.Text, nullable=True)
    status = db.Column(db.String(20), default=STATUS_PENDING, nullable=False, index=True)
    attempts = db.Column(db.Integer, default=0, nullable=False)
    max_attempts = db.Column(db.Integer, default=3, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False, index=True)
    verified_at = db.Column(db.DateTime, nullable=True)
    transaction_id = db.Column(db.String(32), nullable=True, index=True)
    context_data = db.Column(db.Text, nullable=True)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.String(200), nullable=True)
    device_id = db.Column(db.String(100), nullable=True)
    trace_id = db.Column(db.String(64), nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (
        db.Index('idx_mfa_user_purpose', 'user_id', 'purpose'),
        db.Index('idx_mfa_transaction', 'transaction_id'),
    )
    
    @staticmethod
    def generate_verification_id():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'MF{timestamp}{random_suffix}'
    
    def get_context(self):
        if self.context_data:
            try:
                return json.loads(self.context_data)
            except:
                return {'raw': self.context_data}
        return {}
    
    def is_expired(self):
        return datetime.utcnow() > self.expires_at
    
    def is_locked(self):
        return self.status == self.STATUS_LOCKED or self.attempts >= self.max_attempts
    
    def __repr__(self):
        return f'<MfaVerification {self.verification_id} - {self.method}>'


class ExchangeRate(db.Model):
    __tablename__ = 'exchange_rates'
    
    id = db.Column(db.Integer, primary_key=True)
    rate_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    base_currency = db.Column(db.String(10), nullable=False, index=True)
    target_currency = db.Column(db.String(10), nullable=False, index=True)
    rate = db.Column(db.Numeric(18, 6), nullable=False)
    buy_rate = db.Column(db.Numeric(18, 6), nullable=True)
    sell_rate = db.Column(db.Numeric(18, 6), nullable=True)
    source = db.Column(db.String(50), nullable=True)
    is_latest = db.Column(db.Boolean, default=True, nullable=False, index=True)
    valid_from = db.Column(db.DateTime, nullable=False, index=True)
    valid_until = db.Column(db.DateTime, nullable=True)
    trace_id = db.Column(db.String(64), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    __table_args__ = (
        db.UniqueConstraint('base_currency', 'target_currency', 'valid_from', name='uq_rate_currency_time'),
        db.Index('idx_rate_latest_pair', 'is_latest', 'base_currency', 'target_currency'),
    )
    
    @staticmethod
    def generate_rate_id():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'ER{timestamp}{random_suffix}'
    
    def __repr__(self):
        return f'<ExchangeRate {self.base_currency}/{self.target_currency} = {self.rate}>'


class CurrencyConversion(db.Model):
    __tablename__ = 'currency_conversions'
    
    STATUS_PENDING = 'pending'
    STATUS_COMPLETED = 'completed'
    STATUS_FAILED = 'failed'
    
    id = db.Column(db.Integer, primary_key=True)
    conversion_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    from_account_id = db.Column(db.Integer, db.ForeignKey('accounts.id'), nullable=True, index=True)
    to_account_id = db.Column(db.Integer, db.ForeignKey('accounts.id'), nullable=True, index=True)
    from_currency = db.Column(db.String(10), nullable=False)
    to_currency = db.Column(db.String(10), nullable=False)
    from_amount = db.Column(db.Numeric(18, 2), nullable=False)
    to_amount = db.Column(db.Numeric(18, 2), nullable=False)
    exchange_rate = db.Column(db.Numeric(18, 6), nullable=False)
    fee = db.Column(db.Numeric(18, 2), default=Decimal('0.00'), nullable=False)
    total_amount = db.Column(db.Numeric(18, 2), nullable=False)
    rate_id = db.Column(db.Integer, db.ForeignKey('exchange_rates.id'), nullable=True)
    transaction_id = db.Column(db.String(32), db.ForeignKey('transactions.transaction_id'), nullable=True, index=True)
    status = db.Column(db.String(20), default=STATUS_PENDING, nullable=False, index=True)
    failure_reason = db.Column(db.String(200), nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    trace_id = db.Column(db.String(64), nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    @staticmethod
    def generate_conversion_id():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'CC{timestamp}{random_suffix}'
    
    def __repr__(self):
        return f'<CurrencyConversion {self.conversion_id}>'


class CrossBorderTransaction(db.Model):
    __tablename__ = 'cross_border_transactions'
    
    STATUS_PENDING = 'pending'
    STATUS_PROCESSING = 'processing'
    STATUS_COMPLETED = 'completed'
    STATUS_FAILED = 'failed'
    STATUS_HELD = 'held'
    
    id = db.Column(db.Integer, primary_key=True)
    cbt_id = db.Column(db.String(32), unique=True, nullable=False, index=True)
    transaction_id = db.Column(db.String(32), db.ForeignKey('transactions.transaction_id'), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    from_country = db.Column(db.String(10), nullable=False)
    to_country = db.Column(db.String(10), nullable=False)
    from_currency = db.Column(db.String(10), nullable=False)
    to_currency = db.Column(db.String(10), nullable=False)
    original_amount = db.Column(db.Numeric(18, 2), nullable=False)
    converted_amount = db.Column(db.Numeric(18, 2), nullable=False)
    exchange_rate = db.Column(db.Numeric(18, 6), nullable=False)
    fee_amount = db.Column(db.Numeric(18, 2), nullable=False)
    fee_currency = db.Column(db.String(10), default='CNY', nullable=False)
    intermediary_bank = db.Column(db.String(100), nullable=True)
    intermediary_bank_swift = db.Column(db.String(20), nullable=True)
    beneficiary_bank_swift = db.Column(db.String(20), nullable=True)
    beneficiary_iban = db.Column(db.String(34), nullable=True)
    purpose_code = db.Column(db.String(20), nullable=True)
    declaration_details = db.Column(db.Text, nullable=True)
    compliance_check_passed = db.Column(db.Boolean, default=False, nullable=False)
    compliance_check_details = db.Column(db.Text, nullable=True)
    external_reference = db.Column(db.String(100), nullable=True)
    status = db.Column(db.String(20), default=STATUS_PENDING, nullable=False, index=True)
    failure_reason = db.Column(db.String(500), nullable=True)
    processed_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    trace_id = db.Column(db.String(64), nullable=True, index=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (
        db.Index('idx_cbt_user_status', 'user_id', 'status'),
        db.Index('idx_cbt_country', 'from_country', 'to_country'),
    )
    
    @staticmethod
    def generate_cbt_id():
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'CB{timestamp}{random_suffix}'
    
    def __repr__(self):
        return f'<CrossBorderTransaction {self.cbt_id}>'


class RiskExplanationRecord(db.Model):
    __tablename__ = 'risk_explanation_records'
    
    id = db.Column(db.BigInteger, primary_key=True)
    record_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    record_type = db.Column(db.String(50), nullable=False, index=True)
    
    trace_id = db.Column(db.String(64), nullable=True, index=True)
    transaction_id = db.Column(db.String(64), nullable=True, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    
    payload = db.Column(db.Text, nullable=False)
    hash_signature = db.Column(db.String(128), nullable=False)
    
    kafka_offset = db.Column(db.BigInteger, nullable=True)
    kafka_partition = db.Column(db.Integer, nullable=True)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    indexed_at = db.Column(db.DateTime, nullable=True)
    
    __table_args__ = (
        db.Index('idx_rer_record_type', 'record_type'),
        db.Index('idx_rer_user_created', 'user_id', 'created_at'),
        db.Index('idx_rer_trace', 'trace_id'),
        db.Index('idx_rer_transaction', 'transaction_id'),
    )
    
    @staticmethod
    def generate_record_id() -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        import random
        import string
        random_suffix = ''.join(random.choices(string.ascii_uppercase + string.digits, k=6))
        return f'RE{timestamp}{random_suffix}'
    
    def verify_signature(self) -> bool:
        import hashlib
        import json
        hash_input = json.dumps(
            json.loads(self.payload) if isinstance(self.payload, str) else self.payload,
            sort_keys=True,
            default=str
        ) + self.record_id
        computed_hash = hashlib.sha256(hash_input.encode()).hexdigest()
        return computed_hash == self.hash_signature
    
    def __repr__(self):
        return f'<RiskExplanationRecord {self.record_id}>'


class ShadowComparisonRecord(db.Model):
    __tablename__ = 'shadow_comparison_records'
    
    id = db.Column(db.BigInteger, primary_key=True)
    comparison_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    trace_id = db.Column(db.String(64), nullable=False, index=True)
    transaction_id = db.Column(db.String(64), nullable=True, index=True)
    
    shadow_risk_score = db.Column(db.Numeric(10, 2), nullable=False)
    shadow_risk_level = db.Column(db.String(20), nullable=False)
    shadow_decision = db.Column(db.String(20), nullable=False)
    shadow_model = db.Column(db.String(100), nullable=True)
    shadow_fallback = db.Column(db.Boolean, default=False)
    
    actual_risk_score = db.Column(db.Numeric(10, 2), nullable=False)
    actual_risk_level = db.Column(db.String(20), nullable=False)
    actual_decision = db.Column(db.String(20), nullable=False)
    actual_model = db.Column(db.String(100), nullable=True)
    actual_fallback = db.Column(db.Boolean, default=False)
    
    has_deviation = db.Column(db.Boolean, default=False, index=True)
    deviation_types = db.Column(db.JSON, nullable=True)
    deviation_severity = db.Column(db.String(20), nullable=True, index=True)
    deviation_details = db.Column(db.JSON, nullable=True)
    
    score_delta = db.Column(db.Numeric(10, 2), nullable=True)
    level_mismatch = db.Column(db.Boolean, default=False)
    decision_mismatch = db.Column(db.Boolean, default=False)
    fallback_mismatch = db.Column(db.Boolean, default=False)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    __table_args__ = (
        db.Index('idx_scr_trace', 'trace_id'),
        db.Index('idx_scr_deviation', 'has_deviation', 'deviation_severity'),
        db.Index('idx_scr_created', 'created_at'),
        db.Index('idx_scr_transaction', 'transaction_id'),
    )
    
    @staticmethod
    def generate_comparison_id() -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'CP{timestamp}{random_suffix}'
    
    def get_deviation_summary(self) -> Dict[str, Any]:
        return {
            'comparison_id': self.comparison_id,
            'trace_id': self.trace_id,
            'has_deviation': self.has_deviation,
            'severity': self.deviation_severity,
            'shadow': {
                'score': float(self.shadow_risk_score) if self.shadow_risk_score else None,
                'level': self.shadow_risk_level,
                'decision': self.shadow_decision
            },
            'actual': {
                'score': float(self.actual_risk_score) if self.actual_risk_score else None,
                'level': self.actual_risk_level,
                'decision': self.actual_decision
            },
            'score_delta': float(self.score_delta) if self.score_delta else None,
            'created_at': self.created_at.isoformat()
        }
    
    def __repr__(self):
        return f'<ShadowComparisonRecord {self.comparison_id}>'


class DeviationAlertRecord(db.Model):
    __tablename__ = 'deviation_alert_records'
    
    id = db.Column(db.BigInteger, primary_key=True)
    alert_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    comparison_id = db.Column(db.String(64), nullable=True, index=True)
    trace_id = db.Column(db.String(64), nullable=False, index=True)
    transaction_id = db.Column(db.String(64), nullable=True, index=True)
    
    deviation_type = db.Column(db.String(50), nullable=False, index=True)
    severity = db.Column(db.String(20), nullable=False, index=True)
    
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=True)
    
    shadow_value = db.Column(db.JSON, nullable=True)
    actual_value = db.Column(db.JSON, nullable=True)
    threshold_used = db.Column(db.JSON, nullable=True)
    
    acknowledged = db.Column(db.Boolean, default=False, index=True)
    acknowledged_by = db.Column(db.String(100), nullable=True)
    acknowledged_at = db.Column(db.DateTime, nullable=True)
    acknowledge_notes = db.Column(db.Text, nullable=True)
    
    auto_acknowledged = db.Column(db.Boolean, default=False)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    __table_args__ = (
        db.Index('idx_dar_trace', 'trace_id'),
        db.Index('idx_dar_severity_ack', 'severity', 'acknowledged'),
        db.Index('idx_dar_created', 'created_at'),
        db.Index('idx_dar_type', 'deviation_type'),
        db.Index('idx_dar_comparison', 'comparison_id'),
    )
    
    @staticmethod
    def generate_alert_id() -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        import random
        import string
        random_suffix = ''.join(random.choices(string.digits, k=6))
        return f'AL{timestamp}{random_suffix}'
    
    def acknowledge(self, user: str, notes: str = '') -> bool:
        if self.acknowledged:
            return False
        
        self.acknowledged = True
        self.acknowledged_by = user
        self.acknowledged_at = datetime.utcnow()
        self.acknowledge_notes = notes
        return True
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'alert_id': self.alert_id,
            'comparison_id': self.comparison_id,
            'trace_id': self.trace_id,
            'transaction_id': self.transaction_id,
            'deviation_type': self.deviation_type,
            'severity': self.severity,
            'title': self.title,
            'description': self.description,
            'shadow_value': self.shadow_value,
            'actual_value': self.actual_value,
            'threshold_used': self.threshold_used,
            'acknowledged': self.acknowledged,
            'acknowledged_by': self.acknowledged_by,
            'acknowledged_at': self.acknowledged_at.isoformat() if self.acknowledged_at else None,
            'auto_acknowledged': self.auto_acknowledged,
            'created_at': self.created_at.isoformat()
        }
    
    def __repr__(self):
        return f'<DeviationAlertRecord {self.alert_id}>'


class UserGeoProfileRecord(db.Model):
    __tablename__ = 'user_geo_profiles'
    
    PROFILE_STATUS_ACTIVE = 'active'
    PROFILE_STATUS_INACTIVE = 'inactive'
    PROFILE_STATUS_FLAGGED = 'flagged'
    
    id = db.Column(db.BigInteger, primary_key=True)
    profile_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False, index=True)
    username = db.Column(db.String(80), nullable=True)
    
    home_latitude = db.Column(db.Float, nullable=True)
    home_longitude = db.Column(db.Float, nullable=True)
    home_country = db.Column(db.String(10), nullable=True)
    home_region = db.Column(db.String(50), nullable=True)
    home_city = db.Column(db.String(50), nullable=True)
    
    work_latitude = db.Column(db.Float, nullable=True)
    work_longitude = db.Column(db.Float, nullable=True)
    work_country = db.Column(db.String(10), nullable=True)
    work_region = db.Column(db.String(50), nullable=True)
    work_city = db.Column(db.String(50), nullable=True)
    
    common_locations_json = db.Column(db.Text, nullable=True)
    
    avg_daily_travel_distance_km = db.Column(db.Float, default=0.0)
    max_plausible_speed_kmh = db.Column(db.Float, default=1000.0)
    
    unusual_location_count = db.Column(db.Integer, default=0)
    cross_country_transaction_count = db.Column(db.Integer, default=0)
    time_travel_anomaly_count = db.Column(db.Integer, default=0)
    
    geo_embedding = db.Column(db.Text, nullable=True)
    
    status = db.Column(db.String(20), default=PROFILE_STATUS_ACTIVE, index=True)
    
    last_transaction_latitude = db.Column(db.Float, nullable=True)
    last_transaction_longitude = db.Column(db.Float, nullable=True)
    last_transaction_country = db.Column(db.String(10), nullable=True)
    last_transaction_at = db.Column(db.DateTime, nullable=True)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (
        db.Index('idx_geo_profile_user', 'user_id'),
        db.Index('idx_geo_profile_status', 'status'),
        db.Index('idx_geo_profile_country', 'home_country'),
    )
    
    @staticmethod
    def generate_profile_id() -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        return f'GEO{timestamp}'
    
    def get_common_locations(self) -> List[Dict[str, Any]]:
        if self.common_locations_json:
            try:
                return json.loads(self.common_locations_json)
            except:
                return []
        return []
    
    def set_common_locations(self, locations: List[Dict[str, Any]]):
        self.common_locations_json = json.dumps(locations, ensure_ascii=False)
    
    def get_geo_embedding(self) -> List[float]:
        if self.geo_embedding:
            try:
                return json.loads(self.geo_embedding)
            except:
                return []
        return []
    
    def set_geo_embedding(self, embedding: List[float]):
        self.geo_embedding = json.dumps(embedding)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'profile_id': self.profile_id,
            'user_id': self.user_id,
            'username': self.username,
            'home_location': {
                'latitude': self.home_latitude,
                'longitude': self.home_longitude,
                'country': self.home_country,
                'region': self.home_region,
                'city': self.home_city
            },
            'work_location': {
                'latitude': self.work_latitude,
                'longitude': self.work_longitude,
                'country': self.work_country,
                'region': self.work_region,
                'city': self.work_city
            },
            'common_locations': self.get_common_locations(),
            'avg_daily_travel_distance_km': self.avg_daily_travel_distance_km,
            'max_plausible_speed_kmh': self.max_plausible_speed_kmh,
            'unusual_location_count': self.unusual_location_count,
            'cross_country_transaction_count': self.cross_country_transaction_count,
            'time_travel_anomaly_count': self.time_travel_anomaly_count,
            'status': self.status,
            'last_transaction_location': {
                'latitude': self.last_transaction_latitude,
                'longitude': self.last_transaction_longitude,
                'country': self.last_transaction_country
            } if self.last_transaction_latitude else None,
            'last_transaction_at': self.last_transaction_at.isoformat() if self.last_transaction_at else None,
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat()
        }
    
    def __repr__(self):
        return f'<UserGeoProfileRecord {self.profile_id}>'


class SpatioTemporalAnomalyRecord(db.Model):
    __tablename__ = 'stgnn_anomaly_records'
    
    ANOMALY_STATUS_DETECTED = 'detected'
    ANOMALY_STATUS_REVIEWED = 'reviewed'
    ANOMALY_STATUS_CONFIRMED = 'confirmed'
    ANOMALY_STATUS_FALSE_POSITIVE = 'false_positive'
    
    SEVERITY_LOW = 'low'
    SEVERITY_MEDIUM = 'medium'
    SEVERITY_HIGH = 'high'
    SEVERITY_CRITICAL = 'critical'
    
    id = db.Column(db.BigInteger, primary_key=True)
    anomaly_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    
    trace_id = db.Column(db.String(64), nullable=True, index=True)
    transaction_id = db.Column(db.String(64), nullable=True, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    
    anomaly_score = db.Column(db.Float, nullable=False)
    severity = db.Column(db.String(20), nullable=False, index=True)
    status = db.Column(db.String(20), default=ANOMALY_STATUS_DETECTED, index=True)
    
    anomaly_types_json = db.Column(db.Text, nullable=True)
    analysis_details_json = db.Column(db.Text, nullable=True)
    
    from_latitude = db.Column(db.Float, nullable=True)
    from_longitude = db.Column(db.Float, nullable=True)
    from_country = db.Column(db.String(10), nullable=True)
    from_city = db.Column(db.String(50), nullable=True)
    
    to_latitude = db.Column(db.Float, nullable=True)
    to_longitude = db.Column(db.Float, nullable=True)
    to_country = db.Column(db.String(10), nullable=True)
    to_city = db.Column(db.String(50), nullable=True)
    
    required_speed_kmh = db.Column(db.Float, nullable=True)
    time_diff_hours = db.Column(db.Float, nullable=True)
    distance_km = db.Column(db.Float, nullable=True)
    
    is_acknowledged = db.Column(db.Boolean, default=False)
    acknowledged_by = db.Column(db.String(80), nullable=True)
    acknowledged_at = db.Column(db.DateTime, nullable=True)
    acknowledge_notes = db.Column(db.Text, nullable=True)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (
        db.Index('idx_stgnn_anomaly_trace', 'trace_id'),
        db.Index('idx_stgnn_anomaly_transaction', 'transaction_id'),
        db.Index('idx_stgnn_anomaly_severity', 'severity'),
        db.Index('idx_stgnn_anomaly_status', 'status'),
        db.Index('idx_stgnn_anomaly_created', 'created_at'),
    )
    
    @staticmethod
    def generate_anomaly_id() -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        return f'STAN{timestamp}'
    
    def get_anomaly_types(self) -> List[str]:
        if self.anomaly_types_json:
            try:
                return json.loads(self.anomaly_types_json)
            except:
                return []
        return []
    
    def set_anomaly_types(self, types: List[str]):
        self.anomaly_types_json = json.dumps(types)
    
    def get_analysis_details(self) -> Dict[str, Any]:
        if self.analysis_details_json:
            try:
                return json.loads(self.analysis_details_json)
            except:
                return {}
        return {}
    
    def set_analysis_details(self, details: Dict[str, Any]):
        self.analysis_details_json = json.dumps(details, ensure_ascii=False)
    
    def acknowledge(self, user: str, notes: str = '') -> bool:
        if self.is_acknowledged:
            return False
        self.is_acknowledged = True
        self.acknowledged_by = user
        self.acknowledged_at = datetime.utcnow()
        self.acknowledge_notes = notes
        return True
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'anomaly_id': self.anomaly_id,
            'trace_id': self.trace_id,
            'transaction_id': self.transaction_id,
            'user_id': self.user_id,
            'anomaly_score': self.anomaly_score,
            'severity': self.severity,
            'status': self.status,
            'anomaly_types': self.get_anomaly_types(),
            'analysis_details': self.get_analysis_details(),
            'from_location': {
                'latitude': self.from_latitude,
                'longitude': self.from_longitude,
                'country': self.from_country,
                'city': self.from_city
            } if self.from_latitude else None,
            'to_location': {
                'latitude': self.to_latitude,
                'longitude': self.to_longitude,
                'country': self.to_country,
                'city': self.to_city
            } if self.to_latitude else None,
            'required_speed_kmh': self.required_speed_kmh,
            'time_diff_hours': self.time_diff_hours,
            'distance_km': self.distance_km,
            'is_acknowledged': self.is_acknowledged,
            'acknowledged_by': self.acknowledged_by,
            'acknowledged_at': self.acknowledged_at.isoformat() if self.acknowledged_at else None,
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat()
        }
    
    def __repr__(self):
        return f'<SpatioTemporalAnomalyRecord {self.anomaly_id}>'


class FederatedPartnerRecord(db.Model):
    __tablename__ = 'federated_partners'
    
    PARTNER_TYPE_REGIONAL_BANK = 'regional_bank'
    PARTNER_TYPE_SECURITIES = 'securities'
    PARTNER_TYPE_INSURANCE = 'insurance'
    PARTNER_TYPE_PAYMENT = 'payment'
    PARTNER_TYPE_CROSS_BORDER = 'cross_border'
    PARTNER_TYPE_REGULATORY = 'regulatory'
    
    STATUS_ACTIVE = 'active'
    STATUS_INACTIVE = 'inactive'
    STATUS_SUSPENDED = 'suspended'
    
    id = db.Column(db.BigInteger, primary_key=True)
    partner_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    partner_name = db.Column(db.String(200), nullable=False)
    
    partner_type = db.Column(db.String(30), nullable=False, index=True)
    country_code = db.Column(db.String(10), nullable=False, index=True)
    region = db.Column(db.String(100), nullable=True)
    city = db.Column(db.String(100), nullable=True)
    
    bank_code = db.Column(db.String(20), nullable=True)
    swift_code = db.Column(db.String(20), nullable=True)
    
    endpoint_url = db.Column(db.String(500), nullable=True)
    public_key = db.Column(db.Text, nullable=True)
    
    supported_currencies_json = db.Column(db.Text, nullable=True)
    supported_routes_json = db.Column(db.Text, nullable=True)
    
    daily_limit = db.Column(db.Numeric(18, 2), default=Decimal('100000000'))
    single_limit = db.Column(db.Numeric(18, 2), default=Decimal('5000000'))
    
    data_samples_count = db.Column(db.BigInteger, default=0)
    participation_count = db.Column(db.Integer, default=0)
    
    is_trusted = db.Column(db.Boolean, default=False)
    is_preferred = db.Column(db.Boolean, default=False)
    status = db.Column(db.String(20), default=STATUS_ACTIVE, index=True)
    
    latitude = db.Column(db.Float, nullable=True)
    longitude = db.Column(db.Float, nullable=True)
    
    last_participation_at = db.Column(db.DateTime, nullable=True)
    
    metadata_json = db.Column(db.Text, nullable=True)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (
        db.Index('idx_fed_partner_type', 'partner_type'),
        db.Index('idx_fed_partner_country', 'country_code'),
        db.Index('idx_fed_partner_status', 'status'),
    )
    
    @staticmethod
    def generate_partner_id() -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        return f'FEDP{timestamp}'
    
    def get_supported_currencies(self) -> List[str]:
        if self.supported_currencies_json:
            try:
                return json.loads(self.supported_currencies_json)
            except:
                return []
        return []
    
    def set_supported_currencies(self, currencies: List[str]):
        self.supported_currencies_json = json.dumps(currencies)
    
    def get_supported_routes(self) -> List[str]:
        if self.supported_routes_json:
            try:
                return json.loads(self.supported_routes_json)
            except:
                return []
        return []
    
    def set_supported_routes(self, routes: List[str]):
        self.supported_routes_json = json.dumps(routes)
    
    def get_metadata(self) -> Dict[str, Any]:
        if self.metadata_json:
            try:
                return json.loads(self.metadata_json)
            except:
                return {}
        return {}
    
    def set_metadata(self, metadata: Dict[str, Any]):
        self.metadata_json = json.dumps(metadata, ensure_ascii=False)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'partner_id': self.partner_id,
            'partner_name': self.partner_name,
            'partner_type': self.partner_type,
            'country_code': self.country_code,
            'region': self.region,
            'city': self.city,
            'bank_code': self.bank_code,
            'swift_code': self.swift_code,
            'endpoint_url': self.endpoint_url,
            'supported_currencies': self.get_supported_currencies(),
            'supported_routes': self.get_supported_routes(),
            'daily_limit': float(self.daily_limit),
            'single_limit': float(self.single_limit),
            'data_samples_count': self.data_samples_count,
            'participation_count': self.participation_count,
            'is_trusted': self.is_trusted,
            'is_preferred': self.is_preferred,
            'status': self.status,
            'location': {
                'latitude': self.latitude,
                'longitude': self.longitude
            } if self.latitude else None,
            'last_participation_at': self.last_participation_at.isoformat() if self.last_participation_at else None,
            'metadata': self.get_metadata(),
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat()
        }
    
    def __repr__(self):
        return f'<FederatedPartnerRecord {self.partner_id}>'


class FederatedTrainingRoundRecord(db.Model):
    __tablename__ = 'federated_training_rounds'
    
    STATUS_IDLE = 'idle'
    STATUS_WAITING = 'waiting'
    STATUS_TRAINING = 'training'
    STATUS_AGGREGATING = 'aggregating'
    STATUS_COMPLETED = 'completed'
    STATUS_FAILED = 'failed'
    
    id = db.Column(db.BigInteger, primary_key=True)
    round_id = db.Column(db.Integer, unique=True, nullable=False, index=True)
    round_name = db.Column(db.String(200), nullable=True)
    
    model_id = db.Column(db.String(64), nullable=True, index=True)
    model_version = db.Column(db.String(20), nullable=True)
    
    status = db.Column(db.String(20), default=STATUS_IDLE, index=True)
    
    participating_partners_json = db.Column(db.Text, nullable=True)
    updates_received_count = db.Column(db.Integer, default=0)
    updates_expected_count = db.Column(db.Integer, default=0)
    
    target_accuracy = db.Column(db.Float, default=0.85)
    final_accuracy = db.Column(db.Float, nullable=True)
    
    aggregated_model_json = db.Column(db.Text, nullable=True)
    optimizer_state_json = db.Column(db.Text, nullable=True)
    
    started_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    
    metadata_json = db.Column(db.Text, nullable=True)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (
        db.Index('idx_fed_round_status', 'status'),
        db.Index('idx_fed_round_model', 'model_id'),
    )
    
    def get_participating_partners(self) -> List[str]:
        if self.participating_partners_json:
            try:
                return json.loads(self.participating_partners_json)
            except:
                return []
        return []
    
    def set_participating_partners(self, partners: List[str]):
        self.participating_partners_json = json.dumps(partners)
    
    def get_aggregated_model(self) -> Dict[str, Any]:
        if self.aggregated_model_json:
            try:
                return json.loads(self.aggregated_model_json)
            except:
                return {}
        return {}
    
    def set_aggregated_model(self, model: Dict[str, Any]):
        self.aggregated_model_json = json.dumps(model)
    
    def get_metadata(self) -> Dict[str, Any]:
        if self.metadata_json:
            try:
                return json.loads(self.metadata_json)
            except:
                return {}
        return {}
    
    def set_metadata(self, metadata: Dict[str, Any]):
        self.metadata_json = json.dumps(metadata, ensure_ascii=False)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'round_id': self.round_id,
            'round_name': self.round_name,
            'model_id': self.model_id,
            'model_version': self.model_version,
            'status': self.status,
            'participating_partners': self.get_participating_partners(),
            'updates_received': self.updates_received_count,
            'updates_expected': self.updates_expected_count,
            'target_accuracy': self.target_accuracy,
            'final_accuracy': self.final_accuracy,
            'started_at': self.started_at.isoformat() if self.started_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'metadata': self.get_metadata(),
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat()
        }
    
    def __repr__(self):
        return f'<FederatedTrainingRoundRecord {self.round_id}>'


class XAIExplanationRecord(db.Model):
    __tablename__ = 'xai_explanations'
    
    METHOD_FEATURE_IMPORTANCE = 'feature_importance'
    METHOD_SHAP = 'shap'
    METHOD_LIME = 'lime'
    METHOD_RULE_BASED = 'rule_based'
    
    id = db.Column(db.BigInteger, primary_key=True)
    explanation_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    
    transaction_id = db.Column(db.String(64), nullable=True, index=True)
    trace_id = db.Column(db.String(64), nullable=True, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    
    risk_score = db.Column(db.Float, nullable=False)
    risk_level = db.Column(db.String(20), nullable=False)
    decision = db.Column(db.String(20), nullable=False)
    
    method = db.Column(db.String(30), nullable=False)
    model_version = db.Column(db.String(20), nullable=True)
    confidence_score = db.Column(db.Float, default=1.0)
    
    feature_contributions_json = db.Column(db.Text, nullable=True)
    decision_path_json = db.Column(db.Text, nullable=True)
    risk_breakdown_json = db.Column(db.Text, nullable=True)
    
    mitigating_factors_json = db.Column(db.Text, nullable=True)
    aggravating_factors_json = db.Column(db.Text, nullable=True)
    
    human_readable_summary = db.Column(db.Text, nullable=True)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    __table_args__ = (
        db.Index('idx_xai_transaction', 'transaction_id'),
        db.Index('idx_xai_trace', 'trace_id'),
        db.Index('idx_xai_user', 'user_id'),
        db.Index('idx_xai_method', 'method'),
    )
    
    @staticmethod
    def generate_explanation_id() -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        return f'XAI{timestamp}'
    
    def get_feature_contributions(self) -> List[Dict[str, Any]]:
        if self.feature_contributions_json:
            try:
                return json.loads(self.feature_contributions_json)
            except:
                return []
        return []
    
    def set_feature_contributions(self, contributions: List[Dict[str, Any]]):
        self.feature_contributions_json = json.dumps(contributions, ensure_ascii=False)
    
    def get_decision_path(self) -> List[Dict[str, Any]]:
        if self.decision_path_json:
            try:
                return json.loads(self.decision_path_json)
            except:
                return []
        return []
    
    def set_decision_path(self, path: List[Dict[str, Any]]):
        self.decision_path_json = json.dumps(path, ensure_ascii=False)
    
    def get_risk_breakdown(self) -> Dict[str, float]:
        if self.risk_breakdown_json:
            try:
                return json.loads(self.risk_breakdown_json)
            except:
                return {}
        return {}
    
    def set_risk_breakdown(self, breakdown: Dict[str, float]):
        self.risk_breakdown_json = json.dumps(breakdown)
    
    def get_mitigating_factors(self) -> List[str]:
        if self.mitigating_factors_json:
            try:
                return json.loads(self.mitigating_factors_json)
            except:
                return []
        return []
    
    def set_mitigating_factors(self, factors: List[str]):
        self.mitigating_factors_json = json.dumps(factors)
    
    def get_aggravating_factors(self) -> List[str]:
        if self.aggravating_factors_json:
            try:
                return json.loads(self.aggravating_factors_json)
            except:
                return []
        return []
    
    def set_aggravating_factors(self, factors: List[str]):
        self.aggravating_factors_json = json.dumps(factors)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'explanation_id': self.explanation_id,
            'transaction_id': self.transaction_id,
            'trace_id': self.trace_id,
            'user_id': self.user_id,
            'risk_score': self.risk_score,
            'risk_level': self.risk_level,
            'decision': self.decision,
            'method': self.method,
            'model_version': self.model_version,
            'confidence_score': self.confidence_score,
            'feature_contributions': self.get_feature_contributions(),
            'decision_path': self.get_decision_path(),
            'risk_breakdown': self.get_risk_breakdown(),
            'mitigating_factors': self.get_mitigating_factors(),
            'aggravating_factors': self.get_aggravating_factors(),
            'human_readable_summary': self.human_readable_summary,
            'created_at': self.created_at.isoformat()
        }
    
    def __repr__(self):
        return f'<XAIExplanationRecord {self.explanation_id}>'


class RegulatoryAuditReportRecord(db.Model):
    __tablename__ = 'regulatory_audit_reports'
    
    REPORT_TYPE_TRANSACTION = 'transaction'
    REPORT_TYPE_USER_PROFILE = 'user_profile'
    REPORT_TYPE_RISK_ASSESSMENT = 'risk_assessment'
    REPORT_TYPE_COMPLIANCE = 'compliance'
    REPORT_TYPE_PERIODIC = 'periodic'
    REPORT_TYPE_REGULATORY = 'regulatory'
    
    STATUS_GENERATED = 'generated'
    STATUS_SUBMITTED = 'submitted'
    STATUS_REVIEWED = 'reviewed'
    
    id = db.Column(db.BigInteger, primary_key=True)
    report_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    report_type = db.Column(db.String(30), nullable=False, index=True)
    
    start_date = db.Column(db.DateTime, nullable=False)
    end_date = db.Column(db.DateTime, nullable=False)
    
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    transaction_id = db.Column(db.String(64), nullable=True, index=True)
    
    summary_json = db.Column(db.Text, nullable=True)
    risk_breakdown_json = db.Column(db.Text, nullable=True)
    compliance_checks_json = db.Column(db.Text, nullable=True)
    xai_explanations_json = db.Column(db.Text, nullable=True)
    
    transactions_count = db.Column(db.Integer, default=0)
    total_amount = db.Column(db.Numeric(18, 2), default=Decimal('0'))
    
    hash_signature = db.Column(db.String(256), nullable=True)
    is_verified = db.Column(db.Boolean, default=False)
    
    status = db.Column(db.String(20), default=STATUS_GENERATED, index=True)
    
    submitted_at = db.Column(db.DateTime, nullable=True)
    submitted_by = db.Column(db.String(80), nullable=True)
    
    full_report_content = db.Column(db.Text, nullable=True)
    
    metadata_json = db.Column(db.Text, nullable=True)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    
    __table_args__ = (
        db.Index('idx_audit_report_type', 'report_type'),
        db.Index('idx_audit_report_status', 'status'),
        db.Index('idx_audit_report_period', 'start_date', 'end_date'),
    )
    
    @staticmethod
    def generate_report_id() -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        return f'AUD{timestamp}'
    
    def get_summary(self) -> Dict[str, Any]:
        if self.summary_json:
            try:
                return json.loads(self.summary_json)
            except:
                return {}
        return {}
    
    def set_summary(self, summary: Dict[str, Any]):
        self.summary_json = json.dumps(summary, ensure_ascii=False)
    
    def get_risk_breakdown(self) -> Dict[str, Any]:
        if self.risk_breakdown_json:
            try:
                return json.loads(self.risk_breakdown_json)
            except:
                return {}
        return {}
    
    def set_risk_breakdown(self, breakdown: Dict[str, Any]):
        self.risk_breakdown_json = json.dumps(breakdown)
    
    def get_compliance_checks(self) -> List[Dict[str, Any]]:
        if self.compliance_checks_json:
            try:
                return json.loads(self.compliance_checks_json)
            except:
                return []
        return []
    
    def set_compliance_checks(self, checks: List[Dict[str, Any]]):
        self.compliance_checks_json = json.dumps(checks)
    
    def get_xai_explanations(self) -> List[Dict[str, Any]]:
        if self.xai_explanations_json:
            try:
                return json.loads(self.xai_explanations_json)
            except:
                return []
        return []
    
    def set_xai_explanations(self, explanations: List[Dict[str, Any]]):
        self.xai_explanations_json = json.dumps(explanations)
    
    def get_metadata(self) -> Dict[str, Any]:
        if self.metadata_json:
            try:
                return json.loads(self.metadata_json)
            except:
                return {}
        return {}
    
    def set_metadata(self, metadata: Dict[str, Any]):
        self.metadata_json = json.dumps(metadata, ensure_ascii=False)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'report_id': self.report_id,
            'report_type': self.report_type,
            'start_date': self.start_date.isoformat(),
            'end_date': self.end_date.isoformat(),
            'user_id': self.user_id,
            'transaction_id': self.transaction_id,
            'summary': self.get_summary(),
            'risk_breakdown': self.get_risk_breakdown(),
            'compliance_checks': self.get_compliance_checks(),
            'xai_explanations': self.get_xai_explanations(),
            'transactions_count': self.transactions_count,
            'total_amount': float(self.total_amount),
            'hash_signature': self.hash_signature,
            'is_verified': self.is_verified,
            'status': self.status,
            'submitted_at': self.submitted_at.isoformat() if self.submitted_at else None,
            'submitted_by': self.submitted_by,
            'metadata': self.get_metadata(),
            'created_at': self.created_at.isoformat()
        }
    
    def __repr__(self):
        return f'<RegulatoryAuditReportRecord {self.report_id}>'


class RegionalPartnerRecord(db.Model):
    __tablename__ = 'regional_partners'
    
    PARTNER_TYPE_REGIONAL_BANK = 'regional_bank'
    PARTNER_TYPE_SECURITIES = 'securities_firm'
    PARTNER_TYPE_INSURANCE = 'insurance'
    PARTNER_TYPE_PAYMENT = 'payment_processor'
    PARTNER_TYPE_CROSS_BORDER = 'cross_border'
    
    STATUS_ACTIVE = 'active'
    STATUS_INACTIVE = 'inactive'
    STATUS_SUSPENDED = 'suspended'
    
    id = db.Column(db.BigInteger, primary_key=True)
    partner_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    partner_name = db.Column(db.String(200), nullable=False)
    
    partner_type = db.Column(db.String(30), nullable=False, index=True)
    country_code = db.Column(db.String(10), nullable=False, index=True)
    region = db.Column(db.String(100), nullable=True)
    city = db.Column(db.String(100), nullable=True)
    
    bank_code = db.Column(db.String(20), nullable=True)
    swift_code = db.Column(db.String(20), nullable=True)
    
    supported_currencies_json = db.Column(db.Text, nullable=True)
    supported_route_types_json = db.Column(db.Text, nullable=True)
    
    daily_limit = db.Column(db.Numeric(18, 2), default=Decimal('100000000'))
    single_limit = db.Column(db.Numeric(18, 2), default=Decimal('5000000'))
    
    today_volume = db.Column(db.Numeric(18, 2), default=Decimal('0'))
    total_volume = db.Column(db.Numeric(18, 2), default=Decimal('0'))
    
    transaction_count = db.Column(db.BigInteger, default=0)
    
    is_active = db.Column(db.Boolean, default=True)
    is_preferred = db.Column(db.Boolean, default=False)
    status = db.Column(db.String(20), default=STATUS_ACTIVE, index=True)
    
    latitude = db.Column(db.Float, nullable=True)
    longitude = db.Column(db.Float, nullable=True)
    
    reliability_score = db.Column(db.Float, default=0.95)
    
    metadata_json = db.Column(db.Text, nullable=True)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (
        db.Index('idx_regional_partner_type', 'partner_type'),
        db.Index('idx_regional_partner_country', 'country_code'),
        db.Index('idx_regional_partner_status', 'status'),
    )
    
    @staticmethod
    def generate_partner_id() -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        return f'REGP{timestamp}'
    
    def get_supported_currencies(self) -> List[str]:
        if self.supported_currencies_json:
            try:
                return json.loads(self.supported_currencies_json)
            except:
                return []
        return []
    
    def set_supported_currencies(self, currencies: List[str]):
        self.supported_currencies_json = json.dumps(currencies)
    
    def get_supported_route_types(self) -> List[str]:
        if self.supported_route_types_json:
            try:
                return json.loads(self.supported_route_types_json)
            except:
                return []
        return []
    
    def set_supported_route_types(self, routes: List[str]):
        self.supported_route_types_json = json.dumps(routes)
    
    def get_metadata(self) -> Dict[str, Any]:
        if self.metadata_json:
            try:
                return json.loads(self.metadata_json)
            except:
                return {}
        return {}
    
    def set_metadata(self, metadata: Dict[str, Any]):
        self.metadata_json = json.dumps(metadata, ensure_ascii=False)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'partner_id': self.partner_id,
            'partner_name': self.partner_name,
            'partner_type': self.partner_type,
            'country_code': self.country_code,
            'region': self.region,
            'city': self.city,
            'bank_code': self.bank_code,
            'swift_code': self.swift_code,
            'supported_currencies': self.get_supported_currencies(),
            'supported_route_types': self.get_supported_route_types(),
            'daily_limit': float(self.daily_limit),
            'single_limit': float(self.single_limit),
            'today_volume': float(self.today_volume),
            'total_volume': float(self.total_volume),
            'transaction_count': self.transaction_count,
            'is_active': self.is_active,
            'is_preferred': self.is_preferred,
            'status': self.status,
            'location': {
                'latitude': self.latitude,
                'longitude': self.longitude
            } if self.latitude else None,
            'reliability_score': self.reliability_score,
            'metadata': self.get_metadata(),
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat()
        }
    
    def __repr__(self):
        return f'<RegionalPartnerRecord {self.partner_id}>'


class MultilateralPaymentRecord(db.Model):
    __tablename__ = 'multilateral_payments'
    
    DIRECTION_INBOUND = 'inbound'
    DIRECTION_OUTBOUND = 'outbound'
    DIRECTION_INTERNAL = 'internal'
    
    ROUTE_TYPE_DIRECT = 'direct'
    ROUTE_TYPE_CORRESPONDENT = 'correspondent'
    ROUTE_TYPE_SWIFT = 'swift'
    ROUTE_TYPE_CIPS = 'cips'
    
    COMPLIANCE_PENDING = 'pending'
    COMPLIANCE_APPROVED = 'approved'
    COMPLIANCE_REJECTED = 'rejected'
    COMPLIANCE_HELD = 'held'
    COMPLIANCE_FLAGGED = 'flagged'
    
    STATUS_PENDING = 'pending'
    STATUS_PROCESSING = 'processing'
    STATUS_COMPLETED = 'completed'
    STATUS_FAILED = 'failed'
    STATUS_HELD = 'held'
    
    id = db.Column(db.BigInteger, primary_key=True)
    payment_id = db.Column(db.String(64), unique=True, nullable=False, index=True)
    transaction_id = db.Column(db.String(64), nullable=True, index=True)
    trace_id = db.Column(db.String(64), nullable=True, index=True)
    
    from_user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=True, index=True)
    from_account_id = db.Column(db.Integer, db.ForeignKey('accounts.id'), nullable=True, index=True)
    from_currency = db.Column(db.String(10), default='CNY', nullable=False)
    
    to_partner_id = db.Column(db.String(64), nullable=True, index=True)
    to_country = db.Column(db.String(10), nullable=True)
    to_currency = db.Column(db.String(10), default='CNY', nullable=False)
    
    original_amount = db.Column(db.Numeric(18, 2), nullable=False)
    converted_amount = db.Column(db.Numeric(18, 2), nullable=False)
    exchange_rate = db.Column(db.Numeric(18, 6), nullable=False)
    fee_amount = db.Column(db.Numeric(18, 2), default=Decimal('0'))
    
    payment_direction = db.Column(db.String(20), nullable=False, index=True)
    route_type = db.Column(db.String(20), nullable=False, index=True)
    
    from_latitude = db.Column(db.Float, nullable=True)
    from_longitude = db.Column(db.Float, nullable=True)
    from_country_code = db.Column(db.String(10), nullable=True)
    
    to_latitude = db.Column(db.Float, nullable=True)
    to_longitude = db.Column(db.Float, nullable=True)
    to_country_code = db.Column(db.String(10), nullable=True)
    
    compliance_status = db.Column(db.String(20), default=COMPLIANCE_PENDING, index=True)
    compliance_checks_json = db.Column(db.Text, nullable=True)
    
    stgnn_anomaly_id = db.Column(db.String(64), nullable=True)
    stgnn_anomaly_score = db.Column(db.Float, nullable=True)
    
    status = db.Column(db.String(20), default=STATUS_PENDING, index=True)
    failure_reason = db.Column(db.String(500), nullable=True)
    
    processed_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    
    metadata_json = db.Column(db.Text, nullable=True)
    
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    
    __table_args__ = (
        db.Index('idx_mlp_transaction', 'transaction_id'),
        db.Index('idx_mlp_trace', 'trace_id'),
        db.Index('idx_mlp_from_user', 'from_user_id'),
        db.Index('idx_mlp_direction', 'payment_direction'),
        db.Index('idx_mlp_route', 'route_type'),
        db.Index('idx_mlp_compliance', 'compliance_status'),
        db.Index('idx_mlp_status', 'status'),
    )
    
    @staticmethod
    def generate_payment_id() -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        return f'MLP{timestamp}'
    
    def get_compliance_checks(self) -> List[Dict[str, Any]]:
        if self.compliance_checks_json:
            try:
                return json.loads(self.compliance_checks_json)
            except:
                return []
        return []
    
    def set_compliance_checks(self, checks: List[Dict[str, Any]]):
        self.compliance_checks_json = json.dumps(checks)
    
    def get_metadata(self) -> Dict[str, Any]:
        if self.metadata_json:
            try:
                return json.loads(self.metadata_json)
            except:
                return {}
        return {}
    
    def set_metadata(self, metadata: Dict[str, Any]):
        self.metadata_json = json.dumps(metadata, ensure_ascii=False)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'payment_id': self.payment_id,
            'transaction_id': self.transaction_id,
            'trace_id': self.trace_id,
            'from_user_id': self.from_user_id,
            'from_account_id': self.from_account_id,
            'from_currency': self.from_currency,
            'to_partner_id': self.to_partner_id,
            'to_country': self.to_country,
            'to_currency': self.to_currency,
            'original_amount': float(self.original_amount),
            'converted_amount': float(self.converted_amount),
            'exchange_rate': float(self.exchange_rate),
            'fee_amount': float(self.fee_amount),
            'payment_direction': self.payment_direction,
            'route_type': self.route_type,
            'from_location': {
                'latitude': self.from_latitude,
                'longitude': self.from_longitude,
                'country_code': self.from_country_code
            } if self.from_latitude else None,
            'to_location': {
                'latitude': self.to_latitude,
                'longitude': self.to_longitude,
                'country_code': self.to_country_code
            } if self.to_latitude else None,
            'compliance_status': self.compliance_status,
            'compliance_checks': self.get_compliance_checks(),
            'stgnn_anomaly_id': self.stgnn_anomaly_id,
            'stgnn_anomaly_score': self.stgnn_anomaly_score,
            'status': self.status,
            'failure_reason': self.failure_reason,
            'processed_at': self.processed_at.isoformat() if self.processed_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'metadata': self.get_metadata(),
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat()
        }
    
    def __repr__(self):
        return f'<MultilateralPaymentRecord {self.payment_id}>'

