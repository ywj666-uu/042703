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
