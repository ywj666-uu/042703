from decimal import Decimal

class BankBaseException(Exception):
    code = 'BANK_ERROR'
    message = '银行系统错误'
    http_status = 500
    
    def __init__(self, message=None, code=None, details=None):
        self.message = message or self.message
        self.code = code or self.code
        self.details = details or {}
        super().__init__(self.message)
    
    def to_dict(self):
        return {
            'code': self.code,
            'message': self.message,
            'details': self.details,
            'http_status': self.http_status
        }

class AuthenticationError(BankBaseException):
    code = 'AUTH_ERROR'
    message = '认证失败'
    http_status = 401

class AuthorizationError(BankBaseException):
    code = 'AUTHZ_ERROR'
    message = '权限不足'
    http_status = 403

class AccountNotFoundError(BankBaseException):
    code = 'ACCOUNT_NOT_FOUND'
    message = '账户不存在'
    http_status = 404

class AccountInactiveError(BankBaseException):
    code = 'ACCOUNT_INACTIVE'
    message = '账户已停用'
    http_status = 400

class AccountFrozenError(BankBaseException):
    code = 'ACCOUNT_FROZEN'
    message = '账户已冻结'
    http_status = 400

class InsufficientBalanceError(BankBaseException):
    code = 'INSUFFICIENT_BALANCE'
    message = '余额不足'
    http_status = 400
    
    def __init__(self, required: Decimal, available: Decimal, **kwargs):
        self.required = required
        self.available = available
        super().__init__(
            message=f'余额不足：需要 {required}，可用 {available}',
            details={'required': str(required), 'available': str(available)},
            **kwargs
        )

class TransferLimitExceededError(BankBaseException):
    code = 'TRANSFER_LIMIT_EXCEEDED'
    message = '转账限额超限'
    http_status = 400
    
    def __init__(self, limit_type: str, amount: Decimal, limit: Decimal, **kwargs):
        self.limit_type = limit_type
        self.amount = amount
        self.limit = limit
        super().__init__(
            message=f'{limit_type}限额超限：转账金额 {amount}，限额 {limit}',
            details={'limit_type': limit_type, 'amount': str(amount), 'limit': str(limit)},
            **kwargs
        )

class OptimisticLockError(BankBaseException):
    code = 'OPTIMISTIC_LOCK_ERROR'
    message = '并发冲突，请重试'
    http_status = 409
    
    def __init__(self, entity: str, entity_id: str, **kwargs):
        self.entity = entity
        self.entity_id = entity_id
        super().__init__(
            message=f'{entity} 并发冲突，请重试',
            details={'entity': entity, 'entity_id': entity_id},
            **kwargs
        )

class DistributedLockError(BankBaseException):
    code = 'DISTRIBUTED_LOCK_ERROR'
    message = '获取分布式锁失败'
    http_status = 503
    
    def __init__(self, lock_key: str, **kwargs):
        self.lock_key = lock_key
        super().__init__(
            message=f'获取锁失败：{lock_key}',
            details={'lock_key': lock_key},
            **kwargs
        )

class IdempotencyConflictError(BankBaseException):
    code = 'IDEMPOTENCY_CONFLICT'
    message = '请求已存在或正在处理'
    http_status = 409
    
    def __init__(self, idempotent_key: str, status: str, **kwargs):
        self.idempotent_key = idempotent_key
        self.status = status
        super().__init__(
            message=f'幂等键冲突：{idempotent_key} 状态为 {status}',
            details={'idempotent_key': idempotent_key, 'status': status},
            **kwargs
        )

class TransactionNotFoundError(BankBaseException):
    code = 'TRANSACTION_NOT_FOUND'
    message = '交易不存在'
    http_status = 404

class TransactionStatusError(BankBaseException):
    code = 'TRANSACTION_STATUS_ERROR'
    message = '交易状态不允许此操作'
    http_status = 400
    
    def __init__(self, transaction_id: str, current_status: str, expected_status: str, **kwargs):
        self.transaction_id = transaction_id
        self.current_status = current_status
        self.expected_status = expected_status
        super().__init__(
            message=f'交易 {transaction_id} 状态错误：当前 {current_status}，期望 {expected_status}',
            details={
                'transaction_id': transaction_id,
                'current_status': current_status,
                'expected_status': expected_status
            },
            **kwargs
        )

class InterbankSettlementError(BankBaseException):
    code = 'INTERBANK_SETTLEMENT_ERROR'
    message = '跨行清算失败'
    http_status = 500
    
    def __init__(self, settlement_id: str, error_code: str = None, error_message: str = None, **kwargs):
        self.settlement_id = settlement_id
        self.error_code = error_code
        self.error_message = error_message
        super().__init__(
            message=f'跨行清算失败：{error_message or "未知错误"}',
            details={
                'settlement_id': settlement_id,
                'error_code': error_code,
                'error_message': error_message
            },
            **kwargs
        )

class CompensationError(BankBaseException):
    code = 'COMPENSATION_ERROR'
    message = '补偿操作失败'
    http_status = 500
    
    def __init__(self, compensation_id: str, error_message: str = None, **kwargs):
        self.compensation_id = compensation_id
        self.error_message = error_message
        super().__init__(
            message=f'补偿失败：{error_message or "未知错误"}',
            details={'compensation_id': compensation_id, 'error_message': error_message},
            **kwargs
        )

class OutboxDeliveryError(BankBaseException):
    code = 'OUTBOX_DELIVERY_ERROR'
    message = '消息投递失败'
    http_status = 500
    
    def __init__(self, outbox_id: str, event_type: str, error_message: str = None, **kwargs):
        self.outbox_id = outbox_id
        self.event_type = event_type
        self.error_message = error_message
        super().__init__(
            message=f'消息投递失败：{event_type}',
            details={'outbox_id': outbox_id, 'event_type': event_type, 'error_message': error_message},
            **kwargs
        )

class RiskControlError(BankBaseException):
    code = 'RISK_CONTROL_ERROR'
    message = '风险控制拦截'
    http_status = 403
    
    def __init__(self, reason: str, risk_score: int = None, **kwargs):
        self.reason = reason
        self.risk_score = risk_score
        super().__init__(
            message=f'风险控制：{reason}',
            details={'reason': reason, 'risk_score': risk_score},
            **kwargs
        )

class TwoFactorError(BankBaseException):
    code = 'TWO_FACTOR_ERROR'
    message = '双重验证失败'
    http_status = 401
    
    def __init__(self, reason: str, **kwargs):
        self.reason = reason
        super().__init__(
            message=f'双重验证失败：{reason}',
            details={'reason': reason},
            **kwargs
        )

class DatabaseTransactionError(BankBaseException):
    code = 'DB_TRANSACTION_ERROR'
    message = '数据库事务错误'
    http_status = 500
    
    def __init__(self, operation: str, original_error: Exception = None, **kwargs):
        self.operation = operation
        self.original_error = str(original_error) if original_error else None
        super().__init__(
            message=f'数据库事务错误：{operation}',
            details={'operation': operation, 'original_error': self.original_error},
            **kwargs
        )

class NetworkTimeoutError(BankBaseException):
    code = 'NETWORK_TIMEOUT'
    message = '网络超时'
    http_status = 504
    
    def __init__(self, service: str, timeout_seconds: int = None, **kwargs):
        self.service = service
        self.timeout_seconds = timeout_seconds
        super().__init__(
            message=f'{service} 网络超时',
            details={'service': service, 'timeout_seconds': timeout_seconds},
            **kwargs
        )

class ReconciliationError(BankBaseException):
    code = 'RECONCILIATION_ERROR'
    message = '对账失败'
    http_status = 500
    
    def __init__(self, reconciliation_id: str, discrepancy_count: int = 0, **kwargs):
        self.reconciliation_id = reconciliation_id
        self.discrepancy_count = discrepancy_count
        super().__init__(
            message=f'对账失败：{reconciliation_id}，发现 {discrepancy_count} 个差异',
            details={'reconciliation_id': reconciliation_id, 'discrepancy_count': discrepancy_count},
            **kwargs
        )
