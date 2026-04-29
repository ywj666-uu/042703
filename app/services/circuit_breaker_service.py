import time
import threading
import functools
from datetime import datetime, timedelta
from enum import Enum
from typing import Dict, Any, Optional, Callable, TypeVar, Tuple
from dataclasses import dataclass, field
from collections import deque
from flask import current_app
import logging

logger = logging.getLogger(__name__)

T = TypeVar('T')


class CircuitState(Enum):
    CLOSED = 'closed'
    OPEN = 'open'
    HALF_OPEN = 'half_open'


class FailureType(Enum):
    TIMEOUT = 'timeout'
    EXCEPTION = 'exception'
    THRESHOLD_EXCEEDED = 'threshold_exceeded'
    CIRCUIT_OPEN = 'circuit_open'


@dataclass
class CircuitMetrics:
    total_requests: int = 0
    success_count: int = 0
    failure_count: int = 0
    timeout_count: int = 0
    total_execution_time_ms: int = 0
    last_failure_time: Optional[datetime] = None
    last_failure_type: Optional[FailureType] = None
    last_failure_message: str = ''
    
    def reset(self):
        self.total_requests = 0
        self.success_count = 0
        self.failure_count = 0
        self.timeout_count = 0
        self.total_execution_time_ms = 0
    
    def record_success(self, execution_time_ms: int):
        self.total_requests += 1
        self.success_count += 1
        self.total_execution_time_ms += execution_time_ms
    
    def record_failure(self, execution_time_ms: int, failure_type: FailureType, message: str = ''):
        self.total_requests += 1
        self.failure_count += 1
        self.total_execution_time_ms += execution_time_ms
        self.last_failure_time = datetime.utcnow()
        self.last_failure_type = failure_type
        self.last_failure_message = message
        
        if failure_type == FailureType.TIMEOUT:
            self.timeout_count += 1
    
    @property
    def failure_rate(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return self.failure_count / self.total_requests
    
    @property
    def avg_execution_time_ms(self) -> float:
        if self.success_count == 0:
            return 0.0
        return self.total_execution_time_ms / self.success_count
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'total_requests': self.total_requests,
            'success_count': self.success_count,
            'failure_count': self.failure_count,
            'timeout_count': self.timeout_count,
            'failure_rate': round(self.failure_rate * 100, 2),
            'avg_execution_time_ms': round(self.avg_execution_time_ms, 2),
            'last_failure_time': self.last_failure_time.isoformat() if self.last_failure_time else None,
            'last_failure_type': self.last_failure_type.value if self.last_failure_type else None,
            'last_failure_message': self.last_failure_message
        }


@dataclass
class CircuitConfig:
    name: str
    failure_threshold: float = 0.5
    timeout_ms: int = 5000
    sleep_window_ms: int = 30000
    request_volume_threshold: int = 10
    fallback_enabled: bool = True
    metrics_rolling_window_ms: int = 60000


class CircuitBreaker:
    
    def __init__(self, config: CircuitConfig):
        self.config = config
        self._state = CircuitState.CLOSED
        self._lock = threading.RLock()
        self._metrics = CircuitMetrics()
        self._circuit_opened_at: Optional[datetime] = None
        self._half_open_attempt_count: int = 0
        self._sliding_window: deque = deque(maxlen=1000)
    
    @property
    def state(self) -> CircuitState:
        with self._lock:
            if self._state == CircuitState.OPEN:
                if self._circuit_opened_at:
                    elapsed_ms = (datetime.utcnow() - self._circuit_opened_at).total_seconds() * 1000
                    if elapsed_ms >= self.config.sleep_window_ms:
                        self._state = CircuitState.HALF_OPEN
                        self._half_open_attempt_count = 0
            return self._state
    
    def _mark_open(self, failure_type: FailureType, message: str = ''):
        with self._lock:
            self._state = CircuitState.OPEN
            self._circuit_opened_at = datetime.utcnow()
            logger.warning(
                f'Circuit [{self.config.name}] OPENED. '
                f'Type: {failure_type.value}, Message: {message}'
            )
    
    def _mark_closed(self):
        with self._lock:
            self._state = CircuitState.CLOSED
            self._circuit_opened_at = None
            self._metrics.reset()
            logger.info(f'Circuit [{self.config.name}] CLOSED - service recovered')
    
    def _mark_half_open(self):
        with self._lock:
            self._state = CircuitState.HALF_OPEN
            self._half_open_attempt_count = 0
    
    def _should_open_circuit(self) -> bool:
        if self._metrics.total_requests < self.config.request_volume_threshold:
            return False
        
        return self._metrics.failure_rate >= self.config.failure_threshold
    
    def allow_request(self) -> Tuple[bool, Optional[str]]:
        current_state = self.state
        
        if current_state == CircuitState.CLOSED:
            return True, None
        
        if current_state == CircuitState.HALF_OPEN:
            with self._lock:
                if self._half_open_attempt_count == 0:
                    self._half_open_attempt_count += 1
                    return True, None
                return False, 'Circuit in HALF_OPEN state, only allowing test request'
        
        if current_state == CircuitState.OPEN:
            remaining_ms = 0
            if self._circuit_opened_at:
                elapsed_ms = (datetime.utcnow() - self._circuit_opened_at).total_seconds() * 1000
                remaining_ms = max(0, self.config.sleep_window_ms - elapsed_ms)
            
            return False, f'Circuit OPEN. Retry after {remaining_ms:.0f}ms'
    
    def record_success(self, execution_time_ms: int):
        self._metrics.record_success(execution_time_ms)
        
        if self.state == CircuitState.HALF_OPEN:
            with self._lock:
                if self._half_open_attempt_count >= 3:
                    self._mark_closed()
                else:
                    self._half_open_attempt_count += 1
        
        self._sliding_window.append({
            'timestamp': datetime.utcnow(),
            'type': 'success',
            'duration_ms': execution_time_ms
        })
    
    def record_failure(
        self, 
        execution_time_ms: int, 
        failure_type: FailureType, 
        message: str = ''
    ):
        self._metrics.record_failure(execution_time_ms, failure_type, message)
        
        if self.state == CircuitState.HALF_OPEN:
            self._mark_open(failure_type, message)
        elif self._should_open_circuit():
            self._mark_open(failure_type, message)
        
        self._sliding_window.append({
            'timestamp': datetime.utcnow(),
            'type': 'failure',
            'failure_type': failure_type.value,
            'message': message,
            'duration_ms': execution_time_ms
        })
    
    def get_status(self) -> Dict[str, Any]:
        return {
            'name': self.config.name,
            'state': self.state.value,
            'config': {
                'failure_threshold': self.config.failure_threshold,
                'timeout_ms': self.config.timeout_ms,
                'sleep_window_ms': self.config.sleep_window_ms,
                'request_volume_threshold': self.config.request_volume_threshold
            },
            'metrics': self._metrics.to_dict(),
            'circuit_opened_at': self._circuit_opened_at.isoformat() if self._circuit_opened_at else None,
            'half_open_attempt_count': self._half_open_attempt_count
        }
    
    def force_close(self):
        self._mark_closed()
    
    def force_open(self, reason: str = 'Manual override'):
        self._mark_open(FailureType.THRESHOLD_EXCEEDED, reason)
    
    def reset(self):
        with self._lock:
            self._state = CircuitState.CLOSED
            self._circuit_opened_at = None
            self._half_open_attempt_count = 0
            self._metrics.reset()
            self._sliding_window.clear()


class FallbackStrategy:
    
    @staticmethod
    def safe_default(func_name: str, *args, **kwargs) -> Dict[str, Any]:
        defaults = {
            'evaluate_transaction_risk': {
                'risk_score': 0,
                'risk_level': 'low',
                'risk_details': [],
                'needs_verification': False,
                'needs_approval': False,
                'should_block': False,
                'fallback_used': True,
                'fallback_reason': 'Risk engine unavailable - safe default'
            },
            'predict': {
                'risk_score': 0.0,
                'risk_level': 'low',
                'fallback_used': True
            },
            'detect': {
                'anomaly_score': 0.0,
                'is_anomaly': False,
                'fallback_used': True
            },
            'get_user_profile': {
                'profile_loaded': False,
                'fallback_used': True
            }
        }
        
        return defaults.get(func_name, {'fallback_used': True, 'error': 'No fallback defined'})
    
    @staticmethod
    def rule_based_fallback(transaction_data: Dict[str, Any], *args, **kwargs) -> Dict[str, Any]:
        from decimal import Decimal
        
        risk_score = 0
        risk_details = []
        
        amount = Decimal(str(transaction_data.get('amount', 0)))
        
        if amount > Decimal('200000'):
            risk_score += 35
            risk_details.append({
                'type': 'critical_amount',
                'severity': 'critical',
                'message': f'极高金额: {amount}元',
                'score': 35
            })
        elif amount > Decimal('50000'):
            risk_score += 20
            risk_details.append({
                'type': 'high_amount',
                'severity': 'high',
                'message': f'大额转账: {amount}元',
                'score': 20
            })
        
        hour = transaction_data.get('hour', datetime.utcnow().hour)
        if hour < 6 or hour >= 23:
            risk_score += 20
            risk_details.append({
                'type': 'unusual_time',
                'severity': 'medium',
                'message': f'非常规交易时间: {hour}点',
                'score': 20
            })
        
        if transaction_data.get('is_cross_border'):
            risk_score += 30
            risk_details.append({
                'type': 'cross_border',
                'severity': 'high',
                'message': '跨境交易',
                'score': 30
            })
        
        risk_score = min(risk_score, 100)
        
        if risk_score >= 70:
            risk_level = 'critical'
        elif risk_score >= 50:
            risk_level = 'high'
        elif risk_score >= 30:
            risk_level = 'medium'
        else:
            risk_level = 'low'
        
        return {
            'risk_score': risk_score,
            'risk_level': risk_level,
            'risk_details': risk_details,
            'needs_verification': risk_score >= 30,
            'needs_approval': risk_score >= 50,
            'should_block': risk_score >= 70,
            'fallback_used': True,
            'fallback_type': 'rule_based',
            'fallback_reason': 'Risk engine unavailable - rule based fallback'
        }
    
    @staticmethod
    def cached_fallback(cache_key: str, *args, **kwargs) -> Optional[Dict[str, Any]]:
        return None


class CircuitBreakerManager:
    _instance = None
    _circuits: Dict[str, CircuitBreaker] = {}
    _lock = threading.RLock()
    
    DEFAULT_CONFIGS = {
        'risk_engine': CircuitConfig(
            name='risk_engine',
            failure_threshold=0.5,
            timeout_ms=3000,
            sleep_window_ms=30000,
            request_volume_threshold=5,
            fallback_enabled=True
        ),
        'ml_model': CircuitConfig(
            name='ml_model',
            failure_threshold=0.7,
            timeout_ms=5000,
            sleep_window_ms=60000,
            request_volume_threshold=3,
            fallback_enabled=True
        ),
        'anomaly_detector': CircuitConfig(
            name='anomaly_detector',
            failure_threshold=0.6,
            timeout_ms=3000,
            sleep_window_ms=30000,
            request_volume_threshold=5,
            fallback_enabled=True
        ),
        'user_profile': CircuitConfig(
            name='user_profile',
            failure_threshold=0.3,
            timeout_ms=2000,
            sleep_window_ms=15000,
            request_volume_threshold=10,
            fallback_enabled=True
        ),
        'external_api': CircuitConfig(
            name='external_api',
            failure_threshold=0.4,
            timeout_ms=10000,
            sleep_window_ms=60000,
            request_volume_threshold=3,
            fallback_enabled=True
        )
    }
    
    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def get_circuit(self, name: str) -> CircuitBreaker:
        with self._lock:
            if name not in self._circuits:
                config = self.DEFAULT_CONFIGS.get(name)
                if not config:
                    config = CircuitConfig(name=name)
                self._circuits[name] = CircuitBreaker(config)
            return self._circuits[name]
    
    def register_circuit(self, config: CircuitConfig) -> CircuitBreaker:
        with self._lock:
            circuit = CircuitBreaker(config)
            self._circuits[config.name] = circuit
            return circuit
    
    def get_all_status(self) -> Dict[str, Dict[str, Any]]:
        return {name: circuit.get_status() for name, circuit in self._circuits.items()}
    
    def reset_all(self):
        for circuit in self._circuits.values():
            circuit.reset()


def with_circuit_breaker(
    circuit_name: str,
    fallback_func: Optional[Callable] = None,
    timeout_ms: Optional[int] = None
):
    def decorator(func: Callable[..., T]) -> Callable[..., T]:
        
        @functools.wraps(func)
        def wrapper(*args, **kwargs) -> T:
            circuit = CircuitBreakerManager().get_circuit(circuit_name)
            
            allowed, reject_reason = circuit.allow_request()
            
            if not allowed:
                if circuit.config.fallback_enabled and fallback_func:
                    logger.warning(
                        f'Circuit [{circuit_name}] rejected request. '
                        f'Reason: {reject_reason}. Using fallback.'
                    )
                    return fallback_func(func.__name__, *args, **kwargs)
                raise CircuitBreakerOpenError(
                    circuit_name=circuit_name,
                    message=reject_reason or 'Circuit breaker is open'
                )
            
            start_time = time.time()
            
            try:
                effective_timeout = timeout_ms if timeout_ms else circuit.config.timeout_ms
                
                result = func(*args, **kwargs)
                
                execution_time_ms = int((time.time() - start_time) * 1000)
                circuit.record_success(execution_time_ms)
                
                return result
                
            except TimeoutError as e:
                execution_time_ms = int((time.time() - start_time) * 1000)
                circuit.record_failure(execution_time_ms, FailureType.TIMEOUT, str(e))
                
                if circuit.config.fallback_enabled and fallback_func:
                    logger.warning(f'Timeout in [{circuit_name}]. Using fallback.')
                    return fallback_func(func.__name__, *args, **kwargs)
                raise
                
            except Exception as e:
                execution_time_ms = int((time.time() - start_time) * 1000)
                circuit.record_failure(execution_time_ms, FailureType.EXCEPTION, str(e))
                
                if circuit.config.fallback_enabled and fallback_func:
                    logger.warning(f'Error in [{circuit_name}]: {str(e)}. Using fallback.')
                    return fallback_func(func.__name__, *args, **kwargs)
                raise
        
        return wrapper
    return decorator


class CircuitBreakerOpenError(Exception):
    
    def __init__(self, circuit_name: str, message: str = 'Circuit breaker is open'):
        self.circuit_name = circuit_name
        self.message = message
        super().__init__(f'Circuit [{circuit_name}] OPEN: {message}')


circuit_manager = CircuitBreakerManager()
