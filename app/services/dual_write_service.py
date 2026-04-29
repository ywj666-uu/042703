import json
import logging
import threading
import hashlib
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, Any, Optional, List, Tuple, TypeVar, Generic
from dataclasses import dataclass, field, asdict
from enum import Enum
from collections import deque
from concurrent.futures import ThreadPoolExecutor, Future
from queue import Queue, Empty
from flask import current_app

try:
    from kafka import KafkaProducer
    from kafka.errors import KafkaError, NoBrokersAvailable
    HAS_KAFKA = True
except ImportError:
    HAS_KAFKA = False

try:
    import redis
    HAS_REDIS = True
except ImportError:
    HAS_REDIS = False


logger = logging.getLogger(__name__)

T = TypeVar('T')


class StorageType(Enum):
    DATABASE = 'database'
    KAFKA = 'kafka'
    REDIS = 'redis'


class WriteStatus(Enum):
    PENDING = 'pending'
    SUCCESS = 'success'
    FAILED = 'failed'
    RETRYING = 'retrying'


@dataclass
class WriteResult:
    storage_type: StorageType
    status: WriteStatus
    message: str = ''
    duration_ms: float = 0.0
    record_id: Optional[str] = None
    offset: Optional[int] = None
    partition: Optional[int] = None
    error_details: Optional[Dict[str, Any]] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'storage_type': self.storage_type.value,
            'status': self.status.value,
            'message': self.message,
            'duration_ms': self.duration_ms,
            'record_id': self.record_id,
            'offset': self.offset,
            'partition': self.partition,
            'error_details': self.error_details
        }


@dataclass
class DualWriteResult:
    record_id: str
    database_result: Optional[WriteResult]
    kafka_result: Optional[WriteResult]
    overall_status: WriteStatus
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'record_id': self.record_id,
            'database_result': self.database_result.to_dict() if self.database_result else None,
            'kafka_result': self.kafka_result.to_dict() if self.kafka_result else None,
            'overall_status': self.overall_status.value,
            'created_at': self.created_at.isoformat(),
            'success_count': sum([
                1 if r and r.status == WriteStatus.SUCCESS else 0
                for r in [self.database_result, self.kafka_result]
            ])
        }


@dataclass
class PersistentRecord:
    record_id: str
    record_type: str
    payload: Dict[str, Any]
    trace_id: Optional[str]
    transaction_id: Optional[str]
    user_id: Optional[int]
    created_at: datetime
    hash_signature: str
    
    @staticmethod
    def generate_record_id() -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        import random
        import string
        random_suffix = ''.join(random.choices(string.ascii_uppercase + string.digits, k=6))
        return f'PR{timestamp}{random_suffix}'
    
    @staticmethod
    def generate_hash(payload: Dict[str, Any], salt: str = '') -> str:
        hash_input = json.dumps(payload, sort_keys=True, default=str) + salt
        return hashlib.sha256(hash_input.encode()).hexdigest()


class KafkaProducerWrapper:
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.producer: Optional[KafkaProducer] = None
        self._initialized = False
        self._lock = threading.RLock()
    
    def initialize(self) -> bool:
        if self._initialized:
            return self.producer is not None
        
        with self._lock:
            if self._initialized:
                return self.producer is not None
            
            if not HAS_KAFKA:
                logger.warning('Kafka library not available, Kafka persistence disabled')
                self._initialized = True
                return False
            
            try:
                bootstrap_servers = self.config.get('bootstrap_servers', 'localhost:9092')
                topic = self.config.get('topic', 'bank_risk_events')
                
                self.producer = KafkaProducer(
                    bootstrap_servers=bootstrap_servers,
                    value_serializer=lambda v: json.dumps(v, default=str).encode('utf-8'),
                    key_serializer=lambda k: k.encode('utf-8') if k else None,
                    acks=self.config.get('acks', 'all'),
                    retries=self.config.get('retries', 3),
                    max_block_ms=self.config.get('max_block_ms', 5000),
                    request_timeout_ms=self.config.get('request_timeout_ms', 30000),
                )
                
                self.topic = topic
                self._initialized = True
                logger.info(f'Kafka producer initialized, topic: {topic}')
                return True
                
            except NoBrokersAvailable:
                logger.warning('Kafka brokers not available, Kafka persistence disabled')
                self._initialized = True
                return False
            except Exception as e:
                logger.error(f'Failed to initialize Kafka producer: {e}')
                self._initialized = True
                return False
    
    def is_available(self) -> bool:
        if not self._initialized:
            self.initialize()
        return self.producer is not None
    
    def send_message(
        self,
        key: str,
        value: Dict[str, Any],
        timeout_ms: int = 5000
    ) -> WriteResult:
        if not self.is_available():
            return WriteResult(
                storage_type=StorageType.KAFKA,
                status=WriteStatus.FAILED,
                message='Kafka producer not available'
            )
        
        start_time = datetime.utcnow()
        
        try:
            future = self.producer.send(
                self.topic,
                key=key,
                value=value
            )
            
            record_metadata = future.get(timeout=timeout_ms / 1000.0)
            
            duration_ms = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            return WriteResult(
                storage_type=StorageType.KAFKA,
                status=WriteStatus.SUCCESS,
                message='Message sent successfully',
                duration_ms=duration_ms,
                offset=record_metadata.offset,
                partition=record_metadata.partition
            )
            
        except Exception as e:
            duration_ms = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            return WriteResult(
                storage_type=StorageType.KAFKA,
                status=WriteStatus.FAILED,
                message=f'Failed to send message: {str(e)}',
                duration_ms=duration_ms,
                error_details={
                    'error_type': type(e).__name__,
                    'error_message': str(e)
                }
            )
    
    def flush(self, timeout_ms: int = 10000):
        if self.producer:
            self.producer.flush(timeout_ms / 1000.0)
    
    def close(self):
        if self.producer:
            self.producer.close()
            self.producer = None


class DatabaseWriter:
    
    def __init__(self):
        self._lock = threading.RLock()
    
    def write_record(
        self,
        record: PersistentRecord,
        db_session: Any
    ) -> WriteResult:
        from app import db
        from app.models import RiskExplanationRecord
        
        start_time = datetime.utcnow()
        
        try:
            explanation_record = RiskExplanationRecord(
                record_id=record.record_id,
                record_type=record.record_type,
                trace_id=record.trace_id,
                transaction_id=record.transaction_id,
                user_id=record.user_id,
                payload=json.dumps(record.payload, ensure_ascii=False, default=str),
                hash_signature=record.hash_signature,
                created_at=record.created_at
            )
            
            db.session.add(explanation_record)
            db.session.commit()
            
            duration_ms = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            return WriteResult(
                storage_type=StorageType.DATABASE,
                status=WriteStatus.SUCCESS,
                message='Record written to database',
                duration_ms=duration_ms,
                record_id=record.record_id
            )
            
        except Exception as e:
            db.session.rollback()
            duration_ms = (datetime.utcnow() - start_time).total_seconds() * 1000
            
            logger.error(f'Failed to write to database: {e}')
            
            return WriteResult(
                storage_type=StorageType.DATABASE,
                status=WriteStatus.FAILED,
                message=f'Database write failed: {str(e)}',
                duration_ms=duration_ms,
                error_details={
                    'error_type': type(e).__name__,
                    'error_message': str(e)
                }
            )


class DualWritePersistenceService:
    _instance = None
    _lock = threading.RLock()
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self, config: Optional[Dict[str, Any]] = None):
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._initialized = True
        self.config = config or self._get_default_config()
        
        self.kafka_writer = KafkaProducerWrapper(self.config.get('kafka', {}))
        self.database_writer = DatabaseWriter()
        
        self._executor = ThreadPoolExecutor(max_workers=self.config.get('max_workers', 4))
        
        self._results: deque = deque(maxlen=self.config.get('result_history_size', 10000))
        self._failed_records: deque = deque(maxlen=self.config.get('failed_queue_size', 1000))
        
        self._retry_enabled = self.config.get('retry_enabled', True)
        self._max_retries = self.config.get('max_retries', 3)
        
        self._stats = {
            'total_writes': 0,
            'database_success': 0,
            'database_failed': 0,
            'kafka_success': 0,
            'kafka_failed': 0,
            'both_success': 0,
            'partial_success': 0,
            'total_failed': 0,
            'retries_attempted': 0
        }
        
        self._write_callbacks: List[Callable] = []
        self._failure_callbacks: List[Callable] = []
        
        logger.info('DualWritePersistenceService initialized')
    
    def _get_default_config(self) -> Dict[str, Any]:
        return {
            'kafka': {
                'bootstrap_servers': 'localhost:9092',
                'topic': 'bank_risk_events',
                'acks': 'all',
                'retries': 3
            },
            'max_workers': 4,
            'result_history_size': 10000,
            'failed_queue_size': 1000,
            'retry_enabled': True,
            'max_retries': 3,
            'write_timeout_ms': 5000,
            'kafka_enabled': True,
            'database_enabled': True
        }
    
    def initialize(self) -> bool:
        kafka_available = self.kafka_writer.initialize() if self.config.get('kafka_enabled', True) else False
        logger.info(f'DualWritePersistenceService initialization complete. Kafka available: {kafka_available}')
        return True
    
    def create_persistent_record(
        self,
        record_type: str,
        payload: Dict[str, Any],
        trace_id: Optional[str] = None,
        transaction_id: Optional[str] = None,
        user_id: Optional[int] = None
    ) -> PersistentRecord:
        record_id = PersistentRecord.generate_record_id()
        hash_signature = PersistentRecord.generate_hash(payload, salt=record_id)
        
        return PersistentRecord(
            record_id=record_id,
            record_type=record_type,
            payload=payload,
            trace_id=trace_id,
            transaction_id=transaction_id,
            user_id=user_id,
            created_at=datetime.utcnow(),
            hash_signature=hash_signature
        )
    
    def write(
        self,
        record: PersistentRecord,
        sync: bool = True
    ) -> DualWriteResult:
        self._stats['total_writes'] += 1
        
        if sync:
            return self._write_sync(record)
        else:
            future = self._executor.submit(self._write_sync, record)
            return future.result()
    
    def _write_sync(self, record: PersistentRecord) -> DualWriteResult:
        database_result: Optional[WriteResult] = None
        kafka_result: Optional[WriteResult] = None
        
        if self.config.get('database_enabled', True):
            database_result = self.database_writer.write_record(record, None)
            
            if database_result.status == WriteStatus.SUCCESS:
                self._stats['database_success'] += 1
            else:
                self._stats['database_failed'] += 1
        
        if self.config.get('kafka_enabled', True) and self.kafka_writer.is_available():
            kafka_key = f"{record.record_type}:{record.trace_id or record.record_id}"
            
            kafka_payload = {
                'record_id': record.record_id,
                'record_type': record.record_type,
                'trace_id': record.trace_id,
                'transaction_id': record.transaction_id,
                'user_id': record.user_id,
                'payload': record.payload,
                'hash_signature': record.hash_signature,
                'created_at': record.created_at.isoformat()
            }
            
            kafka_result = self.kafka_writer.send_message(
                key=kafka_key,
                value=kafka_payload,
                timeout_ms=self.config.get('write_timeout_ms', 5000)
            )
            
            if kafka_result.status == WriteStatus.SUCCESS:
                self._stats['kafka_success'] += 1
            else:
                self._stats['kafka_failed'] += 1
        
        overall_status = self._determine_overall_status(database_result, kafka_result)
        
        if overall_status == WriteStatus.SUCCESS:
            self._stats['both_success'] += 1
        elif overall_status == WriteStatus.PARTIAL_SUCCESS:
            self._stats['partial_success'] += 1
        else:
            self._stats['total_failed'] += 1
            
            if self._retry_enabled:
                self._queue_for_retry(record, database_result, kafka_result)
        
        result = DualWriteResult(
            record_id=record.record_id,
            database_result=database_result,
            kafka_result=kafka_result,
            overall_status=overall_status
        )
        
        self._results.append(result)
        
        if overall_status in [WriteStatus.SUCCESS, WriteStatus.PARTIAL_SUCCESS]:
            self._notify_write_callbacks(result)
        
        if overall_status == WriteStatus.FAILED:
            self._notify_failure_callbacks(result)
        
        return result
    
    def _determine_overall_status(
        self,
        db_result: Optional[WriteResult],
        kafka_result: Optional[WriteResult]
    ) -> WriteStatus:
        db_enabled = self.config.get('database_enabled', True)
        kafka_enabled = self.config.get('kafka_enabled', True) and self.kafka_writer.is_available()
        
        db_success = db_result and db_result.status == WriteStatus.SUCCESS
        kafka_success = kafka_result and kafka_result.status == WriteStatus.SUCCESS
        
        if not db_enabled and not kafka_enabled:
            return WriteStatus.FAILED
        
        if db_enabled and kafka_enabled:
            if db_success and kafka_success:
                return WriteStatus.SUCCESS
            elif db_success or kafka_success:
                return WriteStatus.PARTIAL_SUCCESS
            else:
                return WriteStatus.FAILED
        
        if db_enabled:
            return WriteStatus.SUCCESS if db_success else WriteStatus.FAILED
        
        if kafka_enabled:
            return WriteStatus.SUCCESS if kafka_success else WriteStatus.FAILED
        
        return WriteStatus.FAILED
    
    def _queue_for_retry(
        self,
        record: PersistentRecord,
        db_result: Optional[WriteResult],
        kafka_result: Optional[WriteResult]
    ):
        retry_info = {
            'record': record,
            'db_result': db_result,
            'kafka_result': kafka_result,
            'retry_count': 0,
            'first_failed_at': datetime.utcnow()
        }
        
        self._failed_records.append(retry_info)
        logger.warning(f'Record queued for retry: {record.record_id}')
    
    def process_retries(self, limit: int = 100) -> int:
        if not self._retry_enabled or not self._failed_records:
            return 0
        
        processed_count = 0
        max_retries = self._max_retries
        
        retry_records = list(self._failed_records)[:limit]
        
        for i, retry_info in enumerate(retry_records):
            if retry_info['retry_count'] >= max_retries:
                logger.error(f'Record {retry_info["record"].record_id} exceeded max retries, discarding')
                if retry_info in self._failed_records:
                    self._failed_records.remove(retry_info)
                continue
            
            record = retry_info['record']
            retry_info['retry_count'] += 1
            self._stats['retries_attempted'] += 1
            
            result = self._write_sync(record)
            
            if result.overall_status in [WriteStatus.SUCCESS, WriteStatus.PARTIAL_SUCCESS]:
                if retry_info in self._failed_records:
                    self._failed_records.remove(retry_info)
                logger.info(f'Record {record.record_id} recovered on retry {retry_info["retry_count"]}')
            
            processed_count += 1
        
        return processed_count
    
    def write_model_explanation(
        self,
        explanation: Any,
        sync: bool = True
    ) -> DualWriteResult:
        payload = explanation.to_dict()
        
        record = self.create_persistent_record(
            record_type='model_explanation',
            payload=payload,
            trace_id=explanation.trace_id,
            transaction_id=explanation.transaction_id,
            user_id=explanation.user_id
        )
        
        return self.write(record, sync=sync)
    
    def write_comparison_result(
        self,
        comparison: Any,
        sync: bool = True
    ) -> DualWriteResult:
        payload = comparison.to_dict()
        
        record = self.create_persistent_record(
            record_type='shadow_comparison',
            payload=payload,
            trace_id=comparison.trace_id,
            transaction_id=comparison.transaction_id,
            user_id=None
        )
        
        return self.write(record, sync=sync)
    
    def write_deviation_alert(
        self,
        alert: Any,
        sync: bool = True
    ) -> DualWriteResult:
        payload = alert.to_dict()
        
        record = self.create_persistent_record(
            record_type='deviation_alert',
            payload=payload,
            trace_id=alert.trace_id,
            transaction_id=alert.transaction_id,
            user_id=None
        )
        
        return self.write(record, sync=sync)
    
    def add_write_callback(self, callback: Callable):
        self._write_callbacks.append(callback)
    
    def add_failure_callback(self, callback: Callable):
        self._failure_callbacks.append(callback)
    
    def _notify_write_callbacks(self, result: DualWriteResult):
        for callback in self._write_callbacks:
            try:
                callback(result)
            except Exception as e:
                logger.error(f'Write callback error: {e}')
    
    def _notify_failure_callbacks(self, result: DualWriteResult):
        for callback in self._failure_callbacks:
            try:
                callback(result)
            except Exception as e:
                logger.error(f'Failure callback error: {e}')
    
    def get_stats(self) -> Dict[str, Any]:
        return {
            **self._stats,
            'result_queue_size': len(self._results),
            'failed_queue_size': len(self._failed_records),
            'kafka_available': self.kafka_writer.is_available(),
            'retry_enabled': self._retry_enabled,
            'max_retries': self._max_retries
        }
    
    def get_recent_results(
        self,
        limit: int = 100,
        status_filter: Optional[WriteStatus] = None
    ) -> List[Dict[str, Any]]:
        results = list(self._results)
        
        if status_filter:
            results = [r for r in results if r.overall_status == status_filter]
        
        return [r.to_dict() for r in results[-limit:]]
    
    def get_failed_records(self, limit: int = 100) -> List[Dict[str, Any]]:
        return [
            {
                'record_id': r['record'].record_id,
                'record_type': r['record'].record_type,
                'retry_count': r['retry_count'],
                'first_failed_at': r['first_failed_at'].isoformat()
            }
            for r in list(self._failed_records)[-limit:]
        ]
    
    def verify_hash(
        self,
        record_id: str,
        stored_payload: Dict[str, Any]
    ) -> Tuple[bool, str]:
        computed_hash = PersistentRecord.generate_hash(stored_payload, salt=record_id)
        return computed_hash == stored_payload.get('hash_signature'), computed_hash
    
    def shutdown(self):
        self.kafka_writer.close()
        self._executor.shutdown(wait=True)
        logger.info('DualWritePersistenceService shutdown complete')


dual_write_service = DualWritePersistenceService()
