import uuid
import time
from datetime import datetime, timedelta
from contextlib import contextmanager
from typing import Optional, Dict, Any
from flask import current_app
from app import db
from app.models import DistributedLock
from app.exceptions import DistributedLockError

try:
    import redis
    from redis.exceptions import LockError, RedisError
    HAS_REDIS = True
except ImportError:
    HAS_REDIS = False


class BaseLock:
    def acquire(self, timeout: int = 30) -> bool:
        raise NotImplementedError
    
    def release(self) -> None:
        raise NotImplementedError
    
    def __enter__(self):
        if not self.acquire():
            raise DistributedLockError(self.lock_key)
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.release()
        return False


class DatabaseLock(BaseLock):
    def __init__(self, lock_key: str, lock_owner: Optional[str] = None, ttl: int = 60):
        self.lock_key = lock_key
        self.lock_owner = lock_owner or str(uuid.uuid4())
        self.ttl = ttl
        self._acquired = False
        self._lock_record = None
    
    def acquire(self, timeout: int = 30) -> bool:
        if self._acquired:
            return True
        
        end_time = time.time() + timeout
        
        while time.time() < end_time:
            try:
                existing = DistributedLock.query.filter(
                    DistributedLock.lock_key == self.lock_key,
                    DistributedLock.status == DistributedLock.LOCK_STATUS_LOCKED,
                    DistributedLock.expires_at > datetime.utcnow()
                ).first()
                
                if existing:
                    time.sleep(0.1)
                    continue
                
                self._clean_expired_locks()
                
                new_lock = DistributedLock(
                    lock_key=self.lock_key,
                    lock_owner=self.lock_owner,
                    status=DistributedLock.LOCK_STATUS_LOCKED,
                    expires_at=datetime.utcnow() + timedelta(seconds=self.ttl)
                )
                db.session.add(new_lock)
                db.session.commit()
                
                self._acquired = True
                self._lock_record = new_lock
                return True
                
            except Exception as e:
                db.session.rollback()
                if 'Duplicate entry' in str(e) or 'unique constraint' in str(e).lower():
                    time.sleep(0.1)
                    continue
                raise
        
        return False
    
    def _clean_expired_locks(self) -> None:
        expired_locks = DistributedLock.query.filter(
            DistributedLock.lock_key == self.lock_key,
            DistributedLock.status == DistributedLock.LOCK_STATUS_LOCKED,
            DistributedLock.expires_at <= datetime.utcnow()
        ).all()
        
        for lock in expired_locks:
            lock.status = DistributedLock.LOCK_STATUS_EXPIRED
            lock.released_at = datetime.utcnow()
        
        if expired_locks:
            db.session.flush()
    
    def release(self) -> None:
        if not self._acquired or not self._lock_record:
            return
        
        try:
            lock_record = DistributedLock.query.filter(
                DistributedLock.id == self._lock_record.id,
                DistributedLock.lock_owner == self.lock_owner
            ).first()
            
            if lock_record:
                lock_record.status = DistributedLock.LOCK_STATUS_RELEASED
                lock_record.released_at = datetime.utcnow()
                db.session.commit()
            
            self._acquired = False
            self._lock_record = None
            
        except Exception as e:
            db.session.rollback()
            current_app.logger.error(f'释放数据库锁失败: {self.lock_key}, 错误: {str(e)}')


class RedisLock(BaseLock):
    def __init__(self, lock_key: str, lock_owner: Optional[str] = None, ttl: int = 60, redis_client=None):
        self.lock_key = f'lock:{lock_key}'
        self.lock_owner = lock_owner or str(uuid.uuid4())
        self.ttl = ttl
        self._redis_client = redis_client
        self._acquired = False
    
    def _get_redis_client(self):
        if self._redis_client:
            return self._redis_client
        
        if not current_app:
            return None
        
        try:
            if not hasattr(current_app, 'redis_client'):
                redis_url = current_app.config.get('REDIS_URL', 'redis://localhost:6379/0')
                current_app.redis_client = redis.from_url(redis_url, decode_responses=True)
            return current_app.redis_client
        except Exception:
            return None
    
    def acquire(self, timeout: int = 30) -> bool:
        if self._acquired:
            return True
        
        redis_client = self._get_redis_client()
        if not redis_client:
            return False
        
        end_time = time.time() + timeout
        
        while time.time() < end_time:
            try:
                acquired = redis_client.set(
                    self.lock_key,
                    self.lock_owner,
                    nx=True,
                    ex=self.ttl
                )
                
                if acquired:
                    self._acquired = True
                    return True
                
                time.sleep(0.1)
                
            except RedisError as e:
                current_app.logger.error(f'Redis 锁获取失败: {str(e)}')
                time.sleep(0.1)
        
        return False
    
    def release(self) -> None:
        if not self._acquired:
            return
        
        redis_client = self._get_redis_client()
        if not redis_client:
            self._acquired = False
            return
        
        try:
            script = """
                if redis.call("get", KEYS[1]) == ARGV[1] then
                    return redis.call("del", KEYS[1])
                else
                    return 0
                end
            """
            redis_client.eval(script, 1, self.lock_key, self.lock_owner)
            
        except RedisError as e:
            current_app.logger.error(f'Redis 锁释放失败: {str(e)}')
        
        finally:
            self._acquired = False


class DistributedLockService:
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self, use_redis: bool = None):
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._initialized = True
        self._use_redis = use_redis
        self._redis_client = None
    
    def _should_use_redis(self) -> bool:
        if self._use_redis is not None:
            return self._use_redis
        
        if current_app:
            if not current_app.config.get('DISTRIBUTED_LOCK_ENABLED', True):
                return False
            if HAS_REDIS and current_app.config.get('REDIS_URL'):
                return True
        
        return False
    
    def _get_redis_client(self):
        if self._redis_client:
            return self._redis_client
        
        if not HAS_REDIS:
            return None
        
        try:
            if current_app:
                redis_url = current_app.config.get('REDIS_URL', 'redis://localhost:6379/0')
                self._redis_client = redis.from_url(redis_url, decode_responses=True)
            else:
                self._redis_client = redis.from_url('redis://localhost:6379/0', decode_responses=True)
            return self._redis_client
        except Exception:
            return None
    
    def get_lock(
        self,
        lock_key: str,
        lock_owner: Optional[str] = None,
        ttl: Optional[int] = None
    ) -> BaseLock:
        if ttl is None:
            if current_app:
                ttl = current_app.config.get('DISTRIBUTED_LOCK_TTL', 60)
            else:
                ttl = 60
        
        if self._should_use_redis():
            redis_client = self._get_redis_client()
            if redis_client:
                return RedisLock(
                    lock_key=lock_key,
                    lock_owner=lock_owner,
                    ttl=ttl,
                    redis_client=redis_client
                )
        
        return DatabaseLock(
            lock_key=lock_key,
            lock_owner=lock_owner,
            ttl=ttl
        )
    
    @contextmanager
    def lock(
        self,
        lock_key: str,
        lock_owner: Optional[str] = None,
        ttl: Optional[int] = None,
        timeout: int = 30,
        raise_on_failure: bool = True
    ):
        lock = self.get_lock(lock_key, lock_owner, ttl)
        
        acquired = lock.acquire(timeout=timeout)
        
        if not acquired:
            if raise_on_failure:
                raise DistributedLockError(lock_key)
            else:
                yield None
                return
        
        try:
            yield lock
        finally:
            lock.release()
    
    def is_locked(self, lock_key: str) -> bool:
        if self._should_use_redis():
            redis_client = self._get_redis_client()
            if redis_client:
                try:
                    return redis_client.exists(f'lock:{lock_key}') > 0
                except RedisError:
                    pass
        
        existing = DistributedLock.query.filter(
            DistributedLock.lock_key == lock_key,
            DistributedLock.status == DistributedLock.LOCK_STATUS_LOCKED,
            DistributedLock.expires_at > datetime.utcnow()
        ).first()
        
        return existing is not None
    
    def get_lock_owner(self, lock_key: str) -> Optional[str]:
        if self._should_use_redis():
            redis_client = self._get_redis_client()
            if redis_client:
                try:
                    return redis_client.get(f'lock:{lock_key}')
                except RedisError:
                    pass
        
        existing = DistributedLock.query.filter(
            DistributedLock.lock_key == lock_key,
            DistributedLock.status == DistributedLock.LOCK_STATUS_LOCKED,
            DistributedLock.expires_at > datetime.utcnow()
        ).first()
        
        return existing.lock_owner if existing else None


distributed_lock_service = DistributedLockService()
