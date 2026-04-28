import json
import uuid
import time
from datetime import datetime
from typing import Optional, Dict, Any, List
from contextlib import contextmanager
from threading import local
from flask import current_app, request, g
from app import db
from app.models import TraceRecord


class _TracingContext(local):
    def __init__(self):
        self.trace_id: Optional[str] = None
        self.span_id: Optional[str] = None
        self.parent_span_id: Optional[str] = None
        self.service_name: str = 'bank_system'


_tracing_context = _TracingContext()


class TracingService:
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self, enabled: bool = None, service_name: str = 'bank_system'):
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._initialized = True
        self._enabled = enabled
        self.service_name = service_name
    
    def _is_enabled(self) -> bool:
        if self._enabled is not None:
            return self._enabled
        
        if current_app:
            return current_app.config.get('TRACING_ENABLED', True)
        
        return True
    
    @staticmethod
    def generate_trace_id() -> str:
        return uuid.uuid4().hex
    
    @staticmethod
    def generate_span_id() -> str:
        return uuid.uuid4().hex[:16]
    
    def get_current_trace_id(self) -> Optional[str]:
        if hasattr(g, 'trace_id'):
            return g.trace_id
        return _tracing_context.trace_id
    
    def get_current_span_id(self) -> Optional[str]:
        if hasattr(g, 'span_id'):
            return g.span_id
        return _tracing_context.span_id
    
    def get_current_parent_span_id(self) -> Optional[str]:
        if hasattr(g, 'parent_span_id'):
            return g.parent_span_id
        return _tracing_context.parent_span_id
    
    def extract_context_from_headers(self, headers: Dict[str, str]) -> Dict[str, Any]:
        context = {
            'trace_id': None,
            'span_id': None,
            'parent_span_id': None
        }
        
        trace_id = headers.get('X-Trace-ID') or headers.get('traceparent')
        if trace_id:
            if '-' in trace_id:
                parts = trace_id.split('-')
                if len(parts) >= 3:
                    context['trace_id'] = parts[1]
                    context['parent_span_id'] = parts[2]
            else:
                context['trace_id'] = trace_id
        
        span_id = headers.get('X-Span-ID')
        if span_id:
            context['span_id'] = span_id
        
        return context
    
    def start_trace(
        self,
        operation_name: str,
        trace_id: Optional[str] = None,
        span_id: Optional[str] = None,
        parent_span_id: Optional[str] = None,
        tags: Optional[Dict[str, Any]] = None
    ) -> str:
        if not self._is_enabled():
            return ''
        
        trace_id = trace_id or self.get_current_trace_id() or self.generate_trace_id()
        span_id = span_id or self.generate_span_id()
        parent_span_id = parent_span_id or self.get_current_span_id()
        
        trace_record = TraceRecord(
            trace_id=trace_id,
            span_id=span_id,
            parent_span_id=parent_span_id,
            operation_name=operation_name,
            service_name=self.service_name,
            status=TraceRecord.TRACE_STATUS_START,
            tags=json.dumps(tags or {}),
            start_time=datetime.utcnow()
        )
        
        db.session.add(trace_record)
        db.session.flush()
        
        _tracing_context.trace_id = trace_id
        _tracing_context.span_id = span_id
        _tracing_context.parent_span_id = parent_span_id
        
        if current_app:
            g.trace_id = trace_id
            g.span_id = span_id
            g.parent_span_id = parent_span_id
        
        current_app.logger.debug(
            f'[TRACE] Started: trace_id={trace_id}, span_id={span_id}, '
            f'parent_span_id={parent_span_id}, operation={operation_name}'
        )
        
        return span_id
    
    def end_trace(
        self,
        span_id: Optional[str] = None,
        status: Optional[str] = None,
        error_message: Optional[str] = None,
        tags: Optional[Dict[str, Any]] = None
    ) -> bool:
        if not self._is_enabled():
            return False
        
        span_id = span_id or self.get_current_span_id()
        if not span_id:
            return False
        
        trace_record = TraceRecord.query.filter_by(
            trace_id=self.get_current_trace_id(),
            span_id=span_id
        ).first()
        
        if not trace_record:
            return False
        
        end_time = datetime.utcnow()
        duration_ms = int((end_time - trace_record.start_time).total_seconds() * 1000)
        
        trace_record.status = status or TraceRecord.TRACE_STATUS_SUCCESS
        trace_record.end_time = end_time
        trace_record.duration_ms = duration_ms
        trace_record.error_message = error_message
        
        if tags:
            existing_tags = {}
            if trace_record.tags:
                existing_tags = json.loads(trace_record.tags)
            existing_tags.update(tags)
            trace_record.tags = json.dumps(existing_tags)
        
        db.session.commit()
        
        current_app.logger.debug(
            f'[TRACE] Ended: trace_id={trace_record.trace_id}, span_id={span_id}, '
            f'status={trace_record.status}, duration={duration_ms}ms'
        )
        
        _tracing_context.span_id = trace_record.parent_span_id
        _tracing_context.parent_span_id = None
        
        if current_app:
            g.span_id = trace_record.parent_span_id
            g.parent_span_id = None
        
        return True
    
    def add_tags(self, span_id: Optional[str] = None, **tags: Any) -> bool:
        if not self._is_enabled():
            return False
        
        span_id = span_id or self.get_current_span_id()
        if not span_id:
            return False
        
        trace_record = TraceRecord.query.filter_by(
            trace_id=self.get_current_trace_id(),
            span_id=span_id
        ).first()
        
        if not trace_record:
            return False
        
        existing_tags = {}
        if trace_record.tags:
            existing_tags = json.loads(trace_record.tags)
        existing_tags.update(tags)
        trace_record.tags = json.dumps(existing_tags)
        
        db.session.commit()
        return True
    
    def add_log(self, span_id: Optional[str] = None, message: str = None, **fields: Any) -> bool:
        if not self._is_enabled():
            return False
        
        span_id = span_id or self.get_current_span_id()
        if not span_id:
            return False
        
        trace_record = TraceRecord.query.filter_by(
            trace_id=self.get_current_trace_id(),
            span_id=span_id
        ).first()
        
        if not trace_record:
            return False
        
        log_entry = {
            'timestamp': datetime.utcnow().isoformat(),
            'message': message
        }
        log_entry.update(fields)
        
        existing_logs = []
        if trace_record.logs:
            existing_logs = json.loads(trace_record.logs)
        existing_logs.append(log_entry)
        trace_record.logs = json.dumps(existing_logs)
        
        db.session.commit()
        return True
    
    def set_error(self, span_id: Optional[str] = None, error_message: str = None) -> bool:
        return self.end_trace(
            span_id=span_id,
            status=TraceRecord.TRACE_STATUS_ERROR,
            error_message=error_message
        )
    
    @contextmanager
    def span(
        self,
        operation_name: str,
        trace_id: Optional[str] = None,
        tags: Optional[Dict[str, Any]] = None
    ):
        span_id = None
        
        try:
            span_id = self.start_trace(
                operation_name=operation_name,
                trace_id=trace_id,
                tags=tags
            )
            yield span_id
            
            self.end_trace(span_id=span_id, status=TraceRecord.TRACE_STATUS_SUCCESS)
            
        except Exception as e:
            self.end_trace(
                span_id=span_id,
                status=TraceRecord.TRACE_STATUS_ERROR,
                error_message=str(e)
            )
            raise
    
    def get_trace_by_id(self, trace_id: str) -> List[Dict[str, Any]]:
        records = TraceRecord.query.filter_by(trace_id=trace_id).order_by(
            TraceRecord.start_time.asc()
        ).all()
        
        return [self._record_to_dict(r) for r in records]
    
    def _record_to_dict(self, record: TraceRecord) -> Dict[str, Any]:
        return {
            'trace_id': record.trace_id,
            'span_id': record.span_id,
            'parent_span_id': record.parent_span_id,
            'operation_name': record.operation_name,
            'service_name': record.service_name,
            'status': record.status,
            'tags': json.loads(record.tags) if record.tags else {},
            'logs': json.loads(record.logs) if record.logs else [],
            'duration_ms': record.duration_ms,
            'error_message': record.error_message,
            'start_time': record.start_time.isoformat(),
            'end_time': record.end_time.isoformat() if record.end_time else None,
            'created_at': record.created_at.isoformat()
        }
    
    def get_traces_by_time_range(
        self,
        start_time: datetime,
        end_time: datetime,
        service_name: Optional[str] = None,
        operation_name: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 100
    ) -> List[Dict[str, Any]]:
        query = TraceRecord.query.filter(
            TraceRecord.start_time >= start_time,
            TraceRecord.start_time <= end_time
        )
        
        if service_name:
            query = query.filter_by(service_name=service_name)
        if operation_name:
            query = query.filter_by(operation_name=operation_name)
        if status:
            query = query.filter_by(status=status)
        
        records = query.order_by(TraceRecord.start_time.desc()).limit(limit).all()
        
        return [self._record_to_dict(r) for r in records]
    
    def get_trace_tree(self, trace_id: str) -> Dict[str, Any]:
        records = self.get_trace_by_id(trace_id)
        
        if not records:
            return {}
        
        span_map = {r['span_id']: {**r, 'children': []} for r in records}
        
        root = None
        for span_id, span in span_map.items():
            parent_span_id = span.get('parent_span_id')
            if parent_span_id and parent_span_id in span_map:
                span_map[parent_span_id]['children'].append(span)
            elif not parent_span_id:
                root = span
        
        return root or (list(span_map.values())[0] if span_map else {})


tracing_service = TracingService()


def inject_tracing_headers(headers: Dict[str, str]) -> Dict[str, str]:
    trace_id = tracing_service.get_current_trace_id()
    span_id = tracing_service.get_current_span_id()
    
    if trace_id:
        headers['X-Trace-ID'] = trace_id
    if span_id:
        headers['X-Span-ID'] = span_id
    
    return headers


def get_trace_headers() -> Dict[str, str]:
    trace_id = tracing_service.get_current_trace_id()
    span_id = tracing_service.get_current_span_id()
    
    headers = {}
    if trace_id:
        headers['X-Trace-ID'] = trace_id
    if span_id:
        headers['X-Span-ID'] = span_id
    
    return headers
