import json
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List
from decimal import Decimal
from flask import current_app
from app import db
from app.models import Outbox
from app.exceptions import OutboxDeliveryError


class DecimalEncoder(json.JSONEncoder):
    def default(self, obj):
        if isinstance(obj, Decimal):
            return str(obj)
        if isinstance(obj, datetime):
            return obj.isoformat()
        return super().default(obj)


class OutboxService:
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if hasattr(self, '_initialized') and self._initialized:
            return
        self._initialized = True
        self._handlers: Dict[str, callable] = {}
    
    def register_handler(self, event_type: str, handler: callable):
        self._handlers[event_type] = handler
    
    def create_outbox_message(
        self,
        event_type: str,
        aggregate_id: str,
        aggregate_type: str,
        payload: Dict[str, Any],
        trace_id: Optional[str] = None,
        session=None
    ) -> Outbox:
        session = session or db.session
        
        outbox = Outbox(
            outbox_id=Outbox.generate_outbox_id(),
            event_type=event_type,
            aggregate_id=aggregate_id,
            aggregate_type=aggregate_type,
            payload=json.dumps(payload, cls=DecimalEncoder),
            status=Outbox.OUTBOX_STATUS_PENDING,
            trace_id=trace_id
        )
        
        session.add(outbox)
        
        return outbox
    
    def create_transaction_created_event(
        self,
        transaction_id: str,
        from_account: str,
        to_account: str,
        amount: Decimal,
        fee: Decimal,
        transaction_type: str,
        is_interbank: bool,
        trace_id: Optional[str] = None,
        session=None
    ) -> Outbox:
        payload = {
            'transaction_id': transaction_id,
            'from_account': from_account,
            'to_account': to_account,
            'amount': amount,
            'fee': fee,
            'transaction_type': transaction_type,
            'is_interbank': is_interbank,
            'created_at': datetime.utcnow().isoformat()
        }
        
        return self.create_outbox_message(
            event_type=Outbox.EVENT_TYPE_TRANSACTION_CREATED,
            aggregate_id=transaction_id,
            aggregate_type='Transaction',
            payload=payload,
            trace_id=trace_id,
            session=session
        )
    
    def create_transaction_completed_event(
        self,
        transaction_id: str,
        completed_at: Optional[datetime] = None,
        trace_id: Optional[str] = None,
        session=None
    ) -> Outbox:
        payload = {
            'transaction_id': transaction_id,
            'completed_at': (completed_at or datetime.utcnow()).isoformat()
        }
        
        return self.create_outbox_message(
            event_type=Outbox.EVENT_TYPE_TRANSACTION_COMPLETED,
            aggregate_id=transaction_id,
            aggregate_type='Transaction',
            payload=payload,
            trace_id=trace_id,
            session=session
        )
    
    def create_transaction_failed_event(
        self,
        transaction_id: str,
        failure_reason: str,
        trace_id: Optional[str] = None,
        session=None
    ) -> Outbox:
        payload = {
            'transaction_id': transaction_id,
            'failure_reason': failure_reason,
            'failed_at': datetime.utcnow().isoformat()
        }
        
        return self.create_outbox_message(
            event_type=Outbox.EVENT_TYPE_TRANSACTION_FAILED,
            aggregate_id=transaction_id,
            aggregate_type='Transaction',
            payload=payload,
            trace_id=trace_id,
            session=session
        )
    
    def create_interbank_settlement_event(
        self,
        settlement_id: str,
        transaction_id: str,
        from_bank: str,
        to_bank: str,
        amount: Decimal,
        status: str,
        trace_id: Optional[str] = None,
        session=None
    ) -> Outbox:
        payload = {
            'settlement_id': settlement_id,
            'transaction_id': transaction_id,
            'from_bank': from_bank,
            'to_bank': to_bank,
            'amount': amount,
            'status': status,
            'timestamp': datetime.utcnow().isoformat()
        }
        
        return self.create_outbox_message(
            event_type=Outbox.EVENT_TYPE_INTERBANK_SETTLEMENT,
            aggregate_id=settlement_id,
            aggregate_type='InterbankSettlement',
            payload=payload,
            trace_id=trace_id,
            session=session
        )
    
    def create_notification_event(
        self,
        user_id: int,
        notification_type: str,
        title: str,
        content: str,
        transaction_id: Optional[str] = None,
        trace_id: Optional[str] = None,
        session=None
    ) -> Outbox:
        payload = {
            'user_id': user_id,
            'notification_type': notification_type,
            'title': title,
            'content': content,
            'transaction_id': transaction_id,
            'timestamp': datetime.utcnow().isoformat()
        }
        
        return self.create_outbox_message(
            event_type=Outbox.EVENT_TYPE_NOTIFICATION,
            aggregate_id=str(user_id),
            aggregate_type='User',
            payload=payload,
            trace_id=trace_id,
            session=session
        )
    
    def get_pending_messages(self, limit: int = 100) -> List[Outbox]:
        return Outbox.query.filter(
            Outbox.status == Outbox.OUTBOX_STATUS_PENDING
        ).order_by(Outbox.created_at.asc()).limit(limit).all()
    
    def get_retryable_messages(self, limit: int = 100) -> List[Outbox]:
        now = datetime.utcnow()
        return Outbox.query.filter(
            Outbox.status.in_([Outbox.OUTBOX_STATUS_PENDING, Outbox.OUTBOX_STATUS_FAILED]),
            Outbox.retry_count < Outbox.max_retry_count,
            db.or_(
                Outbox.next_retry_at == None,
                Outbox.next_retry_at <= now
            )
        ).order_by(
            Outbox.next_retry_at.asc().nulls_first(),
            Outbox.created_at.asc()
        ).limit(limit).all()
    
    def deliver_message(self, outbox: Outbox) -> bool:
        if outbox.status in [Outbox.OUTBOX_STATUS_PROCESSING, Outbox.OUTBOX_STATUS_DELIVERED]:
            return True
        
        outbox.status = Outbox.OUTBOX_STATUS_PROCESSING
        db.session.flush()
        
        try:
            handler = self._handlers.get(outbox.event_type)
            
            if handler:
                payload = json.loads(outbox.payload)
                handler(outbox.event_type, outbox.aggregate_id, payload)
            else:
                self._default_handler(outbox.event_type, outbox.aggregate_id, outbox.payload)
            
            outbox.status = Outbox.OUTBOX_STATUS_DELIVERED
            outbox.delivered_at = datetime.utcnow()
            outbox.error_message = None
            
            db.session.commit()
            return True
            
        except Exception as e:
            db.session.rollback()
            
            outbox.retry_count += 1
            outbox.error_message = str(e)
            
            if outbox.retry_count >= outbox.max_retry_count:
                outbox.status = Outbox.OUTBOX_STATUS_FAILED
                outbox.next_retry_at = None
            else:
                outbox.status = Outbox.OUTBOX_STATUS_FAILED
                retry_interval = self._calculate_retry_interval(outbox.retry_count)
                outbox.next_retry_at = datetime.utcnow() + timedelta(minutes=retry_interval)
            
            db.session.commit()
            
            current_app.logger.error(
                f'消息投递失败: outbox_id={outbox.outbox_id}, '
                f'event_type={outbox.event_type}, error={str(e)}, '
                f'retry_count={outbox.retry_count}'
            )
            
            return False
    
    def _default_handler(self, event_type: str, aggregate_id: str, payload: str):
        current_app.logger.info(
            f'处理发件箱消息: event_type={event_type}, '
            f'aggregate_id={aggregate_id}, payload={payload[:100]}...'
        )
    
    def _calculate_retry_interval(self, retry_count: int) -> int:
        intervals = [1, 5, 10, 30, 60]
        if retry_count <= len(intervals):
            return intervals[retry_count - 1]
        return 60
    
    def process_pending_messages(self, limit: int = 100) -> Dict[str, Any]:
        messages = self.get_retryable_messages(limit)
        
        success_count = 0
        fail_count = 0
        failed_messages = []
        
        for message in messages:
            try:
                if self.deliver_message(message):
                    success_count += 1
                else:
                    fail_count += 1
                    if message.status == Outbox.OUTBOX_STATUS_FAILED:
                        failed_messages.append(message.outbox_id)
            except Exception as e:
                current_app.logger.error(f'处理消息异常: {message.outbox_id}, 错误: {str(e)}')
                fail_count += 1
        
        return {
            'total_processed': len(messages),
            'success_count': success_count,
            'fail_count': fail_count,
            'permanently_failed': failed_messages,
            'processed_at': datetime.utcnow().isoformat()
        }
    
    def get_message_status(self, outbox_id: str) -> Optional[Dict[str, Any]]:
        outbox = Outbox.query.filter_by(outbox_id=outbox_id).first()
        
        if not outbox:
            return None
        
        return {
            'outbox_id': outbox.outbox_id,
            'event_type': outbox.event_type,
            'aggregate_id': outbox.aggregate_id,
            'status': outbox.status,
            'retry_count': outbox.retry_count,
            'max_retry_count': outbox.max_retry_count,
            'error_message': outbox.error_message,
            'delivered_at': outbox.delivered_at.isoformat() if outbox.delivered_at else None,
            'next_retry_at': outbox.next_retry_at.isoformat() if outbox.next_retry_at else None,
            'created_at': outbox.created_at.isoformat()
        }
    
    def mark_as_delivered(self, outbox_id: str) -> bool:
        outbox = Outbox.query.filter_by(outbox_id=outbox_id).first()
        
        if not outbox:
            return False
        
        outbox.status = Outbox.OUTBOX_STATUS_DELIVERED
        outbox.delivered_at = datetime.utcnow()
        db.session.commit()
        
        return True


outbox_service = OutboxService()
