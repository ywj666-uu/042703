import json
import hashlib
import logging
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Optional, Any, Tuple, Callable
from dataclasses import dataclass, field
from enum import Enum
from functools import wraps
from flask import current_app
import threading

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False

from app import db
from app.models import (
    Transaction,
    Account,
    User,
    CrossBorderTransaction,
    CurrencyConversion,
    ExchangeRate
)
from app.services.config_center_service import (
    DynamicConfigCenter,
    ConfigChangeEvent,
    config_center
)
from app.services.exchange_rate_service import ExchangeRateService
from app.services.st_gnn_service import (
    stgnn_service,
    GeoLocation,
    STGNNAnomalyResult,
    AnomalySeverity
)

logger = logging.getLogger(__name__)


class PaymentDirection(Enum):
    INBOUND = 'inbound'
    OUTBOUND = 'outbound'
    INTERNAL = 'internal'


class TransactionRouteType(Enum):
    DIRECT = 'direct'
    CORRESPONDENT = 'correspondent'
    SWIFT = 'swift'
    CIPS = 'cips'
    RIPPLE = 'ripple'
    BLOCKCHAIN = 'blockchain'


class ComplianceStatus(Enum):
    PENDING = 'pending'
    APPROVED = 'approved'
    REJECTED = 'rejected'
    HELD = 'held'
    FLAGGED = 'flagged'


class SanctionCheckResult(Enum):
    CLEAR = 'clear'
    LOW_RISK = 'low_risk'
    MEDIUM_RISK = 'medium_risk'
    HIGH_RISK = 'high_risk'
    SANCTIONED = 'sanctioned'


@dataclass
class RegionalPartner:
    partner_id: str
    partner_name: str
    country_code: str
    region: str
    city: str
    
    bank_code: str = ''
    swift_code: str = ''
    
    supported_currencies: List[str] = field(default_factory=list)
    supported_route_types: List[str] = field(default_factory=list)
    
    daily_limit: Decimal = Decimal('100000000')
    single_limit: Decimal = Decimal('5000000')
    
    is_active: bool = True
    is_preferred: bool = False
    
    latitude: float = 0.0
    longitude: float = 0.0
    
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'partner_id': self.partner_id,
            'partner_name': self.partner_name,
            'country_code': self.country_code,
            'region': self.region,
            'city': self.city,
            'bank_code': self.bank_code,
            'swift_code': self.swift_code,
            'supported_currencies': self.supported_currencies,
            'supported_route_types': self.supported_route_types,
            'daily_limit': float(self.daily_limit),
            'single_limit': float(self.single_limit),
            'is_active': self.is_active,
            'is_preferred': self.is_preferred,
            'latitude': self.latitude,
            'longitude': self.longitude,
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat(),
            'metadata': self.metadata
        }


@dataclass
class PaymentRoute:
    route_id: str
    route_type: TransactionRouteType
    
    from_partner: Optional[str] = None
    to_partner: Optional[str] = None
    
    intermediary_banks: List[str] = field(default_factory=list)
    
    estimated_time_minutes: int = 0
    estimated_fee_percent: float = 0.0
    
    supported_currencies: List[str] = field(default_factory=list)
    
    daily_volume: Decimal = Decimal('0')
    today_volume: Decimal = Decimal('0')
    
    reliability_score: float = 0.95
    
    is_active: bool = True
    is_preferred: bool = False
    
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'route_id': self.route_id,
            'route_type': self.route_type.value,
            'from_partner': self.from_partner,
            'to_partner': self.to_partner,
            'intermediary_banks_count': len(self.intermediary_banks),
            'estimated_time_minutes': self.estimated_time_minutes,
            'estimated_fee_percent': self.estimated_fee_percent,
            'supported_currencies': self.supported_currencies,
            'reliability_score': self.reliability_score,
            'is_active': self.is_active,
            'is_preferred': self.is_preferred
        }


@dataclass
class ComplianceCheck:
    check_id: str
    transaction_id: str
    
    check_type: str
    status: ComplianceStatus
    
    risk_score: float = 0.0
    risk_level: str = 'low'
    
    check_details: Dict[str, Any] = field(default_factory=dict)
    flag_reasons: List[str] = field(default_factory=list)
    
    checked_by: Optional[str] = None
    checked_at: Optional[datetime] = None
    
    notes: str = ''
    
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'check_id': self.check_id,
            'transaction_id': self.transaction_id,
            'check_type': self.check_type,
            'status': self.status.value,
            'risk_score': self.risk_score,
            'risk_level': self.risk_level,
            'check_details': self.check_details,
            'flag_reasons': self.flag_reasons,
            'checked_by': self.checked_by,
            'checked_at': self.checked_at.isoformat() if self.checked_at else None,
            'notes': self.notes,
            'created_at': self.created_at.isoformat()
        }


@dataclass
class MultilateralPayment:
    payment_id: str
    transaction_id: str
    
    from_user_id: int
    from_account_id: int
    from_currency: str
    
    to_partner_id: str
    to_currency: str
    
    original_amount: Decimal
    converted_amount: Decimal
    
    exchange_rate: Decimal
    fee_amount: Decimal
    
    payment_direction: PaymentDirection
    route_type: TransactionRouteType
    
    from_location: Optional[GeoLocation] = None
    to_location: Optional[GeoLocation] = None
    
    compliance_status: ComplianceStatus = ComplianceStatus.PENDING
    compliance_checks: List[ComplianceCheck] = field(default_factory=list)
    
    stgnn_anomaly: Optional[STGNNAnomalyResult] = None
    
    status: str = 'pending'
    
    created_at: datetime = field(default_factory=datetime.utcnow)
    processed_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'payment_id': self.payment_id,
            'transaction_id': self.transaction_id,
            'from_user_id': self.from_user_id,
            'from_account_id': self.from_account_id,
            'from_currency': self.from_currency,
            'to_partner_id': self.to_partner_id,
            'to_currency': self.to_currency,
            'original_amount': float(self.original_amount),
            'converted_amount': float(self.converted_amount),
            'exchange_rate': float(self.exchange_rate),
            'fee_amount': float(self.fee_amount),
            'payment_direction': self.payment_direction.value,
            'route_type': self.route_type.value,
            'from_location': self.from_location.to_dict() if self.from_location else None,
            'to_location': self.to_location.to_dict() if self.to_location else None,
            'compliance_status': self.compliance_status.value,
            'compliance_checks_count': len(self.compliance_checks),
            'stgnn_anomaly': self.stgnn_anomaly.to_dict() if self.stgnn_anomaly else None,
            'status': self.status,
            'created_at': self.created_at.isoformat(),
            'processed_at': self.processed_at.isoformat() if self.processed_at else None,
            'completed_at': self.completed_at.isoformat() if self.completed_at else None,
            'metadata': self.metadata
        }


class SanctionListService:
    def __init__(self):
        self.sanctioned_countries = {
            'KP', 'IR', 'SY', 'SD', 'LY', 'YE', 'SO', 'AF', 'CU'
        }
        self.high_risk_jurisdictions = {
            'ML', 'JM', 'IQ', 'NG', 'PK', 'BD', 'KH', 'MM', 'LR', 'SL'
        }
        
        self.sanctioned_entities: Dict[str, Dict[str, Any]] = {}
        self.watch_list: Dict[str, Dict[str, Any]] = {}
    
    def check_country(self, country_code: str) -> SanctionCheckResult:
        if country_code in self.sanctioned_countries:
            return SanctionCheckResult.SANCTIONED
        elif country_code in self.high_risk_jurisdictions:
            return SanctionCheckResult.HIGH_RISK
        else:
            return SanctionCheckResult.CLEAR
    
    def check_entity(self, entity_name: str, entity_id: str = None) -> SanctionCheckResult:
        entity_lower = entity_name.lower()
        
        for sanctioned_name, info in self.sanctioned_entities.items():
            if sanctioned_name.lower() in entity_lower:
                return SanctionCheckResult.SANCTIONED
        
        for watch_name, info in self.watch_list.items():
            if watch_name.lower() in entity_lower:
                return SanctionCheckResult.MEDIUM_RISK
        
        return SanctionCheckResult.CLEAR
    
    def add_sanctioned_entity(self, name: str, reason: str, source: str):
        self.sanctioned_entities[name] = {
            'reason': reason,
            'source': source,
            'added_at': datetime.utcnow().isoformat()
        }
    
    def add_to_watch_list(self, name: str, risk_level: str, reason: str):
        self.watch_list[name] = {
            'risk_level': risk_level,
            'reason': reason,
            'added_at': datetime.utcnow().isoformat()
        }


class MultilateralCrossBorderHub:
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._initialized = True
        self.config_center = config_center
        
        self.partners: Dict[str, RegionalPartner] = {}
        self.routes: Dict[str, PaymentRoute] = {}
        self.active_payments: Dict[str, MultilateralPayment] = {}
        
        self.sanction_service = SanctionListService()
        self.exchange_rate_service = ExchangeRateService()
        
        self._lock = threading.RLock()
        
        self._initialize_regional_partners()
        self._initialize_payment_routes()
        self._load_config()
        
        self._initialized_at = datetime.utcnow()
        logger.info('MultilateralCrossBorderHub initialized as Northeast Asia Regional Center')
    
    def _load_config(self):
        self.enabled = self.config_center.get('CROSS_BORDER_HUB_ENABLED', True)
        self.hq_country = self.config_center.get('HQ_COUNTRY', 'CN')
        self.hq_region = self.config_center.get('HQ_REGION', 'Jilin')
        self.hq_city = self.config_center.get('HQ_CITY', 'Changchun')
        
        self.default_currency = self.config_center.get('DEFAULT_CURRENCY', 'CNY')
        self.cross_border_fee_percent = self.config_center.get('CROSS_BORDER_FEE_PERCENT', 0.001)
        
        self.max_cross_border_amount = Decimal(
            str(self.config_center.get('MAX_CROSS_BORDER_AMOUNT', 50000000))
        )
        
        self.stgnn_integration_enabled = self.config_center.get(
            'STGNN_INTEGRATION_ENABLED', True
        )
        self.federated_integration_enabled = self.config_center.get(
            'FEDERATED_INTEGRATION_ENABLED', True
        )
    
    def on_config_change(self, event: ConfigChangeEvent):
        if event.key.startswith('CROSS_BORDER_') or event.key.startswith('STGNN_'):
            self._load_config()
            logger.info(f'MultilateralCrossBorderHub config updated: {event.key}')
    
    def _initialize_regional_partners(self):
        regional_partners = [
            {
                'partner_id': 'cn_ccb_changchun',
                'partner_name': '中国建设银行长春分行',
                'country_code': 'CN',
                'region': 'Jilin',
                'city': 'Changchun',
                'bank_code': '1052410',
                'swift_code': 'PCBCCNBJ',
                'supported_currencies': ['CNY', 'USD', 'EUR', 'JPY', 'GBP'],
                'supported_route_types': ['direct', 'cips', 'swift'],
                'daily_limit': Decimal('500000000'),
                'single_limit': Decimal('50000000'),
                'is_preferred': True,
                'latitude': 43.88,
                'longitude': 125.32
            },
            {
                'partner_id': 'cn_jilin_bank',
                'partner_name': '吉林银行',
                'country_code': 'CN',
                'region': 'Jilin',
                'city': 'Changchun',
                'bank_code': '3132410',
                'swift_code': 'JLBKCNCC',
                'supported_currencies': ['CNY', 'USD', 'EUR'],
                'supported_route_types': ['direct', 'cips'],
                'daily_limit': Decimal('200000000'),
                'single_limit': Decimal('20000000'),
                'is_preferred': True,
                'latitude': 43.87,
                'longitude': 125.33
            },
            {
                'partner_id': 'ru_sber_moscow',
                'partner_name': '俄罗斯联邦储蓄银行莫斯科分行',
                'country_code': 'RU',
                'region': 'Moscow',
                'city': 'Moscow',
                'bank_code': '044525225',
                'swift_code': 'SABRRUMM',
                'supported_currencies': ['RUB', 'CNY', 'USD', 'EUR'],
                'supported_route_types': ['cips', 'swift', 'correspondent'],
                'daily_limit': Decimal('100000000'),
                'single_limit': Decimal('10000000'),
                'latitude': 55.75,
                'longitude': 37.62
            },
            {
                'partner_id': 'kr_exim_seoul',
                'partner_name': '韩国进出口银行首尔分行',
                'country_code': 'KR',
                'region': 'Seoul',
                'city': 'Seoul',
                'bank_code': '002',
                'swift_code': 'KOEXKRSE',
                'supported_currencies': ['KRW', 'CNY', 'USD', 'EUR', 'JPY'],
                'supported_route_types': ['swift', 'cips', 'correspondent'],
                'daily_limit': Decimal('150000000'),
                'single_limit': Decimal('15000000'),
                'latitude': 37.57,
                'longitude': 126.98
            },
            {
                'partner_id': 'jp_mufg_tokyo',
                'partner_name': '三菱UFJ金融集团东京分行',
                'country_code': 'JP',
                'region': 'Tokyo',
                'city': 'Tokyo',
                'bank_code': '0005',
                'swift_code': 'BOTKJPJT',
                'supported_currencies': ['JPY', 'CNY', 'USD', 'EUR'],
                'supported_route_types': ['swift', 'cips', 'correspondent'],
                'daily_limit': Decimal('200000000'),
                'single_limit': Decimal('20000000'),
                'latitude': 35.68,
                'longitude': 139.77
            },
            {
                'partner_id': 'mn_khan_ulanbator',
                'partner_name': '蒙古国可汗银行乌兰巴托分行',
                'country_code': 'MN',
                'region': 'Ulaanbaatar',
                'city': 'Ulaanbaatar',
                'bank_code': '01',
                'swift_code': 'HANBMNUB',
                'supported_currencies': ['MNT', 'CNY', 'USD'],
                'supported_route_types': ['correspondent', 'swift'],
                'daily_limit': Decimal('50000000'),
                'single_limit': Decimal('5000000'),
                'latitude': 47.88,
                'longitude': 106.91
            },
            {
                'partner_id': 'kp_central_pyongyang',
                'partner_name': '朝鲜中央银行平壤分行',
                'country_code': 'KP',
                'region': 'Pyongyang',
                'city': 'Pyongyang',
                'bank_code': '001',
                'swift_code': '',
                'supported_currencies': ['KPW', 'CNY', 'EUR'],
                'supported_route_types': ['correspondent'],
                'daily_limit': Decimal('10000000'),
                'single_limit': Decimal('1000000'),
                'is_active': False,
                'latitude': 39.03,
                'longitude': 125.75
            }
        ]
        
        for partner_data in regional_partners:
            partner = RegionalPartner(
                partner_id=partner_data['partner_id'],
                partner_name=partner_data['partner_name'],
                country_code=partner_data['country_code'],
                region=partner_data['region'],
                city=partner_data['city'],
                bank_code=partner_data.get('bank_code', ''),
                swift_code=partner_data.get('swift_code', ''),
                supported_currencies=partner_data['supported_currencies'],
                supported_route_types=partner_data['supported_route_types'],
                daily_limit=partner_data['daily_limit'],
                single_limit=partner_data['single_limit'],
                is_active=partner_data.get('is_active', True),
                is_preferred=partner_data.get('is_preferred', False),
                latitude=partner_data['latitude'],
                longitude=partner_data['longitude']
            )
            self.partners[partner.partner_id] = partner
        
        logger.info(f'Initialized {len(self.partners)} regional partners')
    
    def _initialize_payment_routes(self):
        routes_data = [
            {
                'route_id': 'route_cn_to_ru_direct',
                'route_type': TransactionRouteType.CIPS,
                'from_partner': 'cn_ccb_changchun',
                'to_partner': 'ru_sber_moscow',
                'estimated_time_minutes': 120,
                'estimated_fee_percent': 0.002,
                'supported_currencies': ['CNY', 'RUB', 'USD'],
                'reliability_score': 0.98,
                'is_preferred': True
            },
            {
                'route_id': 'route_cn_to_kr_direct',
                'route_type': TransactionRouteType.CIPS,
                'from_partner': 'cn_ccb_changchun',
                'to_partner': 'kr_exim_seoul',
                'estimated_time_minutes': 90,
                'estimated_fee_percent': 0.0015,
                'supported_currencies': ['CNY', 'KRW', 'USD'],
                'reliability_score': 0.99,
                'is_preferred': True
            },
            {
                'route_id': 'route_cn_to_jp_direct',
                'route_type': TransactionRouteType.CIPS,
                'from_partner': 'cn_ccb_changchun',
                'to_partner': 'jp_mufg_tokyo',
                'estimated_time_minutes': 60,
                'estimated_fee_percent': 0.001,
                'supported_currencies': ['CNY', 'JPY', 'USD'],
                'reliability_score': 0.99,
                'is_preferred': True
            },
            {
                'route_id': 'route_cn_to_mn_correspondent',
                'route_type': TransactionRouteType.CORRESPONDENT,
                'from_partner': 'cn_jilin_bank',
                'to_partner': 'mn_khan_ulanbator',
                'estimated_time_minutes': 180,
                'estimated_fee_percent': 0.003,
                'supported_currencies': ['CNY', 'MNT', 'USD'],
                'reliability_score': 0.95
            },
            {
                'route_id': 'route_global_swift',
                'route_type': TransactionRouteType.SWIFT,
                'from_partner': None,
                'to_partner': None,
                'estimated_time_minutes': 1440,
                'estimated_fee_percent': 0.005,
                'supported_currencies': ['USD', 'EUR', 'GBP', 'JPY', 'CNY'],
                'reliability_score': 0.97
            }
        ]
        
        for route_data in routes_data:
            route = PaymentRoute(
                route_id=route_data['route_id'],
                route_type=route_data['route_type'],
                from_partner=route_data.get('from_partner'),
                to_partner=route_data.get('to_partner'),
                estimated_time_minutes=route_data['estimated_time_minutes'],
                estimated_fee_percent=route_data['estimated_fee_percent'],
                supported_currencies=route_data['supported_currencies'],
                reliability_score=route_data['reliability_score'],
                is_preferred=route_data.get('is_preferred', False)
            )
            self.routes[route.route_id] = route
        
        logger.info(f'Initialized {len(self.routes)} payment routes')
    
    def get_partner(self, partner_id: str) -> Optional[RegionalPartner]:
        return self.partners.get(partner_id)
    
    def get_partners_by_country(self, country_code: str) -> List[RegionalPartner]:
        return [
            p for p in self.partners.values()
            if p.country_code == country_code and p.is_active
        ]
    
    def find_best_route(
        self,
        from_country: str,
        to_country: str,
        currency: str,
        amount: Decimal
    ) -> Tuple[Optional[PaymentRoute], Dict[str, Any]]:
        matching_routes = []
        
        for route in self.routes.values():
            if not route.is_active:
                continue
            
            from_partner = self.partners.get(route.from_partner) if route.from_partner else None
            to_partner = self.partners.get(route.to_partner) if route.to_partner else None
            
            from_match = (
                from_partner is None or
                from_partner.country_code == from_country
            )
            to_match = (
                to_partner is None or
                to_partner.country_code == to_country
            )
            
            currency_match = (
                not route.supported_currencies or
                currency in route.supported_currencies
            )
            
            if from_match and to_match and currency_match:
                matching_routes.append(route)
        
        if not matching_routes:
            return None, {'error': 'No matching routes found'}
        
        def route_score(route: PaymentRoute) -> float:
            score = 0.0
            
            if route.is_preferred:
                score += 100
            
            score += route.reliability_score * 50
            
            if route.estimated_fee_percent > 0:
                score -= route.estimated_fee_percent * 1000
            
            if route.estimated_time_minutes > 0:
                score -= route.estimated_time_minutes / 100
            
            return score
        
        matching_routes.sort(key=route_score, reverse=True)
        
        best_route = matching_routes[0]
        
        analysis = {
            'total_routes_found': len(matching_routes),
            'best_route_id': best_route.route_id,
            'route_type': best_route.route_type.value,
            'estimated_time_minutes': best_route.estimated_time_minutes,
            'estimated_fee_percent': best_route.estimated_fee_percent,
            'reliability_score': best_route.reliability_score,
            'is_preferred': best_route.is_preferred,
            'all_routes': [r.route_id for r in matching_routes]
        }
        
        return best_route, analysis
    
    def perform_compliance_checks(
        self,
        payment: MultilateralPayment
    ) -> List[ComplianceCheck]:
        checks = []
        
        sanction_country_result = self.sanction_service.check_country(
            payment.to_partner.country_code if payment.to_partner else 'CN'
        )
        
        check_id = f'SANC_{datetime.utcnow().strftime("%Y%m%d%H%M%S%f")}'
        sanction_check = ComplianceCheck(
            check_id=check_id,
            transaction_id=payment.transaction_id,
            check_type='sanction_country',
            status=ComplianceStatus.APPROVED if sanction_country_result == SanctionCheckResult.CLEAR else ComplianceStatus.FLAGGED,
            risk_score={
                SanctionCheckResult.CLEAR: 0,
                SanctionCheckResult.LOW_RISK: 25,
                SanctionCheckResult.MEDIUM_RISK: 50,
                SanctionCheckResult.HIGH_RISK: 75,
                SanctionCheckResult.SANCTIONED: 100
            }.get(sanction_country_result, 0),
            risk_level=sanction_country_result.value,
            check_details={'sanction_result': sanction_country_result.value}
        )
        checks.append(sanction_check)
        
        if payment.original_amount > Decimal('500000'):
            check_id = f'LGA_{datetime.utcnow().strftime("%Y%m%d%H%M%S%f")}'
            large_amount_check = ComplianceCheck(
                check_id=check_id,
                transaction_id=payment.transaction_id,
                check_type='large_amount',
                status=ComplianceStatus.HELD,
                risk_score=30,
                risk_level='medium',
                check_details={
                    'amount': float(payment.original_amount),
                    'threshold': 500000
                },
                flag_reasons=['Transaction exceeds large amount threshold']
            )
            checks.append(large_amount_check)
        
        if payment.payment_direction == PaymentDirection.OUTBOUND:
            check_id = f'OUTB_{datetime.utcnow().strftime("%Y%m%d%H%M%S%f")}'
            outbound_check = ComplianceCheck(
                check_id=check_id,
                transaction_id=payment.transaction_id,
                check_type='outbound_review',
                status=ComplianceStatus.PENDING,
                risk_score=10,
                risk_level='low',
                check_details={'direction': 'outbound'}
            )
            checks.append(outbound_check)
        
        return checks
    
    def process_cross_border_payment(
        self,
        transaction_data: Dict[str, Any],
        trace_id: str
    ) -> Tuple[Optional[MultilateralPayment], Dict[str, Any]]:
        if not self.enabled:
            return None, {'error': 'Cross-border hub is disabled'}
        
        transaction_id = transaction_data.get('transaction_id')
        user_id = transaction_data.get('user_id')
        from_account_id = transaction_data.get('from_account_id')
        
        from_currency = transaction_data.get('from_currency', 'CNY')
        to_currency = transaction_data.get('to_currency', 'CNY')
        to_country = transaction_data.get('to_country', 'CN')
        to_partner_id = transaction_data.get('to_partner_id')
        
        amount = Decimal(str(transaction_data.get('amount', 0)))
        
        if amount <= 0:
            return None, {'error': 'Invalid amount'}
        
        if amount > self.max_cross_border_amount:
            return None, {
                'error': 'Amount exceeds maximum cross-border limit',
                'limit': float(self.max_cross_border_amount)
            }
        
        from_country = self.hq_country
        payment_direction = PaymentDirection.OUTBOUND if to_country != from_country else PaymentDirection.INTERNAL
        
        if not to_partner_id:
            partners = self.get_partners_by_country(to_country)
            if not partners:
                return None, {'error': f'No active partners in country: {to_country}'}
            
            to_partner_id = partners[0].partner_id
        
        to_partner = self.get_partner(to_partner_id)
        if not to_partner or not to_partner.is_active:
            return None, {'error': f'Partner not found or inactive: {to_partner_id}'}
        
        if to_currency not in to_partner.supported_currencies:
            return None, {
                'error': f'Currency {to_currency} not supported by partner',
                'supported_currencies': to_partner.supported_currencies
            }
        
        route, route_analysis = self.find_best_route(
            from_country=from_country,
            to_country=to_country,
            currency=to_currency,
            amount=amount
        )
        
        if not route:
            return None, {'error': 'No available payment route'}
        
        exchange_rate, rate_error = self.exchange_rate_service.get_exchange_rate(
            from_currency,
            to_currency
        )
        
        if not exchange_rate:
            return None, {'error': f'Failed to get exchange rate: {rate_error}'}
        
        converted_amount = amount * exchange_rate
        
        fee_percent = route.estimated_fee_percent or self.cross_border_fee_percent
        fee_amount = amount * Decimal(str(fee_percent))
        
        payment_id = f'MLB{datetime.utcnow().strftime("%Y%m%d%H%M%S%f")}'
        
        from_location = GeoLocation(
            latitude=43.88,
            longitude=125.32,
            country_code='CN',
            region='Jilin',
            city='Changchun',
            location_type=GeoLocationType.BANK_BRANCH,
            confidence=1.0
        )
        
        to_location = GeoLocation(
            latitude=to_partner.latitude,
            longitude=to_partner.longitude,
            country_code=to_partner.country_code,
            region=to_partner.region,
            city=to_partner.city,
            location_type=GeoLocationType.BANK_BRANCH,
            confidence=0.9
        )
        
        payment = MultilateralPayment(
            payment_id=payment_id,
            transaction_id=transaction_id,
            from_user_id=user_id,
            from_account_id=from_account_id,
            from_currency=from_currency,
            to_partner_id=to_partner_id,
            to_currency=to_currency,
            original_amount=amount,
            converted_amount=converted_amount,
            exchange_rate=exchange_rate,
            fee_amount=fee_amount,
            payment_direction=payment_direction,
            route_type=route.route_type,
            from_location=from_location,
            to_location=to_location,
            status='pending',
            metadata={
                'route_analysis': route_analysis,
                'route_id': route.route_id
            }
        )
        
        stgnn_anomaly = None
        if self.stgnn_integration_enabled:
            try:
                stgnn_anomaly = stgnn_service.detect_spatio_temporal_anomaly(
                    user_id=user_id,
                    transaction_data=transaction_data,
                    trace_id=trace_id,
                    current_location=to_location
                )
                payment.stgnn_anomaly = stgnn_anomaly
                
                if stgnn_anomaly.anomaly_score >= 50:
                    payment.status = 'held'
                    payment.compliance_status = ComplianceStatus.FLAGGED
                    logger.warning(
                        f'Payment {payment_id} flagged by ST-GNN: '
                        f'anomaly_score={stgnn_anomaly.anomaly_score}, '
                        f'anomaly_types={stgnn_anomaly.anomaly_types}'
                    )
            except Exception as e:
                logger.error(f'ST-GNN anomaly detection failed: {e}')
        
        compliance_checks = self.perform_compliance_checks(payment)
        payment.compliance_checks = compliance_checks
        
        for check in compliance_checks:
            if check.status in [ComplianceStatus.FLAGGED, ComplianceStatus.HELD]:
                payment.compliance_status = check.status
                if payment.status == 'pending':
                    payment.status = 'held'
        
        payment.processed_at = datetime.utcnow()
        
        with self._lock:
            self.active_payments[payment_id] = payment
        
        result = {
            'payment_id': payment_id,
            'transaction_id': transaction_id,
            'status': payment.status,
            'compliance_status': payment.compliance_status.value,
            'original_amount': float(amount),
            'from_currency': from_currency,
            'converted_amount': float(converted_amount),
            'to_currency': to_currency,
            'exchange_rate': float(exchange_rate),
            'fee_amount': float(fee_amount),
            'payment_direction': payment_direction.value,
            'route_type': route.route_type.value,
            'to_partner': to_partner.to_dict(),
            'route_analysis': route_analysis,
            'stgnn_anomaly': stgnn_anomaly.to_dict() if stgnn_anomaly else None,
            'compliance_checks': [c.to_dict() for c in compliance_checks]
        }
        
        logger.info(
            f'Cross-border payment processed: {payment_id}, '
            f'status={payment.status}, '
            f'amount={amount} {from_currency}'
        )
        
        return payment, result
    
    def get_payment(self, payment_id: str) -> Optional[MultilateralPayment]:
        return self.active_payments.get(payment_id)
    
    def get_payments_by_user(
        self,
        user_id: int,
        limit: int = 50
    ) -> List[MultilateralPayment]:
        payments = [
            p for p in self.active_payments.values()
            if p.from_user_id == user_id
        ]
        payments.sort(key=lambda x: x.created_at, reverse=True)
        return payments[:limit]
    
    def get_hub_stats(self) -> Dict[str, Any]:
        country_stats = {}
        for partner in self.partners.values():
            if partner.country_code not in country_stats:
                country_stats[partner.country_code] = {
                    'partner_count': 0,
                    'active_count': 0,
                    'currencies': set()
                }
            country_stats[partner.country_code]['partner_count'] += 1
            if partner.is_active:
                country_stats[partner.country_code]['active_count'] += 1
            country_stats[partner.country_code]['currencies'].update(partner.supported_currencies)
        
        for code in country_stats:
            country_stats[code]['currencies'] = list(country_stats[code]['currencies'])
        
        status_counts = {}
        for payment in self.active_payments.values():
            status = payment.status
            status_counts[status] = status_counts.get(status, 0) + 1
        
        return {
            'enabled': self.enabled,
            'hq': {
                'country': self.hq_country,
                'region': self.hq_region,
                'city': self.hq_city
            },
            'partner_stats': {
                'total': len(self.partners),
                'active': len([p for p in self.partners.values() if p.is_active]),
                'by_country': country_stats
            },
            'route_stats': {
                'total': len(self.routes),
                'active': len([r for r in self.routes.values() if r.is_active]),
                'by_type': self._count_routes_by_type()
            },
            'payment_stats': {
                'total_active': len(self.active_payments),
                'by_status': status_counts
            },
            'integrations': {
                'stgnn_enabled': self.stgnn_integration_enabled,
                'federated_enabled': self.federated_integration_enabled
            },
            'default_currency': self.default_currency,
            'cross_border_fee_percent': self.cross_border_fee_percent
        }
    
    def _count_routes_by_type(self) -> Dict[str, int]:
        counts = {}
        for route in self.routes.values():
            route_type = route.route_type.value
            counts[route_type] = counts.get(route_type, 0) + 1
        return counts


cross_border_hub = MultilateralCrossBorderHub()
