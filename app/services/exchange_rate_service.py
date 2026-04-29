import json
import hashlib
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Optional, Any, Tuple
from flask import current_app

try:
    import requests
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    import redis
    from redis.exceptions import RedisError
    HAS_REDIS = True
except ImportError:
    HAS_REDIS = False

from app import db
from app.models import (
    ExchangeRate,
    CurrencyConversion,
    CrossBorderTransaction,
    Account,
    Transaction
)
from app.exceptions import (
    AccountNotFoundError,
    InsufficientBalanceError
)


class ExchangeRateService:
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._initialized = True
        self._redis_client = None
        self._cache = {}
        self._mock_rates = self._get_mock_rates()
    
    def _get_config(self, key: str, default=None):
        if not current_app:
            return default
        return current_app.config.get(key, default)
    
    def _get_mock_rates(self) -> Dict[str, Dict[str, Decimal]]:
        return {
            'CNY': {
                'USD': Decimal('0.1389'),
                'EUR': Decimal('0.1287'),
                'GBP': Decimal('0.1106'),
                'JPY': Decimal('21.0526'),
                'HKD': Decimal('1.0811'),
                'SGD': Decimal('0.1875'),
                'AUD': Decimal('0.2128'),
                'CAD': Decimal('0.1870'),
                'CHF': Decimal('0.1235')
            },
            'USD': {
                'CNY': Decimal('7.2000'),
                'EUR': Decimal('0.9265'),
                'GBP': Decimal('0.7962'),
                'JPY': Decimal('151.5000'),
                'HKD': Decimal('7.7800'),
                'SGD': Decimal('1.3500'),
                'AUD': Decimal('1.5320'),
                'CAD': Decimal('1.3460'),
                'CHF': Decimal('0.8890')
            },
            'EUR': {
                'CNY': Decimal('7.7700'),
                'USD': Decimal('1.0793'),
                'GBP': Decimal('0.8594'),
                'JPY': Decimal('163.5000'),
                'HKD': Decimal('8.3900'),
                'SGD': Decimal('1.4570'),
                'AUD': Decimal('1.6540'),
                'CAD': Decimal('1.4530'),
                'CHF': Decimal('0.9600')
            }
        }
    
    def get_exchange_rate(
        self,
        base_currency: str,
        target_currency: str,
        use_cache: bool = True
    ) -> Tuple[Optional[Decimal], Optional[str]]:
        if not self._get_config('EXCHANGE_RATE_ENABLED', True):
            return None, '汇率服务未启用'
        
        if base_currency == target_currency:
            return Decimal('1.000000'), None
        
        if use_cache:
            cached = self._get_from_cache(base_currency, target_currency)
            if cached:
                return cached, None
        
        db_rate = self._get_from_database(base_currency, target_currency)
        if db_rate:
            self._cache_rate(base_currency, target_currency, db_rate)
            return db_rate, None
        
        provider = self._get_config('EXCHANGE_RATE_API_PROVIDER', 'mock')
        
        if provider == 'mock':
            rate = self._get_mock_rate(base_currency, target_currency)
            if rate:
                self._save_rate_to_database(base_currency, target_currency, rate)
                self._cache_rate(base_currency, target_currency, rate)
                return rate, None
        
        api_rate = self._fetch_from_api(base_currency, target_currency)
        if api_rate:
            self._save_rate_to_database(base_currency, target_currency, api_rate)
            self._cache_rate(base_currency, target_currency, api_rate)
            return api_rate, None
        
        return self._get_mock_rate(base_currency, target_currency), '使用模拟汇率'
    
    def _get_mock_rate(self, base_currency: str, target_currency: str) -> Optional[Decimal]:
        if base_currency in self._mock_rates:
            if target_currency in self._mock_rates[base_currency]:
                return self._mock_rates[base_currency][target_currency]
        
        if target_currency in self._mock_rates:
            if base_currency in self._mock_rates[target_currency]:
                base_rate = self._mock_rates[target_currency][base_currency]
                if base_rate > 0:
                    return Decimal('1.0') / base_rate
        
        if 'USD' in self._mock_rates:
            base_to_usd = self._mock_rates['USD'].get(base_currency)
            usd_to_target = self._mock_rates['USD'].get(target_currency)
            
            if base_to_usd and usd_to_target:
                return usd_to_target / base_to_usd
        
        return None
    
    def _fetch_from_api(self, base_currency: str, target_currency: str) -> Optional[Decimal]:
        if not HAS_REQUESTS:
            return None
        
        api_url = self._get_config('EXCHANGE_RATE_API_URL', '')
        api_key = self._get_config('EXCHANGE_RATE_API_KEY', '')
        
        if not api_url:
            return None
        
        try:
            params = {
                'base': base_currency,
                'symbols': target_currency
            }
            if api_key:
                params['apikey'] = api_key
            
            response = requests.get(
                api_url,
                params=params,
                timeout=10
            )
            
            if response.status_code == 200:
                data = response.json()
                rates = data.get('rates', {})
                if target_currency in rates:
                    return Decimal(str(rates[target_currency]))
        
        except Exception as e:
            current_app.logger.error(f'Failed to fetch exchange rate from API: {str(e)}')
        
        return None
    
    def _get_from_database(self, base_currency: str, target_currency: str) -> Optional[Decimal]:
        rate = ExchangeRate.query.filter(
            ExchangeRate.base_currency == base_currency,
            ExchangeRate.target_currency == target_currency,
            ExchangeRate.is_latest == True
        ).first()
        
        if rate:
            if rate.valid_until and datetime.utcnow() > rate.valid_until:
                return None
            return rate.rate
        
        return None
    
    def _save_rate_to_database(
        self,
        base_currency: str,
        target_currency: str,
        rate: Decimal
    ) -> ExchangeRate:
        ExchangeRate.query.filter(
            ExchangeRate.base_currency == base_currency,
            ExchangeRate.target_currency == target_currency
        ).update({'is_latest': False})
        
        valid_from = datetime.utcnow()
        valid_until = valid_from + timedelta(
            minutes=self._get_config('EXCHANGE_RATE_UPDATE_INTERVAL_MINUTES', 60)
        )
        
        new_rate = ExchangeRate(
            rate_id=ExchangeRate.generate_rate_id(),
            base_currency=base_currency,
            target_currency=target_currency,
            rate=rate,
            buy_rate=rate * Decimal('1.005'),
            sell_rate=rate * Decimal('0.995'),
            source='api' if self._get_config('EXCHANGE_RATE_API_PROVIDER') != 'mock' else 'mock',
            is_latest=True,
            valid_from=valid_from,
            valid_until=valid_until
        )
        
        db.session.add(new_rate)
        db.session.commit()
        
        return new_rate
    
    def _get_redis_client(self):
        if self._redis_client:
            return self._redis_client
        
        if not HAS_REDIS or not current_app:
            return None
        
        try:
            redis_url = self._get_config('REDIS_URL', 'redis://localhost:6379/0')
            self._redis_client = redis.from_url(redis_url, decode_responses=True)
            return self._redis_client
        except Exception:
            return None
    
    def _cache_rate(self, base_currency: str, target_currency: str, rate: Decimal):
        cache_key = f'rate:{base_currency}:{target_currency}'
        cache_ttl = self._get_config('EXCHANGE_RATE_CACHE_TTL_MINUTES', 30) * 60
        
        redis_client = self._get_redis_client()
        if redis_client:
            try:
                redis_client.setex(
                    cache_key,
                    cache_ttl,
                    str(rate)
                )
            except RedisError:
                pass
        
        self._cache[cache_key] = {
            'rate': rate,
            'expires_at': datetime.utcnow() + timedelta(seconds=cache_ttl)
        }
    
    def _get_from_cache(self, base_currency: str, target_currency: str) -> Optional[Decimal]:
        cache_key = f'rate:{base_currency}:{target_currency}'
        
        redis_client = self._get_redis_client()
        if redis_client:
            try:
                cached = redis_client.get(cache_key)
                if cached:
                    return Decimal(cached)
            except RedisError:
                pass
        
        if cache_key in self._cache:
            cache_data = self._cache[cache_key]
            if datetime.utcnow() < cache_data['expires_at']:
                return cache_data['rate']
            else:
                del self._cache[cache_key]
        
        return None
    
    def convert_currency(
        self,
        amount: Decimal,
        from_currency: str,
        to_currency: str
    ) -> Tuple[Optional[Decimal], Optional[Decimal], Optional[str]]:
        if from_currency == to_currency:
            return amount, Decimal('1.000000'), None
        
        rate, msg = self.get_exchange_rate(from_currency, to_currency)
        
        if not rate:
            return None, None, '无法获取汇率'
        
        converted = amount * rate
        
        return converted, rate, msg
    
    def get_all_latest_rates(self, base_currency: str = 'CNY') -> Dict[str, Any]:
        supported_currencies = self._get_config('SUPPORTED_CURRENCIES', {})
        
        result = {
            'base_currency': base_currency,
            'rates': {},
            'updated_at': None
        }
        
        latest = ExchangeRate.query.filter(
            ExchangeRate.base_currency == base_currency,
            ExchangeRate.is_latest == True
        ).all()
        
        rate_map = {r.target_currency: r for r in latest}
        
        for curr, info in supported_currencies.items():
            if curr == base_currency:
                continue
            
            if curr in rate_map:
                rate = rate_map[curr]
                result['rates'][curr] = {
                    'rate': str(rate.rate),
                    'buy_rate': str(rate.buy_rate) if rate.buy_rate else None,
                    'sell_rate': str(rate.sell_rate) if rate.sell_rate else None,
                    'updated_at': rate.valid_from.isoformat()
                }
            else:
                mock_rate = self._get_mock_rate(base_currency, curr)
                if mock_rate:
                    result['rates'][curr] = {
                        'rate': str(mock_rate),
                        'source': 'mock'
                    }
        
        latest_rate = ExchangeRate.query.filter(
            ExchangeRate.is_latest == True
        ).order_by(ExchangeRate.valid_from.desc()).first()
        
        if latest_rate:
            result['updated_at'] = latest_rate.valid_from.isoformat()
        
        return result
    
    def get_supported_currencies(self) -> Dict[str, Any]:
        config = self._get_config('SUPPORTED_CURRENCIES', {})
        default_currency = self._get_config('DEFAULT_CURRENCY', 'CNY')
        
        return {
            'default_currency': default_currency,
            'currencies': config,
            'enabled': self._get_config('EXCHANGE_RATE_ENABLED', True)
        }
    
    def refresh_rates(self) -> Dict[str, Any]:
        if self._get_config('EXCHANGE_RATE_API_PROVIDER') == 'mock':
            return {
                'success': True,
                'message': '使用模拟汇率，无需刷新',
                'updated_at': datetime.utcnow().isoformat()
            }
        
        supported_currencies = self._get_config('SUPPORTED_CURRENCIES', {})
        currencies = list(supported_currencies.keys())
        updated_count = 0
        
        for base in currencies[:3]:
            for target in currencies:
                if base != target:
                    rate = self._fetch_from_api(base, target)
                    if rate:
                        self._save_rate_to_database(base, target, rate)
                        updated_count += 1
        
        return {
            'success': True,
            'updated_count': updated_count,
            'updated_at': datetime.utcnow().isoformat()
        }


class CurrencyConversionService:
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._initialized = True
        self.rate_service = ExchangeRateService()
    
    def _get_config(self, key: str, default=None):
        if not current_app:
            return default
        return current_app.config.get(key, default)
    
    def create_conversion(
        self,
        user_id: int,
        from_account_id: int,
        to_account_id: int,
        from_currency: str,
        to_currency: str,
        from_amount: Decimal,
        fee: Decimal = None,
        transaction_id: str = None
    ) -> Tuple[bool, str, Optional[CurrencyConversion]]:
        if from_currency == to_currency:
            return False, '无需转换，货币相同', None
        
        to_amount, rate, msg = self.rate_service.convert_currency(
            from_amount, from_currency, to_currency
        )
        
        if not to_amount:
            return False, msg or '无法获取汇率', None
        
        if fee is None:
            fee_rate = self._get_config('CROSS_BORDER_FEE_RATE', Decimal('0.005'))
            min_fee = self._get_config('CROSS_BORDER_MIN_FEE', Decimal('50.00'))
            max_fee = self._get_config('CROSS_BORDER_MAX_FEE', Decimal('500.00'))
            
            fee = from_amount * fee_rate
            if fee < min_fee:
                fee = min_fee
            elif fee > max_fee:
                fee = max_fee
        
        total_amount = from_amount + fee
        
        conversion = CurrencyConversion(
            conversion_id=CurrencyConversion.generate_conversion_id(),
            user_id=user_id,
            from_account_id=from_account_id,
            to_account_id=to_account_id,
            from_currency=from_currency,
            to_currency=to_currency,
            from_amount=from_amount,
            to_amount=to_amount,
            exchange_rate=rate,
            fee=fee,
            total_amount=total_amount,
            transaction_id=transaction_id,
            status='pending'
        )
        
        db.session.add(conversion)
        db.session.flush()
        
        return True, '转换已创建', conversion
    
    def execute_conversion(self, conversion_id: str) -> Tuple[bool, str]:
        conversion = CurrencyConversion.query.filter_by(
            conversion_id=conversion_id
        ).first()
        
        if not conversion:
            return False, '转换记录不存在'
        
        if conversion.status != 'pending':
            return False, f'转换状态为: {conversion.status}'
        
        from_account = Account.query.filter_by(
            id=conversion.from_account_id
        ).with_for_update().first()
        
        if not from_account:
            return False, '转出账户不存在'
        
        if from_account.available_balance < conversion.total_amount:
            return False, '余额不足'
        
        to_account = Account.query.filter_by(
            id=conversion.to_account_id
        ).with_for_update().first()
        
        if not to_account:
            return False, '转入账户不存在'
        
        from_account.available_balance -= conversion.total_amount
        from_account.balance -= conversion.total_amount
        
        to_account.available_balance += conversion.to_amount
        to_account.balance += conversion.to_amount
        
        conversion.status = 'completed'
        conversion.completed_at = datetime.utcnow()
        
        db.session.commit()
        
        return True, '转换成功'
    
    def get_conversion_history(
        self,
        user_id: int,
        limit: int = 50
    ) -> List[Dict[str, Any]]:
        conversions = CurrencyConversion.query.filter(
            CurrencyConversion.user_id == user_id
        ).order_by(
            CurrencyConversion.created_at.desc()
        ).limit(limit).all()
        
        return [
            {
                'conversion_id': c.conversion_id,
                'from_currency': c.from_currency,
                'to_currency': c.to_currency,
                'from_amount': str(c.from_amount),
                'to_amount': str(c.to_amount),
                'exchange_rate': str(c.exchange_rate),
                'fee': str(c.fee),
                'total_amount': str(c.total_amount),
                'status': c.status,
                'completed_at': c.completed_at.isoformat() if c.completed_at else None,
                'created_at': c.created_at.isoformat()
            }
            for c in conversions
        ]


class CrossBorderTransferService:
    _instance = None
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance
    
    def __init__(self):
        if hasattr(self, '_initialized') and self._initialized:
            return
        
        self._initialized = True
        self.rate_service = ExchangeRateService()
    
    def _get_config(self, key: str, default=None):
        if not current_app:
            return default
        return current_app.config.get(key, default)
    
    def create_cross_border_transfer(
        self,
        transaction_id: str,
        user_id: int,
        from_country: str,
        to_country: str,
        from_currency: str,
        to_currency: str,
        original_amount: Decimal,
        beneficiary_info: Dict[str, Any] = None,
        purpose_code: str = None,
        declaration: str = None
    ) -> Tuple[bool, str, Optional[CrossBorderTransaction]]:
        if not self._get_config('CROSS_BORDER_TRANSFER_ENABLED', True):
            return False, '跨境转账功能未启用', None
        
        converted_amount, rate, msg = self.rate_service.convert_currency(
            original_amount, from_currency, to_currency
        )
        
        if not converted_amount:
            return False, msg or '无法获取汇率', None
        
        fee_rate = self._get_config('CROSS_BORDER_FEE_RATE', Decimal('0.005'))
        min_fee = self._get_config('CROSS_BORDER_MIN_FEE', Decimal('50.00'))
        max_fee = self._get_config('CROSS_BORDER_MAX_FEE', Decimal('500.00'))
        
        fee_amount = original_amount * fee_rate
        if fee_amount < min_fee:
            fee_amount = min_fee
        elif fee_amount > max_fee:
            fee_amount = max_fee
        
        cbt = CrossBorderTransaction(
            cbt_id=CrossBorderTransaction.generate_cbt_id(),
            transaction_id=transaction_id,
            user_id=user_id,
            from_country=from_country,
            to_country=to_country,
            from_currency=from_currency,
            to_currency=to_currency,
            original_amount=original_amount,
            converted_amount=converted_amount,
            exchange_rate=rate,
            fee_amount=fee_amount,
            beneficiary_bank_swift=beneficiary_info.get('bank_swift') if beneficiary_info else None,
            beneficiary_iban=beneficiary_info.get('iban') if beneficiary_info else None,
            intermediary_bank_swift=beneficiary_info.get('intermediary_bank_swift') if beneficiary_info else None,
            purpose_code=purpose_code,
            declaration_details=declaration,
            compliance_check_passed=False,
            status='pending'
        )
        
        db.session.add(cbt)
        db.session.commit()
        
        return True, '跨境转账已创建', cbt
    
    def update_compliance_status(
        self,
        cbt_id: str,
        passed: bool,
        details: str = None
    ) -> Tuple[bool, str]:
        cbt = CrossBorderTransaction.query.filter_by(cbt_id=cbt_id).first()
        
        if not cbt:
            return False, '跨境转账记录不存在'
        
        cbt.compliance_check_passed = passed
        cbt.compliance_check_details = details
        
        if not passed:
            cbt.status = 'failed'
            cbt.failure_reason = '合规检查未通过'
        
        db.session.commit()
        
        return True, '合规状态已更新'
    
    def update_status(
        self,
        cbt_id: str,
        status: str,
        external_ref: str = None,
        failure_reason: str = None
    ) -> Tuple[bool, str]:
        cbt = CrossBorderTransaction.query.filter_by(cbt_id=cbt_id).first()
        
        if not cbt:
            return False, '跨境转账记录不存在'
        
        cbt.status = status
        
        if status == 'processing':
            cbt.processed_at = datetime.utcnow()
        
        if status == 'completed':
            cbt.completed_at = datetime.utcnow()
        
        if external_ref:
            cbt.external_reference = external_ref
        
        if failure_reason:
            cbt.failure_reason = failure_reason
        
        db.session.commit()
        
        return True, '状态已更新'
    
    def get_cross_border_transfers(
        self,
        user_id: int,
        status: str = None,
        limit: int = 50
    ) -> List[Dict[str, Any]]:
        query = CrossBorderTransaction.query.filter(
            CrossBorderTransaction.user_id == user_id
        )
        
        if status:
            query = query.filter(CrossBorderTransaction.status == status)
        
        transfers = query.order_by(
            CrossBorderTransaction.created_at.desc()
        ).limit(limit).all()
        
        return [
            {
                'cbt_id': t.cbt_id,
                'transaction_id': t.transaction_id,
                'from_country': t.from_country,
                'to_country': t.to_country,
                'from_currency': t.from_currency,
                'to_currency': t.to_currency,
                'original_amount': str(t.original_amount),
                'converted_amount': str(t.converted_amount),
                'exchange_rate': str(t.exchange_rate),
                'fee_amount': str(t.fee_amount),
                'compliance_check_passed': t.compliance_check_passed,
                'status': t.status,
                'external_reference': t.external_reference,
                'failure_reason': t.failure_reason,
                'processed_at': t.processed_at.isoformat() if t.processed_at else None,
                'completed_at': t.completed_at.isoformat() if t.completed_at else None,
                'created_at': t.created_at.isoformat()
            }
            for t in transfers
        ]


exchange_rate_service = ExchangeRateService()
currency_conversion_service = CurrencyConversionService()
cross_border_transfer_service = CrossBorderTransferService()
