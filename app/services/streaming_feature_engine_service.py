import json
import hashlib
import logging
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Optional, Any, Tuple, Callable
from dataclasses import dataclass, field, asdict
from enum import Enum
from functools import wraps
from collections import deque, defaultdict
from statistics import mean, median, variance, stdev
import threading
import time

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False

from app.services.config_center_service import (
    DynamicConfigCenter,
    ConfigChangeEvent,
    config_center
)

logger = logging.getLogger(__name__)


class WindowType(Enum):
    TUMBLING = 'tumbling'
    SLIDING = 'sliding'
    SESSION = 'session'


class FeatureStreamType(Enum):
    TRANSACTION = 'transaction'
    AMOUNT = 'amount'
    LOCATION = 'location'
    DEVICE = 'device'
    PAYEE = 'payee'


class BaselineStatus(Enum):
    NORMAL = 'normal'
    DEVIATING = 'deviating'
    ANOMALOUS = 'anomalous'
    CRITICAL = 'critical'


@dataclass
class StreamEvent:
    event_id: str
    event_type: FeatureStreamType
    user_id: int
    timestamp: datetime
    
    data: Dict[str, Any] = field(default_factory=dict)
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    partition_key: str = ''
    offset: int = 0
    
    processed_at: Optional[datetime] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'event_id': self.event_id,
            'event_type': self.event_type.value,
            'user_id': self.user_id,
            'timestamp': self.timestamp.isoformat(),
            'data': self.data,
            'metadata': self.metadata,
            'partition_key': self.partition_key,
            'offset': self.offset,
            'processed_at': self.processed_at.isoformat() if self.processed_at else None
        }


@dataclass
class WindowStatistics:
    count: int = 0
    mean: float = 0.0
    median: float = 0.0
    variance: float = 0.0
    std_dev: float = 0.0
    min_value: float = 0.0
    max_value: float = 0.0
    sum_value: float = 0.0
    
    percentiles: Dict[int, float] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'count': self.count,
            'mean': self.mean,
            'median': self.median,
            'variance': self.variance,
            'std_dev': self.std_dev,
            'min': self.min_value,
            'max': self.max_value,
            'sum': self.sum_value,
            'percentiles': self.percentiles
        }


@dataclass
class SlidingWindow:
    window_id: str
    window_type: WindowType
    duration_seconds: int
    slide_seconds: int
    
    user_id: int
    feature_type: FeatureStreamType
    
    events: List[StreamEvent] = field(default_factory=list)
    event_timestamps: List[datetime] = field(default_factory=list)
    
    statistics: WindowStatistics = field(default_factory=WindowStatistics)
    
    last_updated: datetime = field(default_factory=datetime.utcnow)
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    _lock: threading.RLock = field(default_factory=threading.RLock)
    
    def add_event(self, event: StreamEvent) -> bool:
        with self._lock:
            if event.user_id != self.user_id:
                return False
            
            now = datetime.utcnow()
            cutoff_time = now - timedelta(seconds=self.duration_seconds)
            
            self.events.append(event)
            self.event_timestamps.append(event.timestamp)
            
            self._purge_old_events(cutoff_time)
            
            self._update_statistics()
            self.last_updated = now
            
            return True
    
    def _purge_old_events(self, cutoff_time: datetime):
        while self.event_timestamps and self.event_timestamps[0] < cutoff_time:
            self.events.pop(0)
            self.event_timestamps.pop(0)
    
    def _update_statistics(self):
        if not self.events:
            self.statistics = WindowStatistics()
            return
        
        values = []
        for event in self.events:
            if 'amount' in event.data:
                values.append(float(event.data['amount']))
            elif 'value' in event.data:
                values.append(float(event.data['value']))
            else:
                values.append(1.0)
        
        if not values:
            values = [1.0] * len(self.events)
        
        count = len(values)
        sum_value = sum(values)
        mean_value = sum_value / count if count > 0 else 0.0
        min_value = min(values)
        max_value = max(values)
        
        sorted_values = sorted(values)
        median_value = self._calculate_median(sorted_values)
        
        if count > 1 and HAS_NUMPY:
            var_value = float(np.var(values))
            std_value = float(np.std(values))
        elif count > 1:
            var_value = self._calculate_variance(values, mean_value)
            std_value = var_value ** 0.5
        else:
            var_value = 0.0
            std_value = 0.0
        
        percentiles = {}
        if HAS_NUMPY and count >= 2:
            for p in [25, 50, 75, 90, 95, 99]:
                percentiles[p] = float(np.percentile(values, p))
        
        self.statistics = WindowStatistics(
            count=count,
            mean=mean_value,
            median=median_value,
            variance=var_value,
            std_dev=std_value,
            min_value=min_value,
            max_value=max_value,
            sum_value=sum_value,
            percentiles=percentiles
        )
    
    def _calculate_median(self, sorted_values: List[float]) -> float:
        n = len(sorted_values)
        mid = n // 2
        if n % 2 == 0:
            return (sorted_values[mid - 1] + sorted_values[mid]) / 2
        return sorted_values[mid]
    
    def _calculate_variance(self, values: List[float], mean_val: float) -> float:
        if len(values) < 2:
            return 0.0
        return sum((x - mean_val) ** 2 for x in values) / (len(values) - 1)
    
    def get_current_events(self) -> List[StreamEvent]:
        with self._lock:
            now = datetime.utcnow()
            cutoff_time = now - timedelta(seconds=self.duration_seconds)
            self._purge_old_events(cutoff_time)
            return list(self.events)
    
    def get_count(self) -> int:
        with self._lock:
            return len(self.events)
    
    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                'window_id': self.window_id,
                'window_type': self.window_type.value,
                'duration_seconds': self.duration_seconds,
                'slide_seconds': self.slide_seconds,
                'user_id': self.user_id,
                'feature_type': self.feature_type.value,
                'event_count': len(self.events),
                'statistics': self.statistics.to_dict(),
                'last_updated': self.last_updated.isoformat(),
                'created_at': self.created_at.isoformat()
            }


@dataclass
class LocationCluster:
    cluster_id: str
    latitude: float
    longitude: float
    
    radius_km: float = 5.0
    transaction_count: int = 0
    last_seen: datetime = field(default_factory=datetime.utcnow)
    
    country_code: Optional[str] = None
    region: Optional[str] = None
    city: Optional[str] = None
    
    def distance_to(self, lat: float, lon: float) -> float:
        return self._haversine_distance(self.latitude, self.longitude, lat, lon)
    
    def _haversine_distance(self, lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        R = 6371.0
        
        lat1_rad = np.radians(lat1) if HAS_NUMPY else lat1 * 0.017453292519943295
        lon1_rad = np.radians(lon1) if HAS_NUMPY else lon1 * 0.017453292519943295
        lat2_rad = np.radians(lat2) if HAS_NUMPY else lat2 * 0.017453292519943295
        lon2_rad = np.radians(lon2) if HAS_NUMPY else lon2 * 0.017453292519943295
        
        dlon = lon2_rad - lon1_rad
        dlat = lat2_rad - lat1_rad
        
        a = np.sin(dlat / 2) ** 2 + np.cos(lat1_rad) * np.cos(lat2_rad) * np.sin(dlon / 2) ** 2 if HAS_NUMPY else \
            (np.sin(dlat / 2) if HAS_NUMPY else (lambda x: x - x**3/6)(dlat/2)) ** 2 + \
            (np.cos(lat1_rad) if HAS_NUMPY else 1 - lat1_rad**2/2) * \
            (np.cos(lat2_rad) if HAS_NUMPY else 1 - lat2_rad**2/2) * \
            (np.sin(dlon / 2) if HAS_NUMPY else (lambda x: x - x**3/6)(dlon/2)) ** 2
        
        c = 2 * np.arctan2(np.sqrt(a), np.sqrt(1 - a)) if HAS_NUMPY else 2 * (lambda x: x - x**3/6)(a ** 0.5)
        
        return R * c
    
    def update_with_transaction(self, lat: float, lon: float):
        self.transaction_count += 1
        
        alpha = 1.0 / self.transaction_count
        self.latitude = self.latitude * (1 - alpha) + lat * alpha
        self.longitude = self.longitude * (1 - alpha) + lon * alpha
        
        self.last_seen = datetime.utcnow()
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'cluster_id': self.cluster_id,
            'latitude': self.latitude,
            'longitude': self.longitude,
            'radius_km': self.radius_km,
            'transaction_count': self.transaction_count,
            'last_seen': self.last_seen.isoformat(),
            'country_code': self.country_code,
            'region': self.region,
            'city': self.city
        }


@dataclass
class BaselineDeviationResult:
    user_id: int
    feature_name: str
    window_id: str
    
    current_value: float
    baseline_mean: float
    baseline_std: float
    
    z_score: float
    deviation_percent: float
    
    status: BaselineStatus
    severity: str
    
    detected_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'user_id': self.user_id,
            'feature_name': self.feature_name,
            'window_id': self.window_id,
            'current_value': self.current_value,
            'baseline_mean': self.baseline_mean,
            'baseline_std': self.baseline_std,
            'z_score': self.z_score,
            'deviation_percent': self.deviation_percent,
            'status': self.status.value,
            'severity': self.severity,
            'detected_at': self.detected_at.isoformat()
        }


@dataclass
class RealTimeFeatureSet:
    user_id: int
    
    frequency_1min: WindowStatistics = field(default_factory=WindowStatistics)
    frequency_5min: WindowStatistics = field(default_factory=WindowStatistics)
    frequency_15min: WindowStatistics = field(default_factory=WindowStatistics)
    frequency_1hour: WindowStatistics = field(default_factory=WindowStatistics)
    frequency_24hour: WindowStatistics = field(default_factory=WindowStatistics)
    
    amount_stats_1hour: WindowStatistics = field(default_factory=WindowStatistics)
    amount_stats_24hour: WindowStatistics = field(default_factory=WindowStatistics)
    
    location_clusters: List[LocationCluster] = field(default_factory=list)
    unique_locations_24h: int = 0
    
    device_fingerprints_24h: List[str] = field(default_factory=list)
    new_payees_24h: List[str] = field(default_factory=list)
    
    cross_border_count_24h: int = 0
    
    deviations: List[BaselineDeviationResult] = field(default_factory=list)
    
    computed_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'user_id': self.user_id,
            'frequency': {
                '1min': self.frequency_1min.to_dict(),
                '5min': self.frequency_5min.to_dict(),
                '15min': self.frequency_15min.to_dict(),
                '1hour': self.frequency_1hour.to_dict(),
                '24hour': self.frequency_24hour.to_dict()
            },
            'amount_stats': {
                '1hour': self.amount_stats_1hour.to_dict(),
                '24hour': self.amount_stats_24hour.to_dict()
            },
            'location_clusters': [c.to_dict() for c in self.location_clusters],
            'unique_locations_24h': self.unique_locations_24h,
            'device_fingerprints_count': len(self.device_fingerprints_24h),
            'new_payees_count': len(self.new_payees_24h),
            'cross_border_count_24h': self.cross_border_count_24h,
            'deviations': [d.to_dict() for d in self.deviations],
            'computed_at': self.computed_at.isoformat()
        }


class StreamingFeatureEngine:
    _instance = None
    _lock = threading.RLock()
    
    WINDOW_CONFIGS = {
        '1min': {'duration': 60, 'slide': 10},
        '5min': {'duration': 300, 'slide': 30},
        '15min': {'duration': 900, 'slide': 60},
        '1hour': {'duration': 3600, 'slide': 300},
        '24hour': {'duration': 86400, 'slide': 3600},
    }
    
    BASELINE_ZSCORE_WARNING = 2.0
    BASELINE_ZSCORE_ANOMALY = 3.0
    BASELINE_ZSCORE_CRITICAL = 5.0
    
    def __new__(cls, *args, **kwargs):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance
    
    def __init__(self):
        if self._initialized:
            return
        
        with self._lock:
            if self._initialized:
                return
            
            self._initialized = True
            self.config_center = config_center
            
            self.user_windows: Dict[int, Dict[str, Dict[str, SlidingWindow]]] = defaultdict(
                lambda: defaultdict(dict)
            )
            self.user_location_clusters: Dict[int, List[LocationCluster]] = defaultdict(list)
            self.user_devices: Dict[int, Dict[str, datetime]] = defaultdict(dict)
            self.user_payees: Dict[int, Dict[str, datetime]] = defaultdict(dict)
            
            self._watermark_lag_seconds = 30
            self._max_windows_per_user = 1000
            self._max_clusters_per_user = 50
            
            self._global_lock = threading.RLock()
            
            self._load_config()
            self._initialized_at = datetime.utcnow()
            
            logger.info('StreamingFeatureEngine initialized')
    
    def _load_config(self):
        self.enabled = self.config_center.get('STREAMING_ENGINE_ENABLED', True)
        self.baseline_zscore_warning = self.config_center.get(
            'BASELINE_ZSCORE_WARNING', 
            self.BASELINE_ZSCORE_WARNING
        )
        self.baseline_zscore_anomaly = self.config_center.get(
            'BASELINE_ZSCORE_ANOMALY', 
            self.BASELINE_ZSCORE_ANOMALY
        )
        self.baseline_zscore_critical = self.config_center.get(
            'BASELINE_ZSCORE_CRITICAL', 
            self.BASELINE_ZSCORE_CRITICAL
        )
    
    def _generate_event_id(self) -> str:
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S%f')
        import random
        import string
        suffix = ''.join(random.choices(string.digits, k=6))
        return f'SE{timestamp}{suffix}'
    
    def submit_transaction_event(
        self,
        user_id: int,
        amount: Decimal,
        currency: str = 'CNY',
        latitude: Optional[float] = None,
        longitude: Optional[float] = None,
        device_fingerprint: Optional[str] = None,
        payee_id: Optional[str] = None,
        is_cross_border: bool = False,
        metadata: Optional[Dict[str, Any]] = None
    ) -> StreamEvent:
        event = StreamEvent(
            event_id=self._generate_event_id(),
            event_type=FeatureStreamType.TRANSACTION,
            user_id=user_id,
            timestamp=datetime.utcnow(),
            data={
                'amount': float(amount),
                'currency': currency,
                'latitude': latitude,
                'longitude': longitude,
                'device_fingerprint': device_fingerprint,
                'payee_id': payee_id,
                'is_cross_border': is_cross_border
            },
            metadata=metadata or {},
            partition_key=str(user_id)
        )
        
        self._process_event(event)
        
        return event
    
    def _process_event(self, event: StreamEvent):
        if not self.enabled:
            return
        
        user_id = event.user_id
        
        with self._global_lock:
            self._update_windows(user_id, event)
            
            if event.data.get('latitude') and event.data.get('longitude'):
                self._update_location_clusters(
                    user_id,
                    event.data['latitude'],
                    event.data['longitude'],
                    event.data.get('country_code'),
                    event.data.get('region'),
                    event.data.get('city')
                )
            
            if event.data.get('device_fingerprint'):
                self._update_device_history(
                    user_id,
                    event.data['device_fingerprint'],
                    event.timestamp
                )
            
            if event.data.get('payee_id'):
                self._update_payee_history(
                    user_id,
                    event.data['payee_id'],
                    event.timestamp
                )
            
            event.processed_at = datetime.utcnow()
    
    def _update_windows(self, user_id: int, event: StreamEvent):
        for window_name, config in self.WINDOW_CONFIGS.items():
            window_key = f'{event.event_type.value}_{window_name}'
            
            if window_key not in self.user_windows[user_id]:
                window_id = f'w_{user_id}_{window_key}_{int(time.time())}'
                self.user_windows[user_id][window_key] = SlidingWindow(
                    window_id=window_id,
                    window_type=WindowType.SLIDING,
                    duration_seconds=config['duration'],
                    slide_seconds=config['slide'],
                    user_id=user_id,
                    feature_type=event.event_type
                )
            
            window = self.user_windows[user_id][window_key]
            window.add_event(event)
    
    def _update_location_clusters(
        self,
        user_id: int,
        latitude: float,
        longitude: float,
        country_code: Optional[str] = None,
        region: Optional[str] = None,
        city: Optional[str] = None
    ):
        clusters = self.user_location_clusters[user_id]
        
        CLUSTER_RADIUS_KM = 10.0
        
        best_cluster = None
        best_distance = float('inf')
        
        for cluster in clusters:
            distance = cluster.distance_to(latitude, longitude)
            if distance < CLUSTER_RADIUS_KM and distance < best_distance:
                best_cluster = cluster
                best_distance = distance
        
        if best_cluster:
            best_cluster.update_with_transaction(latitude, longitude)
            if country_code and not best_cluster.country_code:
                best_cluster.country_code = country_code
                best_cluster.region = region
                best_cluster.city = city
        else:
            if len(clusters) < self._max_clusters_per_user:
                cluster_id = f'lc_{user_id}_{len(clusters)}_{int(time.time())}'
                new_cluster = LocationCluster(
                    cluster_id=cluster_id,
                    latitude=latitude,
                    longitude=longitude,
                    radius_km=CLUSTER_RADIUS_KM,
                    transaction_count=1,
                    country_code=country_code,
                    region=region,
                    city=city
                )
                clusters.append(new_cluster)
    
    def _update_device_history(self, user_id: int, device_fingerprint: str, timestamp: datetime):
        self.user_devices[user_id][device_fingerprint] = timestamp
        
        cutoff_time = datetime.utcnow() - timedelta(hours=24)
        to_remove = [fp for fp, ts in self.user_devices[user_id].items() if ts < cutoff_time]
        for fp in to_remove:
            del self.user_devices[user_id][fp]
    
    def _update_payee_history(self, user_id: int, payee_id: str, timestamp: datetime):
        if payee_id not in self.user_payees[user_id]:
            self.user_payees[user_id][payee_id] = timestamp
        
        cutoff_time = datetime.utcnow() - timedelta(hours=24)
        to_remove = [pid for pid, ts in self.user_payees[user_id].items() if ts < cutoff_time]
        for pid in to_remove:
            del self.user_payees[user_id][pid]
    
    def get_user_features(self, user_id: int) -> RealTimeFeatureSet:
        feature_set = RealTimeFeatureSet(user_id=user_id)
        
        with self._global_lock:
            windows = self.user_windows.get(user_id, {})
            
            window_mappings = [
                ('transaction_1min', 'frequency_1min'),
                ('transaction_5min', 'frequency_5min'),
                ('transaction_15min', 'frequency_15min'),
                ('transaction_1hour', 'frequency_1hour'),
                ('transaction_24hour', 'frequency_24hour'),
            ]
            
            for window_key, attr_name in window_mappings:
                if window_key in windows:
                    setattr(feature_set, attr_name, windows[window_key].statistics)
            
            if 'transaction_1hour' in windows:
                feature_set.amount_stats_1hour = windows['transaction_1hour'].statistics
            if 'transaction_24hour' in windows:
                feature_set.amount_stats_24hour = windows['transaction_24hour'].statistics
            
            feature_set.location_clusters = list(self.user_location_clusters.get(user_id, []))
            feature_set.unique_locations_24h = len(feature_set.location_clusters)
            
            feature_set.device_fingerprints_24h = list(self.user_devices.get(user_id, {}).keys())
            feature_set.new_payees_24h = list(self.user_payees.get(user_id, {}).keys())
        
        deviations = self._detect_baseline_deviations(user_id, feature_set)
        feature_set.deviations = deviations
        
        return feature_set
    
    def _detect_baseline_deviations(
        self,
        user_id: int,
        feature_set: RealTimeFeatureSet
    ) -> List[BaselineDeviationResult]:
        deviations = []
        
        if feature_set.frequency_24hour.count > 10 and feature_set.frequency_1hour.count > 0:
            baseline_mean = feature_set.frequency_24hour.mean
            baseline_std = feature_set.frequency_24hour.std_dev
            current_value = feature_set.frequency_1hour.count
            
            if baseline_std > 0:
                z_score = (current_value - baseline_mean * 24) / baseline_std if baseline_mean > 0 else 0
                deviation_percent = ((current_value / 24 - baseline_mean) / baseline_mean * 100) if baseline_mean > 0 else 0
                
                status, severity = self._classify_deviation(z_score)
                
                if status != BaselineStatus.NORMAL:
                    deviations.append(BaselineDeviationResult(
                        user_id=user_id,
                        feature_name='transaction_frequency',
                        window_id='frequency_1hour_vs_24hour',
                        current_value=current_value,
                        baseline_mean=baseline_mean,
                        baseline_std=baseline_std,
                        z_score=z_score,
                        deviation_percent=deviation_percent,
                        status=status,
                        severity=severity
                    ))
        
        if feature_set.amount_stats_24hour.count > 10:
            last_transaction_amount = 0
            if feature_set.frequency_1hour.events:
                last_event = feature_set.frequency_1hour.events[-1]
                last_transaction_amount = last_event.data.get('amount', 0)
            
            if last_transaction_amount > 0:
                baseline_mean = feature_set.amount_stats_24hour.mean
                baseline_std = feature_set.amount_stats_24hour.std_dev
                
                if baseline_std > 0:
                    z_score = (last_transaction_amount - baseline_mean) / baseline_std
                    deviation_percent = ((last_transaction_amount - baseline_mean) / baseline_mean * 100) if baseline_mean > 0 else 0
                    
                    status, severity = self._classify_deviation(abs(z_score))
                    
                    if status != BaselineStatus.NORMAL:
                        deviations.append(BaselineDeviationResult(
                            user_id=user_id,
                            feature_name='transaction_amount',
                            window_id='amount_vs_24hour_baseline',
                            current_value=last_transaction_amount,
                            baseline_mean=baseline_mean,
                            baseline_std=baseline_std,
                            z_score=z_score,
                            deviation_percent=deviation_percent,
                            status=status,
                            severity=severity
                        ))
        
        if len(feature_set.device_fingerprints_24h) > 2:
            deviations.append(BaselineDeviationResult(
                user_id=user_id,
                feature_name='device_diversity',
                window_id='devices_24h',
                current_value=len(feature_set.device_fingerprints_24h),
                baseline_mean=1.0,
                baseline_std=0.5,
                z_score=(len(feature_set.device_fingerprints_24h) - 1.0) / 0.5,
                deviation_percent=(len(feature_set.device_fingerprints_24h) - 1.0) * 100,
                status=BaselineStatus.DEVIATING,
                severity='medium'
            ))
        
        if len(feature_set.new_payees_24h) > 3:
            deviations.append(BaselineDeviationResult(
                user_id=user_id,
                feature_name='new_payees',
                window_id='payees_24h',
                current_value=len(feature_set.new_payees_24h),
                baseline_mean=1.0,
                baseline_std=1.0,
                z_score=(len(feature_set.new_payees_24h) - 1.0) / 1.0,
                deviation_percent=(len(feature_set.new_payees_24h) - 1.0) * 100,
                status=BaselineStatus.DEVIATING,
                severity='low'
            ))
        
        return deviations
    
    def _classify_deviation(self, z_score_abs: float) -> Tuple[BaselineStatus, str]:
        if z_score_abs >= self.baseline_zscore_critical:
            return BaselineStatus.CRITICAL, 'critical'
        elif z_score_abs >= self.baseline_zscore_anomaly:
            return BaselineStatus.ANOMALOUS, 'high'
        elif z_score_abs >= self.baseline_zscore_warning:
            return BaselineStatus.DEVIATING, 'medium'
        return BaselineStatus.NORMAL, 'low'
    
    def calculate_anomaly_score_from_deviations(
        self,
        deviations: List[BaselineDeviationResult]
    ) -> float:
        if not deviations:
            return 0.0
        
        score = 0.0
        
        for dev in deviations:
            if dev.status == BaselineStatus.CRITICAL:
                score += min(abs(dev.z_score) * 10, 40)
            elif dev.status == BaselineStatus.ANOMALOUS:
                score += min(abs(dev.z_score) * 5, 25)
            elif dev.status == BaselineStatus.DEVIATING:
                score += min(abs(dev.z_score) * 2, 15)
        
        return min(score, 100.0)
    
    def get_user_window_status(self, user_id: int) -> Dict[str, Any]:
        with self._global_lock:
            windows = self.user_windows.get(user_id, {})
            clusters = self.user_location_clusters.get(user_id, [])
            devices = self.user_devices.get(user_id, {})
            payees = self.user_payees.get(user_id, {})
            
            return {
                'user_id': user_id,
                'windows': {
                    key: window.to_dict()
                    for key, window in windows.items()
                },
                'location_clusters_count': len(clusters),
                'device_fingerprints_count': len(devices),
                'recent_payees_count': len(payees),
                'queried_at': datetime.utcnow().isoformat()
            }
    
    def get_engine_statistics(self) -> Dict[str, Any]:
        with self._global_lock:
            total_users = len(self.user_windows)
            total_windows = sum(len(w) for w in self.user_windows.values())
            total_clusters = sum(len(c) for c in self.user_location_clusters.values())
            
            return {
                'enabled': self.enabled,
                'total_users_tracked': total_users,
                'total_windows': total_windows,
                'total_location_clusters': total_clusters,
                'window_configs': self.WINDOW_CONFIGS,
                'baseline_thresholds': {
                    'warning_zscore': self.baseline_zscore_warning,
                    'anomaly_zscore': self.baseline_zscore_anomaly,
                    'critical_zscore': self.baseline_zscore_critical
                },
                'initialized_at': self._initialized_at.isoformat(),
                'current_time': datetime.utcnow().isoformat()
            }
    
    def cleanup_stale_windows(self, max_age_hours: int = 48):
        cutoff_time = datetime.utcnow() - timedelta(hours=max_age_hours)
        
        with self._global_lock:
            users_to_remove = []
            
            for user_id, windows in self.user_windows.items():
                windows_to_remove = []
                
                for window_key, window in windows.items():
                    if window.last_updated < cutoff_time:
                        windows_to_remove.append(window_key)
                
                for key in windows_to_remove:
                    del windows[key]
                
                if not windows:
                    users_to_remove.append(user_id)
            
            for user_id in users_to_remove:
                del self.user_windows[user_id]
                if user_id in self.user_location_clusters:
                    del self.user_location_clusters[user_id]
                if user_id in self.user_devices:
                    del self.user_devices[user_id]
                if user_id in self.user_payees:
                    del self.user_payees[user_id]
            
            logger.info(f'Cleaned up {len(users_to_remove)} stale user windows')


streaming_feature_engine = StreamingFeatureEngine()


def submit_stream_event(
    user_id: int,
    amount: Decimal,
    **kwargs
) -> StreamEvent:
    return streaming_feature_engine.submit_transaction_event(
        user_id=user_id,
        amount=amount,
        **kwargs
    )


def get_realtime_features(user_id: int) -> RealTimeFeatureSet:
    return streaming_feature_engine.get_user_features(user_id)


def calculate_deviation_score(user_id: int) -> float:
    features = streaming_feature_engine.get_user_features(user_id)
    return streaming_feature_engine.calculate_anomaly_score_from_deviations(features.deviations)
