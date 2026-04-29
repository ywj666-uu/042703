import json
import logging
import math
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Optional, Any, Tuple, Set
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False

try:
    import pytz
    HAS_PYTZ = True
except ImportError:
    HAS_PYTZ = False

from app.services.st_gnn_service import (
    GeoLocation,
    GeoLocationType,
    UserGeoProfile,
    AnomalySeverity,
    STGNNAnomalyResult
)
from app.services.config_center_service import (
    DynamicConfigCenter,
    ConfigChangeEvent,
    config_center
)

logger = logging.getLogger(__name__)


class GeoFenceType(Enum):
    ADMINISTRATIVE = 'administrative'
    TRAFFIC_CORRIDOR = 'traffic_corridor'
    BORDER_PORT = 'border_port'
    RISK_ZONE = 'risk_zone'
    SAFE_ZONE = 'safe_zone'
    USER_FENCE = 'user_fence'


class GeoFenceStatus(Enum):
    INSIDE = 'inside'
    OUTSIDE = 'outside'
    BORDER = 'border'
    ENTERING = 'entering'
    EXITING = 'exiting'


@dataclass
class GeoFencePolygon:
    fence_id: str
    name: str
    fence_type: GeoFenceType
    
    vertices: List[Tuple[float, float]] = field(default_factory=list)
    center_lat: float = 0.0
    center_lon: float = 0.0
    radius_km: float = 0.0
    
    country_code: str = 'CN'
    region: str = ''
    city: str = ''
    
    risk_level: float = 0.0
    is_enabled: bool = True
    
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'fence_id': self.fence_id,
            'name': self.name,
            'fence_type': self.fence_type.value,
            'vertices_count': len(self.vertices),
            'center_lat': self.center_lat,
            'center_lon': self.center_lon,
            'radius_km': self.radius_km,
            'country_code': self.country_code,
            'region': self.region,
            'city': self.city,
            'risk_level': self.risk_level,
            'is_enabled': self.is_enabled,
            'metadata': self.metadata,
            'created_at': self.created_at.isoformat(),
            'updated_at': self.updated_at.isoformat()
        }


@dataclass
class GeoFenceCheckResult:
    fence_id: str
    fence_name: str
    fence_type: GeoFenceType
    
    status: GeoFenceStatus
    distance_to_boundary_km: float
    
    is_inside: bool
    is_risk_zone: bool
    risk_level: float
    
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'fence_id': self.fence_id,
            'fence_name': self.fence_name,
            'fence_type': self.fence_type.value,
            'status': self.status.value,
            'distance_to_boundary_km': self.distance_to_boundary_km,
            'is_inside': self.is_inside,
            'is_risk_zone': self.is_risk_zone,
            'risk_level': self.risk_level,
            'metadata': self.metadata
        }


@dataclass
class UserGeoFenceProfile:
    user_id: int
    
    active_fences: List[str] = field(default_factory=list)
    historical_fences: List[Dict[str, Any]] = field(default_factory=list)
    
    usual_geofences: List[str] = field(default_factory=list)
    unusual_geofence_count: int = 0
    
    last_fence_transition: Optional[Dict[str, Any]] = None
    
    def add_fence_visit(
        self,
        fence_id: str,
        fence_name: str,
        timestamp: datetime = None
    ):
        if not timestamp:
            timestamp = datetime.utcnow()
        
        if fence_id not in self.active_fences:
            self.active_fences.append(fence_id)
        
        historical_record = {
            'fence_id': fence_id,
            'fence_name': fence_name,
            'timestamp': timestamp.isoformat()
        }
        self.historical_fences.append(historical_record)
        
        max_history = 100
        if len(self.historical_fences) > max_history:
            self.historical_fences = self.historical_fences[-max_history:]


@dataclass
class LocationState:
    latitude: float
    longitude: float
    timestamp: datetime
    
    velocity_lat: float = 0.0
    velocity_lon: float = 0.0
    
    uncertainty: float = 0.0
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'latitude': self.latitude,
            'longitude': self.longitude,
            'timestamp': self.timestamp.isoformat(),
            'velocity_lat': self.velocity_lat,
            'velocity_lon': self.velocity_lon,
            'uncertainty': self.uncertainty
        }


@dataclass
class TrajectoryPrediction:
    predicted_latitude: float
    predicted_longitude: float
    predicted_timestamp: datetime
    
    confidence: float
    prediction_horizon_seconds: float
    
    velocity_estimate: Tuple[float, float]
    position_covariance: Optional[List[List[float]]] = None
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'predicted_latitude': self.predicted_latitude,
            'predicted_longitude': self.predicted_longitude,
            'predicted_timestamp': self.predicted_timestamp.isoformat(),
            'confidence': self.confidence,
            'prediction_horizon_seconds': self.prediction_horizon_seconds,
            'velocity_estimate': self.velocity_estimate,
            'position_covariance': self.position_covariance
        }


@dataclass
class TrajectoryAnomalyResult:
    anomaly_id: str
    user_id: int
    
    anomaly_score: float
    anomaly_type: str
    
    predicted_location: TrajectoryPrediction
    actual_location: LocationState
    
    deviation_distance_km: float
    deviation_z_score: float
    
    severity: AnomalySeverity
    
    analysis_details: Dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'anomaly_id': self.anomaly_id,
            'user_id': self.user_id,
            'anomaly_score': self.anomaly_score,
            'anomaly_type': self.anomaly_type,
            'predicted_location': self.predicted_location.to_dict(),
            'actual_location': self.actual_location.to_dict(),
            'deviation_distance_km': self.deviation_distance_km,
            'deviation_z_score': self.deviation_z_score,
            'severity': self.severity.value,
            'analysis_details': self.analysis_details,
            'created_at': self.created_at.isoformat()
        }


class KalmanFilter1D:
    def __init__(
        self,
        process_variance: float = 1e-5,
        measurement_variance: float = 1e-3,
        initial_estimate: float = 0.0,
        initial_error: float = 1.0
    ):
        self.process_variance = process_variance
        self.measurement_variance = measurement_variance
        
        self.x = initial_estimate
        self.P = initial_error
        self.K = 0.0
    
    def update(self, measurement: float) -> float:
        self.K = self.P / (self.P + self.measurement_variance)
        
        self.x = self.x + self.K * (measurement - self.x)
        
        self.P = (1 - self.K) * self.P
        
        return self.x
    
    def predict(self, dt: float = 1.0) -> float:
        self.P = self.P + self.process_variance * dt
        
        return self.x
    
    def get_state(self) -> Tuple[float, float]:
        return self.x, self.P


class KalmanFilter2D:
    def __init__(
        self,
        process_variance: float = 1e-5,
        measurement_variance: float = 1e-3,
        initial_position: Tuple[float, float] = (0.0, 0.0)
    ):
        self.lat_filter = KalmanFilter1D(
            process_variance=process_variance,
            measurement_variance=measurement_variance,
            initial_estimate=initial_position[0]
        )
        self.lon_filter = KalmanFilter1D(
            process_variance=process_variance,
            measurement_variance=measurement_variance,
            initial_estimate=initial_position[1]
        )
        
        self.last_timestamp: Optional[datetime] = None
        self.velocity_lat: float = 0.0
        self.velocity_lon: float = 0.0
        
        self.velocity_lat_filter = KalmanFilter1D(
            process_variance=1e-6,
            measurement_variance=1e-4,
            initial_estimate=0.0
        )
        self.velocity_lon_filter = KalmanFilter1D(
            process_variance=1e-6,
            measurement_variance=1e-4,
            initial_estimate=0.0
        )
    
    def update(
        self,
        latitude: float,
        longitude: float,
        timestamp: datetime
    ) -> Tuple[float, float]:
        if self.last_timestamp is not None:
            time_diff_seconds = (timestamp - self.last_timestamp).total_seconds()
            
            if time_diff_seconds > 0:
                prev_lat, _ = self.lat_filter.get_state()
                prev_lon, _ = self.lon_filter.get_state()
                
                raw_velocity_lat = (latitude - prev_lat) / time_diff_seconds
                raw_velocity_lon = (longitude - prev_lon) / time_diff_seconds
                
                self.velocity_lat = self.velocity_lat_filter.update(raw_velocity_lat)
                self.velocity_lon = self.velocity_lon_filter.update(raw_velocity_lon)
        
        filtered_lat = self.lat_filter.update(latitude)
        filtered_lon = self.lon_filter.update(longitude)
        
        self.last_timestamp = timestamp
        
        return filtered_lat, filtered_lon
    
    def predict(
        self,
        prediction_horizon_seconds: float,
        timestamp: Optional[datetime] = None
    ) -> Tuple[float, float]:
        if timestamp is None:
            timestamp = datetime.utcnow()
        
        if self.last_timestamp is None:
            return self.lat_filter.x, self.lon_filter.x
        
        time_diff_seconds = (timestamp - self.last_timestamp).total_seconds()
        total_horizon = time_diff_seconds + prediction_horizon_seconds
        
        predicted_lat = self.lat_filter.predict(total_horizon) + self.velocity_lat * prediction_horizon_seconds
        predicted_lon = self.lon_filter.predict(total_horizon) + self.velocity_lon * prediction_horizon_seconds
        
        return predicted_lat, predicted_lon
    
    def get_velocity(self) -> Tuple[float, float]:
        return self.velocity_lat, self.velocity_lon
    
    def get_uncertainty(self) -> Tuple[float, float]:
        _, lat_error = self.lat_filter.get_state()
        _, lon_error = self.lon_filter.get_state()
        return lat_error, lon_error


class TimeZoneNormalizer:
    UTC = pytz.UTC if HAS_PYTZ else None
    
    TIMEZONE_OFFSETS = {
        'Asia/Shanghai': 8,
        'Asia/Harbin': 8,
        'Asia/Urumqi': 6,
        'Asia/Kashgar': 6,
        'Europe/Moscow': 3,
        'Europe/London': 0,
        'America/New_York': -5,
        'America/Los_Angeles': -8,
        'Asia/Tokyo': 9,
        'Asia/Seoul': 9,
        'Asia/Singapore': 8,
        'Asia/Hong_Kong': 8,
        'Australia/Sydney': 11,
        'Europe/Berlin': 1,
        'Europe/Paris': 1,
    }
    
    COUNTRY_TIMEZONES = {
        'CN': 'Asia/Shanghai',
        'RU': 'Europe/Moscow',
        'US': 'America/New_York',
        'JP': 'Asia/Tokyo',
        'KR': 'Asia/Seoul',
        'SG': 'Asia/Singapore',
        'HK': 'Asia/Hong_Kong',
        'AU': 'Australia/Sydney',
        'DE': 'Europe/Berlin',
        'FR': 'Europe/Paris',
        'GB': 'Europe/London',
    }
    
    @classmethod
    def get_timezone_from_country(cls, country_code: str) -> Optional[str]:
        return cls.COUNTRY_TIMEZONES.get(country_code.upper())
    
    @classmethod
    def get_utc_offset(cls, timezone_name: str) -> Optional[int]:
        return cls.TIMEZONE_OFFSETS.get(timezone_name)
    
    @classmethod
    def normalize_to_utc(
        cls,
        local_datetime: datetime,
        timezone_name: str
    ) -> Optional[datetime]:
        if HAS_PYTZ:
            try:
                tz = pytz.timezone(timezone_name)
                
                if local_datetime.tzinfo is None:
                    local_datetime = tz.localize(local_datetime)
                
                return local_datetime.astimezone(pytz.UTC)
            except Exception as e:
                logger.warning(f'Timezone conversion failed: {e}')
        
        offset_hours = cls.get_utc_offset(timezone_name)
        if offset_hours is not None:
            return local_datetime - timedelta(hours=offset_hours)
        
        return local_datetime
    
    @classmethod
    def normalize_to_user_timezone(
        cls,
        utc_datetime: datetime,
        user_timezone: str = 'Asia/Shanghai'
    ) -> Optional[datetime]:
        if HAS_PYTZ:
            try:
                tz = pytz.timezone(user_timezone)
                
                if utc_datetime.tzinfo is None:
                    utc_datetime = pytz.UTC.localize(utc_datetime)
                
                return utc_datetime.astimezone(tz)
            except Exception as e:
                logger.warning(f'Timezone conversion failed: {e}')
        
        offset_hours = cls.get_utc_offset(user_timezone)
        if offset_hours is not None:
            return utc_datetime + timedelta(hours=offset_hours)
        
        return utc_datetime
    
    @classmethod
    def get_timezone_from_location(
        cls,
        latitude: float,
        longitude: float,
        country_code: str = None
    ) -> str:
        if country_code:
            tz = cls.get_timezone_from_country(country_code)
            if tz:
                return tz
        
        if longitude > 120 and latitude > 20:
            return 'Asia/Shanghai'
        elif longitude > 70 and longitude < 90 and latitude > 30:
            return 'Asia/Urumqi'
        elif longitude > 20 and longitude < 60 and latitude > 40:
            return 'Europe/Moscow'
        elif longitude < -60 and latitude > 20:
            return 'America/New_York'
        elif longitude < -110 and latitude > 30:
            return 'America/Los_Angeles'
        elif longitude > 130 and latitude > 30:
            return 'Asia/Tokyo'
        
        return 'Asia/Shanghai'
    
    @classmethod
    def calculate_timezone_based_features(
        cls,
        transaction_time_utc: datetime,
        user_home_timezone: str,
        transaction_timezone: str = None,
        transaction_country: str = None
    ) -> Dict[str, Any]:
        features = {}
        
        user_local_time = cls.normalize_to_user_timezone(
            transaction_time_utc,
            user_home_timezone
        )
        
        features['user_local_hour'] = user_local_time.hour if user_local_time else transaction_time_utc.hour
        features['user_local_day_of_week'] = user_local_time.weekday() if user_local_time else transaction_time_utc.weekday()
        features['is_unusual_hour'] = features['user_local_hour'] < 6 or features['user_local_hour'] >= 23
        features['is_weekend'] = features['user_local_day_of_week'] >= 5
        
        if transaction_timezone is None and transaction_country:
            transaction_timezone = cls.get_timezone_from_country(transaction_country)
        
        if transaction_timezone:
            user_offset = cls.get_utc_offset(user_home_timezone) or 0
            transaction_offset = cls.get_utc_offset(transaction_timezone) or 0
            
            time_diff_hours = transaction_offset - user_offset
            
            features['timezone_offset_diff_hours'] = time_diff_hours
            features['timezone_change_detected'] = abs(time_diff_hours) >= 1
            features['timezone_crossing_hours'] = abs(time_diff_hours)
            
            if abs(time_diff_hours) >= 6:
                features['is_significant_timezone_change'] = True
                features['timezone_risk_score'] = min(abs(time_diff_hours) * 5, 50)
            else:
                features['is_significant_timezone_change'] = False
                features['timezone_risk_score'] = 0
        else:
            features['timezone_offset_diff_hours'] = 0
            features['timezone_change_detected'] = False
            features['timezone_crossing_hours'] = 0
            features['is_significant_timezone_change'] = False
            features['timezone_risk_score'] = 0
        
        return features


class GeoFencingEngine:
    def __init__(self):
        self.fences: Dict[str, GeoFencePolygon] = {}
        self._initialize_default_fences()
        
        logger.info('GeoFencingEngine initialized')
    
    def _initialize_default_fences(self):
        changchun_fence = GeoFencePolygon(
            fence_id='GEO_FENCE_CHANGCHUN_001',
            name='长春主城区',
            fence_type=GeoFenceType.ADMINISTRATIVE,
            vertices=[
                (43.95, 125.20),
                (43.95, 125.45),
                (43.75, 125.45),
                (43.75, 125.20),
                (43.95, 125.20)
            ],
            center_lat=43.85,
            center_lon=125.32,
            radius_km=15.0,
            country_code='CN',
            region='Jilin',
            city='Changchun',
            risk_level=5.0,
            is_enabled=True
        )
        self.fences[changchun_fence.fence_id] = changchun_fence
        
        jilin_province = GeoFencePolygon(
            fence_id='GEO_FENCE_JILIN_001',
            name='吉林省',
            fence_type=GeoFenceType.ADMINISTRATIVE,
            vertices=[
                (46.30, 121.80),
                (46.30, 131.30),
                (40.50, 131.30),
                (40.50, 121.80),
                (46.30, 121.80)
            ],
            center_lat=43.50,
            center_lon=126.50,
            radius_km=300.0,
            country_code='CN',
            region='Jilin',
            risk_level=10.0,
            is_enabled=True
        )
        self.fences[jilin_province.fence_id] = jilin_province
        
        changchun_economic_zone = GeoFencePolygon(
            fence_id='GEO_FENCE_CCZ_001',
            name='长春经济技术开发区',
            fence_type=GeoFenceType.SAFE_ZONE,
            vertices=[
                (43.89, 125.35),
                (43.89, 125.48),
                (43.79, 125.48),
                (43.79, 125.35),
                (43.89, 125.35)
            ],
            center_lat=43.84,
            center_lon=125.42,
            radius_km=10.0,
            country_code='CN',
            region='Jilin',
            city='Changchun',
            risk_level=2.0,
            is_enabled=True,
            metadata={'zone_type': 'economic_development', 'safety_rating': 'high'}
        )
        self.fences[changchun_economic_zone.fence_id] = changchun_economic_zone
        
        changchun_airport = GeoFencePolygon(
            fence_id='GEO_FENCE_CGQ_001',
            name='长春龙嘉国际机场',
            fence_type=GeoFenceType.TRAFFIC_CORRIDOR,
            vertices=[
                (44.02, 125.68),
                (44.02, 125.74),
                (43.96, 125.74),
                (43.96, 125.68),
                (44.02, 125.68)
            ],
            center_lat=43.99,
            center_lon=125.71,
            radius_km=5.0,
            country_code='CN',
            region='Jilin',
            city='Changchun',
            risk_level=15.0,
            is_enabled=True,
            metadata={'traffic_type': 'airport', 'iata_code': 'CGQ'}
        )
        self.fences[changchun_airport.fence_id] = changchun_airport
        
        changchun_station = GeoFencePolygon(
            fence_id='GEO_FENCE_CCT_001',
            name='长春站',
            fence_type=GeoFenceType.TRAFFIC_CORRIDOR,
            vertices=[
                (43.91, 125.30),
                (43.91, 125.34),
                (43.89, 125.34),
                (43.89, 125.30),
                (43.91, 125.30)
            ],
            center_lat=43.90,
            center_lon=125.32,
            radius_km=2.0,
            country_code='CN',
            region='Jilin',
            city='Changchun',
            risk_level=12.0,
            is_enabled=True,
            metadata={'traffic_type': 'railway_station', 'high_speed': True}
        )
        self.fences[changchun_station.fence_id] = changchun_station
        
        hunchun_border = GeoFencePolygon(
            fence_id='GEO_FENCE_HUNCHUN_001',
            name='珲春边境口岸（长珲欧起点）',
            fence_type=GeoFenceType.BORDER_PORT,
            vertices=[
                (42.95, 130.50),
                (42.95, 130.65),
                (42.80, 130.65),
                (42.80, 130.50),
                (42.95, 130.50)
            ],
            center_lat=42.88,
            center_lon=130.58,
            radius_km=10.0,
            country_code='CN',
            region='Jilin',
            city='Hunchun',
            risk_level=25.0,
            is_enabled=True,
            metadata={
                'border_type': 'international',
                'connected_countries': ['RU', 'KP'],
                'railway_corridor': 'Changchun-Hunchun-Europe',
                'is_high_risk_border': True
            }
        )
        self.fences[hunchun_border.fence_id] = hunchun_border
        
        suifenhe_border = GeoFencePolygon(
            fence_id='GEO_FENCE_SUIFENHE_001',
            name='绥芬河边境口岸',
            fence_type=GeoFenceType.BORDER_PORT,
            vertices=[
                (44.40, 131.10),
                (44.40, 131.20),
                (44.30, 131.20),
                (44.30, 131.10),
                (44.40, 131.10)
            ],
            center_lat=44.35,
            center_lon=131.15,
            radius_km=8.0,
            country_code='CN',
            region='Heilongjiang',
            city='Suifenhe',
            risk_level=25.0,
            is_enabled=True,
            metadata={
                'border_type': 'international',
                'connected_countries': ['RU'],
                'is_high_risk_border': True
            }
        )
        self.fences[suifenhe_border.fence_id] = suifenhe_border
        
        moscow_center = GeoFencePolygon(
            fence_id='GEO_FENCE_MOSCOW_001',
            name='莫斯科中心区域',
            fence_type=GeoFenceType.ADMINISTRATIVE,
            vertices=[
                (55.80, 37.50),
                (55.80, 37.80),
                (55.60, 37.80),
                (55.60, 37.50),
                (55.80, 37.50)
            ],
            center_lat=55.75,
            center_lon=37.62,
            radius_km=15.0,
            country_code='RU',
            region='Moscow',
            city='Moscow',
            risk_level=20.0,
            is_enabled=True
        )
        self.fences[moscow_center.fence_id] = moscow_center
        
        high_risk_zones = [
            ('GEO_FENCE_HIGH_RISK_001', '高风险区域A', 35.0, 69.0),
            ('GEO_FENCE_HIGH_RISK_002', '高风险区域B', 33.0, 44.0),
            ('GEO_FENCE_HIGH_RISK_003', '高风险区域C', 35.0, 38.5),
        ]
        
        for fence_id, name, lat, lon in high_risk_zones:
            fence = GeoFencePolygon(
                fence_id=fence_id,
                name=name,
                fence_type=GeoFenceType.RISK_ZONE,
                vertices=[
                    (lat + 0.5, lon - 0.5),
                    (lat + 0.5, lon + 0.5),
                    (lat - 0.5, lon + 0.5),
                    (lat - 0.5, lon - 0.5),
                    (lat + 0.5, lon - 0.5)
                ],
                center_lat=lat,
                center_lon=lon,
                radius_km=50.0,
                risk_level=80.0,
                is_enabled=True,
                metadata={'risk_category': 'sanctioned', 'monitoring_level': 'critical'}
            )
            self.fences[fence_id] = fence
        
        logger.info(f'Initialized {len(self.fences)} default geofences')
    
    def add_fence(self, fence: GeoFencePolygon) -> str:
        self.fences[fence.fence_id] = fence
        logger.info(f'Added geofence: {fence.fence_id} - {fence.name}')
        return fence.fence_id
    
    def remove_fence(self, fence_id: str) -> bool:
        if fence_id in self.fences:
            del self.fences[fence_id]
            logger.info(f'Removed geofence: {fence_id}')
            return True
        return False
    
    def point_in_polygon(
        self,
        latitude: float,
        longitude: float,
        vertices: List[Tuple[float, float]]
    ) -> bool:
        n = len(vertices)
        if n < 3:
            return False
        
        inside = False
        j = n - 1
        
        for i in range(n):
            xi, yi = vertices[i]
            xj, yj = vertices[j]
            
            if ((yi > latitude) != (yj > latitude)) and \
               (longitude < (xj - xi) * (latitude - yi) / (yj - yi) + xi):
                inside = not inside
            
            j = i
        
        return inside
    
    def calculate_distance_to_centroid(
        self,
        latitude: float,
        longitude: float,
        fence: GeoFencePolygon
    ) -> float:
        return self._haversine_distance(
            latitude, longitude,
            fence.center_lat, fence.center_lon
        )
    
    @staticmethod
    def _haversine_distance(
        lat1: float, lon1: float,
        lat2: float, lon2: float
    ) -> float:
        R = 6371.0
        
        lat1_rad = math.radians(lat1)
        lon1_rad = math.radians(lon1)
        lat2_rad = math.radians(lat2)
        lon2_rad = math.radians(lon2)
        
        dlon = lon2_rad - lon1_rad
        dlat = lat2_rad - lat1_rad
        
        a = math.sin(dlat / 2)**2 + math.cos(lat1_rad) * math.cos(lat2_rad) * math.sin(dlon / 2)**2
        c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
        
        return R * c
    
    def check_point(
        self,
        latitude: float,
        longitude: float,
        fence_id: str = None
    ) -> List[GeoFenceCheckResult]:
        results = []
        
        fences_to_check = [self.fences[fence_id]] if fence_id and fence_id in self.fences else self.fences.values()
        
        for fence in fences_to_check:
            if not fence.is_enabled:
                continue
            
            is_inside = False
            
            if fence.vertices:
                is_inside = self.point_in_polygon(latitude, longitude, fence.vertices)
            
            if not is_inside and fence.radius_km > 0:
                distance = self.calculate_distance_to_centroid(latitude, longitude, fence)
                is_inside = distance <= fence.radius_km
            
            distance_to_boundary = 0.0
            if fence.radius_km > 0:
                distance_to_centroid = self.calculate_distance_to_centroid(latitude, longitude, fence)
                distance_to_boundary = abs(distance_to_centroid - fence.radius_km)
            
            if is_inside:
                status = GeoFenceStatus.INSIDE
            elif distance_to_boundary < 5.0:
                status = GeoFenceStatus.BORDER
            else:
                status = GeoFenceStatus.OUTSIDE
            
            is_risk_zone = fence.fence_type in [GeoFenceType.RISK_ZONE, GeoFenceType.BORDER_PORT]
            
            result = GeoFenceCheckResult(
                fence_id=fence.fence_id,
                fence_name=fence.name,
                fence_type=fence.fence_type,
                status=status,
                distance_to_boundary_km=distance_to_boundary,
                is_inside=is_inside,
                is_risk_zone=is_risk_zone,
                risk_level=fence.risk_level,
                metadata={
                    'country_code': fence.country_code,
                    'region': fence.region,
                    'city': fence.city,
                    'center_lat': fence.center_lat,
                    'center_lon': fence.center_lon
                }
            )
            
            results.append(result)
        
        return results
    
    def detect_fence_jump(
        self,
        user_id: int,
        current_latitude: float,
        current_longitude: float,
        current_timestamp: datetime,
        user_geo_profile: UserGeoFenceProfile = None
    ) -> Dict[str, Any]:
        jump_detected = False
        jump_details = {}
        
        current_results = self.check_point(current_latitude, current_longitude)
        
        inside_fences = [r for r in current_results if r.is_inside]
        risk_fences = [r for r in current_results if r.is_risk_zone]
        
        if user_geo_profile and user_geo_profile.active_fences:
            previous_inside = set(user_geo_profile.active_fences)
            current_inside = set(r.fence_id for r in inside_fences)
            
            exited_fences = previous_inside - current_inside
            entered_fences = current_inside - previous_inside
            
            if exited_fences or entered_fences:
                jump_detected = True
                jump_details = {
                    'exited_fences': list(exited_fences),
                    'entered_fences': list(entered_fences),
                    'transition_time': current_timestamp.isoformat()
                }
                
                exited_risk = [f for f in exited_fences if any(r.fence_id == f and r.is_risk_zone for r in current_results)]
                entered_risk = [f for f in entered_fences if any(r.fence_id == f and r.is_risk_zone for r in current_results)]
                
                if exited_risk or entered_risk:
                    jump_details['risk_zone_transition'] = True
                    jump_details['exited_risk_zones'] = exited_risk
                    jump_details['entered_risk_zones'] = entered_risk
        
        return {
            'jump_detected': jump_detected,
            'inside_fences': [r.to_dict() for r in inside_fences],
            'risk_fences': [r.to_dict() for r in risk_fences],
            'jump_details': jump_details,
            'all_checks': [r.to_dict() for r in current_results]
        }
    
    def get_fences_by_type(self, fence_type: GeoFenceType) -> List[GeoFencePolygon]:
        return [f for f in self.fences.values() if f.fence_type == fence_type]
    
    def get_fence_stats(self) -> Dict[str, Any]:
        stats = {
            'total_fences': len(self.fences),
            'by_type': {},
            'enabled_count': 0,
            'risk_zones_count': 0
        }
        
        for fence in self.fences.values():
            fence_type = fence.fence_type.value
            if fence_type not in stats['by_type']:
                stats['by_type'][fence_type] = 0
            stats['by_type'][fence_type] += 1
            
            if fence.is_enabled:
                stats['enabled_count'] += 1
            
            if fence.fence_type in [GeoFenceType.RISK_ZONE, GeoFenceType.BORDER_PORT]:
                stats['risk_zones_count'] += 1
        
        return stats


class TrajectoryPredictionEngine:
    def __init__(self):
        self.user_filters: Dict[int, KalmanFilter2D] = {}
        self.user_trajectory_history: Dict[int, List[LocationState]] = {}
        self.user_predictions: Dict[int, List[TrajectoryPrediction]] = {}
        
        self.max_history_points = 50
        self.max_predictions = 20
        
        self.process_variance = 1e-5
        self.measurement_variance = 1e-3
        
        logger.info('TrajectoryPredictionEngine initialized')
    
    def update_trajectory(
        self,
        user_id: int,
        latitude: float,
        longitude: float,
        timestamp: datetime
    ) -> LocationState:
        if user_id not in self.user_filters:
            self.user_filters[user_id] = KalmanFilter2D(
                process_variance=self.process_variance,
                measurement_variance=self.measurement_variance,
                initial_position=(latitude, longitude)
            )
        
        if user_id not in self.user_trajectory_history:
            self.user_trajectory_history[user_id] = []
        
        kf = self.user_filters[user_id]
        filtered_lat, filtered_lon = kf.update(latitude, longitude, timestamp)
        
        velocity_lat, velocity_lon = kf.get_velocity()
        lat_uncertainty, lon_uncertainty = kf.get_uncertainty()
        uncertainty = (lat_uncertainty + lon_uncertainty) / 2
        
        state = LocationState(
            latitude=filtered_lat,
            longitude=filtered_lon,
            timestamp=timestamp,
            velocity_lat=velocity_lat,
            velocity_lon=velocity_lon,
            uncertainty=uncertainty
        )
        
        self.user_trajectory_history[user_id].append(state)
        
        if len(self.user_trajectory_history[user_id]) > self.max_history_points:
            self.user_trajectory_history[user_id] = self.user_trajectory_history[user_id][-self.max_history_points:]
        
        return state
    
    def predict_trajectory(
        self,
        user_id: int,
        prediction_horizon_seconds: float = 3600.0,
        current_time: datetime = None
    ) -> Optional[TrajectoryPrediction]:
        if user_id not in self.user_filters:
            return None
        
        if current_time is None:
            current_time = datetime.utcnow()
        
        kf = self.user_filters[user_id]
        
        predicted_lat, predicted_lon = kf.predict(prediction_horizon_seconds, current_time)
        
        velocity_estimate = kf.get_velocity()
        
        predicted_timestamp = current_time + timedelta(seconds=prediction_horizon_seconds)
        
        history = self.user_trajectory_history.get(user_id, [])
        if len(history) < 3:
            confidence = 0.5
        elif len(history) < 10:
            confidence = 0.7
        else:
            recent_velocities = [(s.velocity_lat, s.velocity_lon) for s in history[-10:]]
            if HAS_NUMPY and len(recent_velocities) > 1:
                velocities_array = np.array(recent_velocities)
                velocity_std = np.std(velocities_array, axis=0)
                velocity_consistency = 1.0 / (1.0 + np.sum(velocity_std) * 1000)
                confidence = min(0.95, 0.7 + velocity_consistency * 0.3)
            else:
                confidence = 0.8
        
        prediction = TrajectoryPrediction(
            predicted_latitude=predicted_lat,
            predicted_longitude=predicted_lon,
            predicted_timestamp=predicted_timestamp,
            confidence=confidence,
            prediction_horizon_seconds=prediction_horizon_seconds,
            velocity_estimate=velocity_estimate
        )
        
        if user_id not in self.user_predictions:
            self.user_predictions[user_id] = []
        self.user_predictions[user_id].append(prediction)
        
        if len(self.user_predictions[user_id]) > self.max_predictions:
            self.user_predictions[user_id] = self.user_predictions[user_id][-self.max_predictions:]
        
        return prediction
    
    def detect_trajectory_anomaly(
        self,
        user_id: int,
        actual_latitude: float,
        actual_longitude: float,
        actual_timestamp: datetime,
        confidence_threshold: float = 0.7
    ) -> Optional[TrajectoryAnomalyResult]:
        if user_id not in self.user_predictions or not self.user_predictions[user_id]:
            return None
        
        predictions = self.user_predictions[user_id]
        
        relevant_predictions = [
            p for p in predictions
            if p.confidence >= confidence_threshold and
               abs((p.predicted_timestamp - actual_timestamp).total_seconds()) < p.prediction_horizon_seconds * 0.5
        ]
        
        if not relevant_predictions:
            return None
        
        closest_prediction = min(
            relevant_predictions,
            key=lambda p: abs((p.predicted_timestamp - actual_timestamp).total_seconds())
        )
        
        deviation_distance_km = GeoFencingEngine._haversine_distance(
            closest_prediction.predicted_latitude,
            closest_prediction.predicted_longitude,
            actual_latitude,
            actual_longitude
        )
        
        history = self.user_trajectory_history.get(user_id, [])
        if len(history) >= 5:
            recent_locations = history[-10:]
            distances = []
            for i in range(1, len(recent_locations)):
                dist = GeoFencingEngine._haversine_distance(
                    recent_locations[i-1].latitude,
                    recent_locations[i-1].longitude,
                    recent_locations[i].latitude,
                    recent_locations[i].longitude
                )
                distances.append(dist)
            
            if HAS_NUMPY and len(distances) >= 3:
                distances_array = np.array(distances)
                mean_distance = np.mean(distances_array)
                std_distance = np.std(distances_array)
                
                if std_distance > 0:
                    deviation_z_score = (deviation_distance_km - mean_distance) / std_distance
                else:
                    deviation_z_score = deviation_distance_km / 10.0 if mean_distance == 0 else 0.0
            else:
                mean_distance = sum(distances) / len(distances) if distances else 10.0
                deviation_z_score = deviation_distance_km / mean_distance if mean_distance > 0 else 0.0
        else:
            deviation_z_score = deviation_distance_km / 100.0
        
        anomaly_score = 0.0
        anomaly_type = 'normal'
        
        if deviation_distance_km > 1000:
            anomaly_score = 90.0
            anomaly_type = 'extreme_deviation'
        elif deviation_distance_km > 500:
            anomaly_score = 70.0
            anomaly_type = 'large_deviation'
        elif deviation_distance_km > 200:
            anomaly_score = 40.0
            anomaly_type = 'moderate_deviation'
        elif deviation_distance_km > 100:
            anomaly_score = 20.0
            anomaly_type = 'small_deviation'
        else:
            anomaly_score = 5.0
            anomaly_type = 'normal_variation'
        
        if deviation_z_score > 3.0:
            anomaly_score = min(anomaly_score + 20, 100)
        elif deviation_z_score > 2.0:
            anomaly_score = min(anomaly_score + 10, 100)
        
        if anomaly_score >= 80:
            severity = AnomalySeverity.CRITICAL
        elif anomaly_score >= 50:
            severity = AnomalySeverity.HIGH
        elif anomaly_score >= 25:
            severity = AnomalySeverity.MEDIUM
        elif anomaly_score > 10:
            severity = AnomalySeverity.LOW
        else:
            severity = AnomalySeverity.LOW
            anomaly_type = 'normal'
        
        actual_state = LocationState(
            latitude=actual_latitude,
            longitude=actual_longitude,
            timestamp=actual_timestamp
        )
        
        anomaly_result = TrajectoryAnomalyResult(
            anomaly_id=f'TRAJ{datetime.utcnow().strftime("%Y%m%d%H%M%S%f")}',
            user_id=user_id,
            anomaly_score=anomaly_score,
            anomaly_type=anomaly_type,
            predicted_location=closest_prediction,
            actual_location=actual_state,
            deviation_distance_km=deviation_distance_km,
            deviation_z_score=deviation_z_score,
            severity=severity,
            analysis_details={
                'prediction_confidence': closest_prediction.confidence,
                'prediction_horizon': closest_prediction.prediction_horizon_seconds,
                'time_diff_from_prediction': (actual_timestamp - closest_prediction.predicted_timestamp).total_seconds()
            }
        )
        
        return anomaly_result
    
    def get_user_trajectory_stats(self, user_id: int) -> Dict[str, Any]:
        stats = {
            'has_tracking': user_id in self.user_trajectory_history,
            'history_points': 0,
            'predictions_count': 0,
            'velocity_estimate': None,
            'last_position': None
        }
        
        if user_id in self.user_trajectory_history:
            history = self.user_trajectory_history[user_id]
            stats['history_points'] = len(history)
            
            if history:
                last_point = history[-1]
                stats['last_position'] = {
                    'latitude': last_point.latitude,
                    'longitude': last_point.longitude,
                    'timestamp': last_point.timestamp.isoformat(),
                    'velocity_lat': last_point.velocity_lat,
                    'velocity_lon': last_point.velocity_lon
                }
                stats['velocity_estimate'] = (last_point.velocity_lat, last_point.velocity_lon)
        
        if user_id in self.user_predictions:
            stats['predictions_count'] = len(self.user_predictions[user_id])
        
        return stats
    
    def clear_user_data(self, user_id: int):
        if user_id in self.user_filters:
            del self.user_filters[user_id]
        if user_id in self.user_trajectory_history:
            del self.user_trajectory_history[user_id]
        if user_id in self.user_predictions:
            del self.user_predictions[user_id]
        
        logger.info(f'Cleared trajectory data for user: {user_id}')


class EnhancedSpatioTemporalService:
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
        
        self.geo_fencing_engine = GeoFencingEngine()
        self.trajectory_engine = TrajectoryPredictionEngine()
        self.timezone_normalizer = TimeZoneNormalizer()
        
        self.user_geofence_profiles: Dict[int, UserGeoFenceProfile] = {}
        self.anomaly_history: List[Dict[str, Any]] = []
        
        self._load_config()
        
        logger.info('EnhancedSpatioTemporalService initialized')
    
    def _load_config(self):
        self.enabled = self.config_center.get('ENHANCED_ST_ENABLED', True)
        self.geofencing_enabled = self.config_center.get('GEOFENCING_ENABLED', True)
        self.trajectory_prediction_enabled = self.config_center.get('TRAJECTORY_PREDICTION_ENABLED', True)
        self.timezone_awareness_enabled = self.config_center.get('TIMEZONE_AWARENESS_ENABLED', True)
        
        self.anomaly_score_critical = self.config_center.get('EST_ANOMALY_CRITICAL', 80.0)
        self.anomaly_score_high = self.config_center.get('EST_ANOMALY_HIGH', 50.0)
        self.anomaly_score_medium = self.config_center.get('EST_ANOMALY_MEDIUM', 25.0)
        
        self.prediction_horizon = self.config_center.get('TRAJECTORY_PREDICTION_HORIZON_SECONDS', 3600.0)
        self.time_travel_threshold_speed = self.config_center.get('TIME_TRAVEL_THRESHOLD_KMH', 1000.0)
    
    def on_config_change(self, event: ConfigChangeEvent):
        if event.key.startswith(('EST_', 'GEOFENCING_', 'TRAJECTORY_', 'TIMEZONE_')):
            self._load_config()
            logger.info(f'EnhancedSpatioTemporalService config updated: {event.key}')
    
    def _get_user_geofence_profile(self, user_id: int) -> UserGeoFenceProfile:
        if user_id not in self.user_geofence_profiles:
            self.user_geofence_profiles[user_id] = UserGeoFenceProfile(user_id=user_id)
        return self.user_geofence_profiles[user_id]
    
    def process_transaction_with_enhanced_st(
        self,
        user_id: int,
        transaction_data: Dict[str, Any],
        current_location: GeoLocation,
        trace_id: str
    ) -> Dict[str, Any]:
        if not self.enabled:
            return {
                'enabled': False,
                'anomaly_score': 0.0,
                'anomaly_types': []
            }
        
        total_anomaly_score = 0.0
        anomaly_types = []
        analysis_details = {}
        
        transaction_id = transaction_data.get('transaction_id')
        timestamp = transaction_data.get('timestamp')
        if timestamp and isinstance(timestamp, str):
            timestamp = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
        elif not timestamp:
            timestamp = datetime.utcnow()
        
        if self.geofencing_enabled:
            geofence_result = self._process_geofencing(
                user_id=user_id,
                latitude=current_location.latitude,
                longitude=current_location.longitude,
                timestamp=timestamp,
                country_code=current_location.country_code
            )
            
            if geofence_result['anomaly_score'] > 0:
                total_anomaly_score = max(total_anomaly_score, geofence_result['anomaly_score'])
                anomaly_types.extend(geofence_result['anomaly_types'])
                analysis_details['geofencing'] = geofence_result
        
        if self.trajectory_prediction_enabled:
            trajectory_result = self._process_trajectory_prediction(
                user_id=user_id,
                latitude=current_location.latitude,
                longitude=current_location.longitude,
                timestamp=timestamp
            )
            
            if trajectory_result['anomaly_score'] > 0:
                total_anomaly_score = max(total_anomaly_score, trajectory_result['anomaly_score'])
                if trajectory_result['anomaly_type'] not in ['normal', 'normal_variation']:
                    anomaly_types.append(trajectory_result['anomaly_type'])
                analysis_details['trajectory'] = trajectory_result
        
        if self.timezone_awareness_enabled:
            timezone_result = self._process_timezone_awareness(
                user_id=user_id,
                transaction_time_utc=timestamp,
                transaction_country=current_location.country_code,
                transaction_latitude=current_location.latitude,
                transaction_longitude=current_location.longitude
            )
            
            if timezone_result.get('timezone_risk_score', 0) > 0:
                total_anomaly_score = max(total_anomaly_score, timezone_result['timezone_risk_score'])
                if timezone_result.get('timezone_change_detected'):
                    anomaly_types.append('timezone_change')
                analysis_details['timezone'] = timezone_result
        
        time_travel_result = self._detect_time_travel_enhanced(
            user_id=user_id,
            latitude=current_location.latitude,
            longitude=current_location.longitude,
            timestamp=timestamp
        )
        
        if time_travel_result['detected']:
            total_anomaly_score = max(total_anomaly_score, time_travel_result['anomaly_score'])
            anomaly_types.append('time_travel_enhanced')
            analysis_details['time_travel'] = time_travel_result
        
        if total_anomaly_score >= self.anomaly_score_critical:
            severity = AnomalySeverity.CRITICAL
        elif total_anomaly_score >= self.anomaly_score_high:
            severity = AnomalySeverity.HIGH
        elif total_anomaly_score >= self.anomaly_score_medium:
            severity = AnomalySeverity.MEDIUM
        elif total_anomaly_score > 0:
            severity = AnomalySeverity.LOW
        else:
            severity = AnomalySeverity.LOW
        
        result = {
            'enabled': True,
            'anomaly_score': total_anomaly_score,
            'severity': severity.value,
            'anomaly_types': list(set(anomaly_types)),
            'analysis_details': analysis_details,
            'trace_id': trace_id,
            'transaction_id': transaction_id,
            'user_id': user_id
        }
        
        self.anomaly_history.append({
            **result,
            'timestamp': datetime.utcnow().isoformat()
        })
        
        if len(self.anomaly_history) > 1000:
            self.anomaly_history = self.anomaly_history[-1000:]
        
        return result
    
    def _process_geofencing(
        self,
        user_id: int,
        latitude: float,
        longitude: float,
        timestamp: datetime,
        country_code: str
    ) -> Dict[str, Any]:
        profile = self._get_user_geofence_profile(user_id)
        
        jump_result = self.geo_fencing_engine.detect_fence_jump(
            user_id=user_id,
            current_latitude=latitude,
            current_longitude=longitude,
            current_timestamp=timestamp,
            user_geo_profile=profile
        )
        
        anomaly_score = 0.0
        anomaly_types = []
        
        inside_fences = jump_result.get('inside_fences', [])
        for fence in inside_fences:
            profile.add_fence_visit(
                fence_id=fence['fence_id'],
                fence_name=fence['fence_name'],
                timestamp=timestamp
            )
        
        risk_fences = jump_result.get('risk_fences', [])
        for risk_fence in risk_fences:
            if risk_fence['risk_level'] > 50:
                anomaly_score = max(anomaly_score, risk_fence['risk_level'])
                anomaly_types.append('high_risk_zone_entry')
            elif risk_fence['risk_level'] > 20:
                anomaly_score = max(anomaly_score, risk_fence['risk_level'])
                anomaly_types.append('moderate_risk_zone_entry')
        
        if jump_result.get('jump_detected'):
            jump_details = jump_result.get('jump_details', {})
            
            if jump_details.get('risk_zone_transition'):
                anomaly_score = max(anomaly_score, 40.0)
                anomaly_types.append('risk_zone_transition')
                
                entered_risk = jump_details.get('entered_risk_zones', [])
                if entered_risk:
                    anomaly_score = max(anomaly_score, 60.0)
                    anomaly_types.append('entered_risk_zone')
                
                exited_risk = jump_details.get('exited_risk_zones', [])
                if exited_risk and not entered_risk:
                    anomaly_score = max(anomaly_score, 15.0)
                    anomaly_types.append('exited_risk_zone')
        
        profile.active_fences = [f['fence_id'] for f in inside_fences]
        
        return {
            'anomaly_score': anomaly_score,
            'anomaly_types': anomaly_types,
            'jump_result': jump_result,
            'user_fence_profile': {
                'active_fences': profile.active_fences,
                'historical_count': len(profile.historical_fences)
            }
        }
    
    def _process_trajectory_prediction(
        self,
        user_id: int,
        latitude: float,
        longitude: float,
        timestamp: datetime
    ) -> Dict[str, Any]:
        current_state = self.trajectory_engine.update_trajectory(
            user_id=user_id,
            latitude=latitude,
            longitude=longitude,
            timestamp=timestamp
        )
        
        prediction = self.trajectory_engine.predict_trajectory(
            user_id=user_id,
            prediction_horizon_seconds=self.prediction_horizon,
            current_time=timestamp
        )
        
        anomaly = self.trajectory_engine.detect_trajectory_anomaly(
            user_id=user_id,
            actual_latitude=latitude,
            actual_longitude=longitude,
            actual_timestamp=timestamp
        )
        
        result = {
            'current_state': current_state.to_dict(),
            'prediction': prediction.to_dict() if prediction else None,
            'anomaly_score': anomaly.anomaly_score if anomaly else 0.0,
            'anomaly_type': anomaly.anomaly_type if anomaly else 'normal',
            'severity': anomaly.severity.value if anomaly else 'low'
        }
        
        if anomaly:
            result['deviation_distance_km'] = anomaly.deviation_distance_km
            result['deviation_z_score'] = anomaly.deviation_z_score
            result['analysis_details'] = anomaly.analysis_details
        
        return result
    
    def _process_timezone_awareness(
        self,
        user_id: int,
        transaction_time_utc: datetime,
        transaction_country: str = None,
        transaction_latitude: float = None,
        transaction_longitude: float = None
    ) -> Dict[str, Any]:
        user_home_timezone = 'Asia/Shanghai'
        
        transaction_timezone = None
        if transaction_country:
            transaction_timezone = self.timezone_normalizer.get_timezone_from_country(transaction_country)
        
        if not transaction_timezone and transaction_latitude is not None and transaction_longitude is not None:
            transaction_timezone = self.timezone_normalizer.get_timezone_from_location(
                latitude=transaction_latitude,
                longitude=transaction_longitude,
                country_code=transaction_country
            )
        
        timezone_features = self.timezone_normalizer.calculate_timezone_based_features(
            transaction_time_utc=transaction_time_utc,
            user_home_timezone=user_home_timezone,
            transaction_timezone=transaction_timezone,
            transaction_country=transaction_country
        )
        
        return {
            **timezone_features,
            'user_home_timezone': user_home_timezone,
            'transaction_timezone': transaction_timezone,
            'transaction_local_time': self.timezone_normalizer.normalize_to_user_timezone(
                transaction_time_utc,
                transaction_timezone or user_home_timezone
            ).isoformat() if transaction_timezone else transaction_time_utc.isoformat()
        }
    
    def _detect_time_travel_enhanced(
        self,
        user_id: int,
        latitude: float,
        longitude: float,
        timestamp: datetime
    ) -> Dict[str, Any]:
        history = self.trajectory_engine.user_trajectory_history.get(user_id, [])
        
        if len(history) < 2:
            return {'detected': False}
        
        last_point = history[-2]
        
        time_diff_hours = (timestamp - last_point.timestamp).total_seconds() / 3600
        
        if time_diff_hours <= 0:
            return {'detected': False}
        
        distance_km = GeoFencingEngine._haversine_distance(
            last_point.latitude,
            last_point.longitude,
            latitude,
            longitude
        )
        
        required_speed_kmh = distance_km / time_diff_hours
        
        detected = required_speed_kmh > self.time_travel_threshold_speed
        
        anomaly_score = 0.0
        if detected:
            if distance_km > 5000:
                anomaly_score = 100.0
            elif distance_km > 2000:
                anomaly_score = 90.0
            elif distance_km > 1000:
                anomaly_score = 80.0
            else:
                anomaly_score = 70.0
        
        return {
            'detected': detected,
            'distance_km': distance_km,
            'time_diff_hours': time_diff_hours,
            'required_speed_kmh': required_speed_kmh,
            'threshold_speed_kmh': self.time_travel_threshold_speed,
            'anomaly_score': anomaly_score,
            'from_location': {
                'latitude': last_point.latitude,
                'longitude': last_point.longitude,
                'timestamp': last_point.timestamp.isoformat()
            },
            'to_location': {
                'latitude': latitude,
                'longitude': longitude,
                'timestamp': timestamp.isoformat()
            }
        }
    
    def get_geofence_stats(self) -> Dict[str, Any]:
        return self.geo_fencing_engine.get_fence_stats()
    
    def get_user_trajectory_stats(self, user_id: int) -> Dict[str, Any]:
        return self.trajectory_engine.get_user_trajectory_stats(user_id)
    
    def get_service_stats(self) -> Dict[str, Any]:
        return {
            'enabled': self.enabled,
            'geofencing_enabled': self.geofencing_enabled,
            'trajectory_prediction_enabled': self.trajectory_prediction_enabled,
            'timezone_awareness_enabled': self.timezone_awareness_enabled,
            'geofence_stats': self.get_geofence_stats(),
            'user_geofence_profiles_count': len(self.user_geofence_profiles),
            'anomaly_history_count': len(self.anomaly_history),
            'trajectory_users_count': len(self.trajectory_engine.user_filters)
        }
    
    def add_custom_geofence(self, fence: GeoFencePolygon) -> str:
        return self.geo_fencing_engine.add_fence(fence)
    
    def check_geofence_point(
        self,
        latitude: float,
        longitude: float
    ) -> List[Dict[str, Any]]:
        results = self.geo_fencing_engine.check_point(latitude, longitude)
        return [r.to_dict() for r in results]


enhanced_spatio_temporal_service = EnhancedSpatioTemporalService()
