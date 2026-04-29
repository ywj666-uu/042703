import json
import hashlib
import logging
from datetime import datetime, timedelta
from decimal import Decimal
from typing import Dict, List, Optional, Any, Tuple, Set
from dataclasses import dataclass, field
from enum import Enum
from functools import lru_cache
from flask import current_app

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False

try:
    import networkx as nx
    HAS_NETWORKX = True
except ImportError:
    HAS_NETWORKX = False

from app import db
from app.models import (
    Transaction,
    User,
    Account,
    SecurityLog,
    CrossBorderTransaction
)
from app.services.config_center_service import (
    DynamicConfigCenter,
    ConfigChangeEvent,
    config_center
)

logger = logging.getLogger(__name__)


class GeoLocationType(Enum):
    IP_BASED = 'ip_based'
    GPS_BASED = 'gps_based'
    BANK_BRANCH = 'bank_branch'
    SELF_REPORTED = 'self_reported'
    INFERRED = 'inferred'


class AnomalySeverity(Enum):
    LOW = 'low'
    MEDIUM = 'medium'
    HIGH = 'high'
    CRITICAL = 'critical'


class STGNNLayerType(Enum):
    GCN = 'gcn'
    GAT = 'gat'
    GRAPH_SAGE = 'graph_sage'
    TEMPORAL_CONV = 'temporal_conv'


@dataclass
class GeoLocation:
    latitude: float
    longitude: float
    country_code: str
    region: str = ''
    city: str = ''
    postal_code: str = ''
    location_type: GeoLocationType = GeoLocationType.IP_BASED
    confidence: float = 0.8
    raw_ip: str = ''
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'latitude': self.latitude,
            'longitude': self.longitude,
            'country_code': self.country_code,
            'region': self.region,
            'city': self.city,
            'postal_code': self.postal_code,
            'location_type': self.location_type.value,
            'confidence': self.confidence,
            'raw_ip': self.raw_ip
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'GeoLocation':
        return cls(
            latitude=float(data.get('latitude', 0.0)),
            longitude=float(data.get('longitude', 0.0)),
            country_code=data.get('country_code', 'CN'),
            region=data.get('region', ''),
            city=data.get('city', ''),
            postal_code=data.get('postal_code', ''),
            location_type=GeoLocationType(data.get('location_type', 'ip_based')),
            confidence=float(data.get('confidence', 0.8)),
            raw_ip=data.get('raw_ip', '')
        )


@dataclass
class UserGeoProfile:
    user_id: int
    username: str
    
    common_locations: List[GeoLocation] = field(default_factory=list)
    home_location: Optional[GeoLocation] = None
    work_location: Optional[GeoLocation] = None
    
    recent_transaction_locations: List[Dict[str, Any]] = field(default_factory=list)
    avg_daily_travel_distance: float = 0.0
    
    unusual_location_count: int = 0
    cross_country_transaction_count: int = 0
    
    last_updated: datetime = field(default_factory=datetime.utcnow)
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    def add_location(
        self,
        location: GeoLocation,
        transaction_id: str = None,
        timestamp: datetime = None
    ):
        if not timestamp:
            timestamp = datetime.utcnow()
        
        location_record = {
            'location': location.to_dict(),
            'transaction_id': transaction_id,
            'timestamp': timestamp.isoformat()
        }
        
        self.recent_transaction_locations.append(location_record)
        
        max_locations = 100
        if len(self.recent_transaction_locations) > max_locations:
            self.recent_transaction_locations = self.recent_transaction_locations[-max_locations:]
        
        if not self.home_location:
            if len(self.common_locations) > 0:
                self.home_location = self.common_locations[0]
            else:
                self.home_location = location
        
        self._update_common_locations(location)
        
        if location.country_code != 'CN':
            self.cross_country_transaction_count += 1
        
        self.last_updated = datetime.utcnow()
    
    def _update_common_locations(self, new_location: GeoLocation):
        for loc in self.common_locations:
            distance = self._calculate_haversine_distance(
                loc.latitude, loc.longitude,
                new_location.latitude, new_location.longitude
            )
            if distance < 50.0:
                return
        
        max_common = 5
        if len(self.common_locations) < max_common:
            self.common_locations.append(new_location)
        else:
            if len(self.recent_transaction_locations) > 0:
                oldest = self.recent_transaction_locations[0]
                for i, loc in enumerate(self.common_locations):
                    dist = self._calculate_haversine_distance(
                        loc.latitude, loc.longitude,
                        oldest['location']['latitude'],
                        oldest['location']['longitude']
                    )
                    if dist < 50.0:
                        self.common_locations[i] = new_location
                        break
    
    @staticmethod
    def _calculate_haversine_distance(
        lat1: float, lon1: float,
        lat2: float, lon2: float
    ) -> float:
        import math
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
    
    def calculate_location_anomaly_score(
        self,
        current_location: GeoLocation,
        timestamp: datetime = None
    ) -> Tuple[float, Dict[str, Any]]:
        if not timestamp:
            timestamp = datetime.utcnow()
        
        anomaly_score = 0.0
        analysis_details = {}
        
        if not self.common_locations:
            analysis_details['no_history'] = True
            return 30.0, analysis_details
        
        min_distance = float('inf')
        nearest_common = None
        
        for common_loc in self.common_locations:
            distance = self._calculate_haversine_distance(
                common_loc.latitude, common_loc.longitude,
                current_location.latitude, current_location.longitude
            )
            if distance < min_distance:
                min_distance = distance
                nearest_common = common_loc
        
        analysis_details['nearest_common_location_distance_km'] = min_distance
        analysis_details['nearest_country'] = nearest_common.country_code if nearest_common else None
        analysis_details['current_country'] = current_location.country_code
        
        if min_distance > 2000:
            anomaly_score += 50
            analysis_details['very_far_location'] = True
        elif min_distance > 500:
            anomaly_score += 25
            analysis_details['far_location'] = True
        elif min_distance > 100:
            anomaly_score += 10
            analysis_details['moderate_distance'] = True
        elif min_distance > 50:
            anomaly_score += 5
            analysis_details['slightly_far'] = True
        
        if current_location.country_code != 'CN':
            if nearest_common and nearest_common.country_code != current_location.country_code:
                anomaly_score += 30
                analysis_details['cross_country'] = True
                analysis_details['countries'] = [
                    nearest_common.country_code,
                    current_location.country_code
                ]
        
        if len(self.recent_transaction_locations) >= 2:
            last_loc_data = self.recent_transaction_locations[-1]
            last_loc = GeoLocation.from_dict(last_loc_data['location'])
            last_time = datetime.fromisoformat(last_loc_data['timestamp'])
            
            time_diff_hours = (timestamp - last_time).total_seconds() / 3600
            distance_between = self._calculate_haversine_distance(
                last_loc.latitude, last_loc.longitude,
                current_location.latitude, current_location.longitude
            )
            
            analysis_details['time_since_last_transaction_hours'] = time_diff_hours
            analysis_details['distance_from_last_location_km'] = distance_between
            
            if time_diff_hours > 0:
                required_speed = distance_between / time_diff_hours
                
                max_plausible_speed = 1000.0
                
                if required_speed > max_plausible_speed:
                    anomaly_score += 80
                    analysis_details['time_travel_anomaly'] = True
                    analysis_details['required_speed_kmh'] = required_speed
                    analysis_details['max_plausible_speed_kmh'] = max_plausible_speed
                    
                    if distance_between > 5000:
                        anomaly_score += 20
                        analysis_details['intercontinental_time_travel'] = True
        
        return min(anomaly_score, 100.0), analysis_details
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'user_id': self.user_id,
            'username': self.username,
            'common_locations': [loc.to_dict() for loc in self.common_locations],
            'home_location': self.home_location.to_dict() if self.home_location else None,
            'work_location': self.work_location.to_dict() if self.work_location else None,
            'recent_transaction_locations': self.recent_transaction_locations[-10:],
            'avg_daily_travel_distance': self.avg_daily_travel_distance,
            'unusual_location_count': self.unusual_location_count,
            'cross_country_transaction_count': self.cross_country_transaction_count,
            'last_updated': self.last_updated.isoformat(),
            'created_at': self.created_at.isoformat()
        }


@dataclass
class SpatioTemporalNode:
    node_id: str
    node_type: str
    
    location: Optional[GeoLocation] = None
    features: Dict[str, float] = field(default_factory=dict)
    
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_activity: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'node_id': self.node_id,
            'node_type': self.node_type,
            'location': self.location.to_dict() if self.location else None,
            'features': self.features,
            'created_at': self.created_at.isoformat(),
            'last_activity': self.last_activity.isoformat()
        }


@dataclass
class SpatioTemporalEdge:
    edge_id: str
    from_node: str
    to_node: str
    edge_type: str
    
    transaction_ids: List[str] = field(default_factory=list)
    total_amount: Decimal = Decimal('0')
    transaction_count: int = 0
    
    temporal_features: Dict[str, Any] = field(default_factory=dict)
    
    created_at: datetime = field(default_factory=datetime.utcnow)
    last_updated: datetime = field(default_factory=datetime.utcnow)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'edge_id': self.edge_id,
            'from_node': self.from_node,
            'to_node': self.to_node,
            'edge_type': self.edge_type,
            'transaction_ids': self.transaction_ids[-5:],
            'total_amount': float(self.total_amount),
            'transaction_count': self.transaction_count,
            'temporal_features': self.temporal_features,
            'created_at': self.created_at.isoformat(),
            'last_updated': self.last_updated.isoformat()
        }


@dataclass
class STGNNAnomalyResult:
    anomaly_id: str
    trace_id: str
    transaction_id: Optional[str]
    
    user_id: int
    anomaly_score: float
    severity: AnomalySeverity
    
    anomaly_types: List[str]
    analysis_details: Dict[str, Any]
    
    from_location: Optional[GeoLocation] = None
    to_location: Optional[GeoLocation] = None
    
    required_speed_kmh: Optional[float] = None
    time_diff_hours: Optional[float] = None
    distance_km: Optional[float] = None
    
    created_at: datetime = field(default_factory=datetime.utcnow)
    is_acknowledged: bool = False
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'anomaly_id': self.anomaly_id,
            'trace_id': self.trace_id,
            'transaction_id': self.transaction_id,
            'user_id': self.user_id,
            'anomaly_score': self.anomaly_score,
            'severity': self.severity.value,
            'anomaly_types': self.anomaly_types,
            'analysis_details': self.analysis_details,
            'from_location': self.from_location.to_dict() if self.from_location else None,
            'to_location': self.to_location.to_dict() if self.to_location else None,
            'required_speed_kmh': self.required_speed_kmh,
            'time_diff_hours': self.time_diff_hours,
            'distance_km': self.distance_km,
            'created_at': self.created_at.isoformat(),
            'is_acknowledged': self.is_acknowledged
        }


class SpatioTemporalGraph:
    def __init__(self):
        self.nodes: Dict[str, SpatioTemporalNode] = {}
        self.edges: Dict[str, SpatioTemporalEdge] = {}
        self.edge_index: Dict[Tuple[str, str], str] = {}
        
        if HAS_NETWORKX:
            self.graph = nx.MultiDiGraph()
        else:
            self.graph = None
    
    def add_node(
        self,
        node_id: str,
        node_type: str,
        location: GeoLocation = None,
        features: Dict[str, float] = None
    ) -> SpatioTemporalNode:
        if node_id in self.nodes:
            node = self.nodes[node_id]
            if features:
                node.features.update(features)
            node.last_activity = datetime.utcnow()
            return node
        
        node = SpatioTemporalNode(
            node_id=node_id,
            node_type=node_type,
            location=location,
            features=features or {}
        )
        
        self.nodes[node_id] = node
        
        if self.graph:
            self.graph.add_node(
                node_id,
                node_type=node_type,
                location=location,
                **(features or {})
            )
        
        return node
    
    def add_edge(
        self,
        from_node_id: str,
        to_node_id: str,
        edge_type: str,
        transaction_id: str = None,
        amount: Decimal = Decimal('0'),
        temporal_features: Dict[str, Any] = None
    ) -> SpatioTemporalEdge:
        edge_key = (from_node_id, to_node_id)
        
        if edge_key in self.edge_index:
            edge_id = self.edge_index[edge_key]
            edge = self.edges[edge_id]
            
            if transaction_id:
                edge.transaction_ids.append(transaction_id)
            edge.total_amount += amount
            edge.transaction_count += 1
            
            if temporal_features:
                edge.temporal_features.update(temporal_features)
            
            edge.last_updated = datetime.utcnow()
            return edge
        
        edge_id = f'EDGE_{datetime.utcnow().strftime("%Y%m%d%H%M%S%f")}_{hash(from_node_id + to_node_id) % 1000:03d}'
        
        edge = SpatioTemporalEdge(
            edge_id=edge_id,
            from_node=from_node_id,
            to_node=to_node_id,
            edge_type=edge_type,
            transaction_ids=[transaction_id] if transaction_id else [],
            total_amount=amount,
            transaction_count=1 if transaction_id else 0,
            temporal_features=temporal_features or {}
        )
        
        self.edges[edge_id] = edge
        self.edge_index[edge_key] = edge_id
        
        if self.graph:
            self.graph.add_edge(
                from_node_id,
                to_node_id,
                edge_id=edge_id,
                edge_type=edge_type,
                **(temporal_features or {})
            )
        
        return edge
    
    def get_node(self, node_id: str) -> Optional[SpatioTemporalNode]:
        return self.nodes.get(node_id)
    
    def get_edge(self, from_node: str, to_node: str) -> Optional[SpatioTemporalEdge]:
        edge_key = (from_node, to_node)
        if edge_key in self.edge_index:
            return self.edges[self.edge_index[edge_key]]
        return None
    
    def get_connected_nodes(self, node_id: str, direction: str = 'both') -> List[str]:
        connected = []
        
        for (from_node, to_node), edge_id in self.edge_index.items():
            if direction == 'both' or direction == 'outgoing':
                if from_node == node_id:
                    connected.append(to_node)
            if direction == 'both' or direction == 'incoming':
                if to_node == node_id:
                    connected.append(from_node)
        
        return list(set(connected))
    
    def calculate_node_degree(self, node_id: str) -> Dict[str, int]:
        out_degree = 0
        in_degree = 0
        
        for (from_node, to_node) in self.edge_index.keys():
            if from_node == node_id:
                out_degree += 1
            if to_node == node_id:
                in_degree += 1
        
        return {
            'in_degree': in_degree,
            'out_degree': out_degree,
            'total_degree': in_degree + out_degree
        }
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'node_count': len(self.nodes),
            'edge_count': len(self.edges),
            'nodes': {k: v.to_dict() for k, v in list(self.nodes.items())[:50]},
            'edges': {k: v.to_dict() for k, v in list(self.edges.items())[:50]}
        }


class STGNNService:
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
        
        self.st_graph = SpatioTemporalGraph()
        self.user_profiles: Dict[int, UserGeoProfile] = {}
        
        self.anomaly_history: List[STGNNAnomalyResult] = []
        self.max_anomaly_history = 1000
        
        self._load_config()
        
        self._initialized_at = datetime.utcnow()
        logger.info('STGNNService initialized')
    
    def _load_config(self):
        self.enabled = self.config_center.get('STGNN_ENABLED', True)
        self.time_travel_threshold_speed = self.config_center.get(
            'STGNN_TIME_TRAVEL_THRESHOLD_SPEED', 1000.0
        )
        self.anomaly_score_threshold_critical = self.config_center.get(
            'STGNN_ANOMALY_SCORE_CRITICAL', 80.0
        )
        self.anomaly_score_threshold_high = self.config_center.get(
            'STGNN_ANOMALY_SCORE_HIGH', 50.0
        )
        self.anomaly_score_threshold_medium = self.config_center.get(
            'STGNN_ANOMALY_SCORE_MEDIUM', 25.0
        )
        self.max_user_locations = self.config_center.get(
            'STGNN_MAX_USER_LOCATIONS', 100
        )
    
    def on_config_change(self, event: ConfigChangeEvent):
        if event.key.startswith('STGNN_'):
            self._load_config()
            logger.info(f'STGNNService config updated: {event.key}')
    
    def _get_user_profile(self, user_id: int, username: str = None) -> UserGeoProfile:
        if user_id in self.user_profiles:
            return self.user_profiles[user_id]
        
        if username is None:
            user = User.query.get(user_id)
            username = user.username if user else 'unknown'
        
        profile = UserGeoProfile(
            user_id=user_id,
            username=username
        )
        
        self.user_profiles[user_id] = profile
        return profile
    
    def update_user_profile_with_transaction(
        self,
        user_id: int,
        transaction_data: Dict[str, Any],
        location: GeoLocation
    ) -> Tuple[UserGeoProfile, Dict[str, Any]]:
        profile = self._get_user_profile(user_id)
        
        transaction_id = transaction_data.get('transaction_id')
        timestamp = transaction_data.get('timestamp')
        if timestamp and isinstance(timestamp, str):
            timestamp = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
        elif not timestamp:
            timestamp = datetime.utcnow()
        
        profile.add_location(
            location=location,
            transaction_id=transaction_id,
            timestamp=timestamp
        )
        
        node_id = f'user_{user_id}'
        self.st_graph.add_node(
            node_id=node_id,
            node_type='user',
            location=location,
            features={
                'transaction_count': len(profile.recent_transaction_locations),
                'cross_country_count': profile.cross_country_transaction_count
            }
        )
        
        to_location_data = transaction_data.get('to_location')
        if to_location_data:
            to_location = GeoLocation.from_dict(to_location_data)
            to_node_id = f'loc_{hash(to_location.city or to_location.country_code) % 1000000:06d}'
            
            self.st_graph.add_node(
                node_id=to_node_id,
                node_type='location',
                location=to_location
            )
            
            amount = Decimal(str(transaction_data.get('amount', 0)))
            self.st_graph.add_edge(
                from_node_id=node_id,
                to_node_id=to_node_id,
                edge_type='transaction',
                transaction_id=transaction_id,
                amount=amount,
                temporal_features={
                    'timestamp': timestamp.isoformat(),
                    'hour': timestamp.hour,
                    'day_of_week': timestamp.weekday()
                }
            )
        
        anomaly_score, analysis = profile.calculate_location_anomaly_score(
            current_location=location,
            timestamp=timestamp
        )
        
        return profile, {
            'anomaly_score': anomaly_score,
            'analysis_details': analysis
        }
    
    def detect_spatio_temporal_anomaly(
        self,
        user_id: int,
        transaction_data: Dict[str, Any],
        trace_id: str,
        current_location: GeoLocation
    ) -> STGNNAnomalyResult:
        profile = self._get_user_profile(user_id)
        
        transaction_id = transaction_data.get('transaction_id')
        timestamp = transaction_data.get('timestamp')
        if timestamp and isinstance(timestamp, str):
            timestamp = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
        elif not timestamp:
            timestamp = datetime.utcnow()
        
        anomaly_score = 0.0
        anomaly_types = []
        analysis_details = {}
        
        from_location = None
        time_diff_hours = None
        distance_km = None
        required_speed_kmh = None
        
        if len(profile.recent_transaction_locations) >= 2:
            last_loc_data = profile.recent_transaction_locations[-1]
            from_location = GeoLocation.from_dict(last_loc_data['location'])
            last_time = datetime.fromisoformat(last_loc_data['timestamp'])
            
            time_diff_hours = (timestamp - last_time).total_seconds() / 3600
            distance_km = UserGeoProfile._calculate_haversine_distance(
                from_location.latitude, from_location.longitude,
                current_location.latitude, current_location.longitude
            )
            
            if time_diff_hours > 0 and distance_km > 0:
                required_speed_kmh = distance_km / time_diff_hours
                
                if required_speed_kmh > self.time_travel_threshold_speed:
                    anomaly_score += 80
                    anomaly_types.append('time_travel')
                    analysis_details['time_travel'] = {
                        'required_speed_kmh': required_speed_kmh,
                        'time_diff_hours': time_diff_hours,
                        'distance_km': distance_km,
                        'from_location': from_location.to_dict(),
                        'to_location': current_location.to_dict()
                    }
        
        loc_anomaly_score, loc_analysis = profile.calculate_location_anomaly_score(
            current_location=current_location,
            timestamp=timestamp
        )
        
        if loc_anomaly_score > 0:
            anomaly_score = max(anomaly_score, loc_anomaly_score)
            if 'cross_country' in loc_analysis:
                anomaly_types.append('cross_country')
            if 'time_travel_anomaly' in loc_analysis:
                if 'time_travel' not in anomaly_types:
                    anomaly_types.append('time_travel')
            if 'very_far_location' in loc_analysis:
                anomaly_types.append('unusual_location')
            
            analysis_details['location_analysis'] = loc_analysis
        
        node_id = f'user_{user_id}'
        node = self.st_graph.get_node(node_id)
        if node:
            degree_info = self.st_graph.calculate_node_degree(node_id)
            
            if degree_info['out_degree'] > 20:
                anomaly_score += 10
                anomaly_types.append('high_out_degree')
                analysis_details['graph_analysis'] = {
                    'out_degree': degree_info['out_degree'],
                    'in_degree': degree_info['in_degree']
                }
        
        if anomaly_score >= self.anomaly_score_threshold_critical:
            severity = AnomalySeverity.CRITICAL
        elif anomaly_score >= self.anomaly_score_threshold_high:
            severity = AnomalySeverity.HIGH
        elif anomaly_score >= self.anomaly_score_threshold_medium:
            severity = AnomalySeverity.MEDIUM
        elif anomaly_score > 0:
            severity = AnomalySeverity.LOW
        else:
            severity = AnomalySeverity.LOW
            anomaly_types = ['no_anomaly']
        
        anomaly_id = f'STAN{datetime.utcnow().strftime("%Y%m%d%H%M%S%f")}'
        
        result = STGNNAnomalyResult(
            anomaly_id=anomaly_id,
            trace_id=trace_id,
            transaction_id=transaction_id,
            user_id=user_id,
            anomaly_score=anomaly_score,
            severity=severity,
            anomaly_types=anomaly_types,
            analysis_details=analysis_details,
            from_location=from_location,
            to_location=current_location,
            required_speed_kmh=required_speed_kmh,
            time_diff_hours=time_diff_hours,
            distance_km=distance_km
        )
        
        self.anomaly_history.append(result)
        
        if len(self.anomaly_history) > self.max_anomaly_history:
            self.anomaly_history = self.anomaly_history[-self.max_anomaly_history:]
        
        return result
    
    def detect_cross_border_anomaly(
        self,
        user_id: int,
        transaction_data: Dict[str, Any],
        trace_id: str,
        from_country: str,
        to_country: str
    ) -> STGNNAnomalyResult:
        profile = self._get_user_profile(user_id)
        
        anomaly_score = 0.0
        anomaly_types = []
        analysis_details = {}
        
        if from_country != to_country:
            anomaly_score += 20
            anomaly_types.append('cross_border')
            analysis_details['countries'] = {
                'from': from_country,
                'to': to_country
            }
            
            high_risk_countries = self.config_center.get(
                'HIGH_RISK_COUNTRIES',
                ['KP', 'IR', 'SY', 'SD', 'LY']
            )
            
            if to_country in high_risk_countries:
                anomaly_score += 40
                anomaly_types.append('high_risk_destination')
                analysis_details['high_risk_country'] = to_country
        
        recent_cross_border = 0
        for loc_data in profile.recent_transaction_locations[-10:]:
            loc = GeoLocation.from_dict(loc_data['location'])
            if loc.country_code != 'CN':
                recent_cross_border += 1
        
        if recent_cross_border >= 3:
            anomaly_score += 15
            anomaly_types.append('frequent_cross_border')
            analysis_details['recent_cross_border_count'] = recent_cross_border
        
        if anomaly_score >= self.anomaly_score_threshold_critical:
            severity = AnomalySeverity.CRITICAL
        elif anomaly_score >= self.anomaly_score_threshold_high:
            severity = AnomalySeverity.HIGH
        elif anomaly_score >= self.anomaly_score_threshold_medium:
            severity = AnomalySeverity.MEDIUM
        elif anomaly_score > 0:
            severity = AnomalySeverity.LOW
        else:
            severity = AnomalySeverity.LOW
            anomaly_types = ['no_anomaly']
        
        anomaly_id = f'STCB{datetime.utcnow().strftime("%Y%m%d%H%M%S%f")}'
        
        result = STGNNAnomalyResult(
            anomaly_id=anomaly_id,
            trace_id=trace_id,
            transaction_id=transaction_data.get('transaction_id'),
            user_id=user_id,
            anomaly_score=anomaly_score,
            severity=severity,
            anomaly_types=anomaly_types,
            analysis_details=analysis_details
        )
        
        self.anomaly_history.append(result)
        
        if len(self.anomaly_history) > self.max_anomaly_history:
            self.anomaly_history = self.anomaly_history[-self.max_anomaly_history:]
        
        return result
    
    def parse_location_from_ip(self, ip_address: str) -> Optional[GeoLocation]:
        location_mapping = self._get_ip_location_mapping()
        
        if ip_address in location_mapping:
            return GeoLocation.from_dict(location_mapping[ip_address])
        
        if ip_address.startswith('192.168.') or ip_address.startswith('10.'):
            return GeoLocation(
                latitude=43.88,
                longitude=125.32,
                country_code='CN',
                region='Jilin',
                city='Changchun',
                location_type=GeoLocationType.INFERRED,
                confidence=0.5,
                raw_ip=ip_address
            )
        
        octets = ip_address.split('.')
        if len(octets) == 4:
            first_octet = int(octets[0])
            last_octet = int(octets[3])
            
            if first_octet < 60:
                return GeoLocation(
                    latitude=43.88 + (last_octet * 0.01),
                    longitude=125.32 + (last_octet * 0.01),
                    country_code='CN',
                    region='Jilin',
                    city='Changchun',
                    location_type=GeoLocationType.INFERRED,
                    confidence=0.6,
                    raw_ip=ip_address
                )
            elif first_octet < 120:
                return GeoLocation(
                    latitude=39.90,
                    longitude=116.40,
                    country_code='CN',
                    region='Beijing',
                    city='Beijing',
                    location_type=GeoLocationType.INFERRED,
                    confidence=0.4,
                    raw_ip=ip_address
                )
            elif first_octet < 180:
                return GeoLocation(
                    latitude=31.23,
                    longitude=121.47,
                    country_code='CN',
                    region='Shanghai',
                    city='Shanghai',
                    location_type=GeoLocationType.INFERRED,
                    confidence=0.4,
                    raw_ip=ip_address
                )
            else:
                return GeoLocation(
                    latitude=55.75,
                    longitude=37.62,
                    country_code='RU',
                    region='Moscow',
                    city='Moscow',
                    location_type=GeoLocationType.INFERRED,
                    confidence=0.3,
                    raw_ip=ip_address
                )
        
        return GeoLocation(
            latitude=43.88,
            longitude=125.32,
            country_code='CN',
            region='Jilin',
            city='Changchun',
            location_type=GeoLocationType.INFERRED,
            confidence=0.5,
            raw_ip=ip_address
        )
    
    def _get_ip_location_mapping(self) -> Dict[str, Dict[str, Any]]:
        return {
            '127.0.0.1': {
                'latitude': 43.88,
                'longitude': 125.32,
                'country_code': 'CN',
                'region': 'Jilin',
                'city': 'Changchun',
                'location_type': 'self_reported',
                'confidence': 1.0,
                'raw_ip': '127.0.0.1'
            },
            'localhost': {
                'latitude': 43.88,
                'longitude': 125.32,
                'country_code': 'CN',
                'region': 'Jilin',
                'city': 'Changchun',
                'location_type': 'self_reported',
                'confidence': 1.0,
                'raw_ip': 'localhost'
            }
        }
    
    def get_user_geo_profile(self, user_id: int) -> Optional[UserGeoProfile]:
        return self.user_profiles.get(user_id)
    
    def get_recent_anomalies(
        self,
        limit: int = 50,
        min_severity: AnomalySeverity = None
    ) -> List[STGNNAnomalyResult]:
        results = []
        
        for anomaly in reversed(self.anomaly_history):
            if min_severity:
                severity_order = {
                    AnomalySeverity.LOW: 1,
                    AnomalySeverity.MEDIUM: 2,
                    AnomalySeverity.HIGH: 3,
                    AnomalySeverity.CRITICAL: 4
                }
                
                if severity_order.get(anomaly.severity, 0) < severity_order.get(min_severity, 0):
                    continue
            
            results.append(anomaly)
            
            if len(results) >= limit:
                break
        
        return results
    
    def get_graph_stats(self) -> Dict[str, Any]:
        return {
            'node_count': len(self.st_graph.nodes),
            'edge_count': len(self.st_graph.edges),
            'user_profiles_count': len(self.user_profiles),
            'anomaly_history_count': len(self.anomaly_history),
            'anomaly_counts_by_severity': self._count_anomalies_by_severity()
        }
    
    def _count_anomalies_by_severity(self) -> Dict[str, int]:
        counts = {
            'low': 0,
            'medium': 0,
            'high': 0,
            'critical': 0
        }
        
        for anomaly in self.anomaly_history:
            counts[anomaly.severity.value] = counts.get(anomaly.severity.value, 0) + 1
        
        return counts
    
    def acknowledge_anomaly(self, anomaly_id: str) -> bool:
        for anomaly in self.anomaly_history:
            if anomaly.anomaly_id == anomaly_id:
                anomaly.is_acknowledged = True
                return True
        return False
    
    def train_stgnn_model(self, training_data: List[Dict[str, Any]]) -> Dict[str, Any]:
        if not HAS_NUMPY:
            return {
                'success': False,
                'error': 'numpy not available',
                'message': 'STGNN training requires numpy'
            }
        
        logger.info('Starting STGNN model training...')
        
        node_features = {}
        edge_features = {}
        
        for data_point in training_data:
            user_id = data_point.get('user_id')
            location = data_point.get('location')
            timestamp = data_point.get('timestamp')
            
            if location and user_id:
                node_id = f'user_{user_id}'
                
                if node_id not in node_features:
                    node_features[node_id] = []
                
                if isinstance(location, dict):
                    loc = GeoLocation.from_dict(location)
                else:
                    loc = location
                
                node_features[node_id].append({
                    'latitude': loc.latitude,
                    'longitude': loc.longitude,
                    'country_code': loc.country_code,
                    'timestamp': timestamp
                })
        
        training_stats = {
            'success': True,
            'total_data_points': len(training_data),
            'unique_users': len(node_features),
            'graph_nodes': len(self.st_graph.nodes),
            'graph_edges': len(self.st_graph.edges),
            'message': 'STGNN model training completed (simulated)'
        }
        
        logger.info(f'STGNN training completed: {training_stats}')
        
        return training_stats
    
    def generate_geo_embedding(self, user_id: int) -> List[float]:
        if not HAS_NUMPY:
            return [0.0] * 16
        
        profile = self._get_user_profile(user_id)
        
        embedding = np.zeros(16, dtype=np.float32)
        
        if profile.home_location:
            embedding[0] = profile.home_location.latitude
            embedding[1] = profile.home_location.longitude
        
        if profile.common_locations:
            for i, loc in enumerate(profile.common_locations[:3]):
                embedding[2 + i * 4] = loc.latitude
                embedding[3 + i * 4] = loc.longitude
                if loc.country_code == 'CN':
                    embedding[4 + i * 4] = 1.0
                else:
                    embedding[4 + i * 4] = 0.5
        
        embedding[14] = profile.cross_country_transaction_count / 100.0
        embedding[15] = len(profile.recent_transaction_locations) / 100.0
        
        return embedding.tolist()


stgnn_service = STGNNService()
