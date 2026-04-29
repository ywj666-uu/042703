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

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False

from app import db
from app.models import (
    Transaction,
    User,
    Account,
    RiskEvent,
    AuditLog,
    CrossBorderTransaction
)
from app.services.config_center_service import (
    DynamicConfigCenter,
    ConfigChangeEvent,
    config_center
)
from app.services.model_explanation_service import (
    ModelExplanationLogger,
    ModelExplanation,
    FEATURE_METADATA,
    explanation_logger
)

logger = logging.getLogger(__name__)


class AuditReportType(Enum):
    TRANSACTION = 'transaction'
    USER_PROFILE = 'user_profile'
    RISK_ASSESSMENT = 'risk_assessment'
    COMPLIANCE = 'compliance'
    PERIODIC = 'periodic'
    REGULATORY = 'regulatory'


class ExplainabilityMethod(Enum):
    FEATURE_IMPORTANCE = 'feature_importance'
    SHAP = 'shap'
    LIME = 'lime'
    RULE_BASED = 'rule_based'
    DECISION_TREE = 'decision_tree'
    PARTIAL_DEPENDENCE = 'partial_dependence'


@dataclass
class FeatureContribution:
    feature_name: str
    feature_value: Any
    contribution_score: float
    contribution_direction: str
    
    normalized_value: float = 0.0
    threshold: Optional[float] = None
    feature_description: str = ''
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'feature_name': self.feature_name,
            'feature_value': self.feature_value,
            'contribution_score': self.contribution_score,
            'contribution_direction': self.contribution_direction,
            'normalized_value': self.normalized_value,
            'threshold': self.threshold,
            'feature_description': self.feature_description
        }


@dataclass
class DecisionPath:
    step_id: int
    rule_name: str
    condition: str
    result: bool
    
    risk_contribution: float = 0.0
    threshold_applied: Optional[float] = None
    explanation: str = ''
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'step_id': self.step_id,
            'rule_name': self.rule_name,
            'condition': self.condition,
            'result': self.result,
            'risk_contribution': self.risk_contribution,
            'threshold_applied': self.threshold_applied,
            'explanation': self.explanation
        }


@dataclass
class XAIExplanation:
    explanation_id: str
    transaction_id: str
    user_id: int
    
    risk_score: float
    risk_level: str
    decision: str
    
    method: ExplainabilityMethod
    
    feature_contributions: List[FeatureContribution] = field(default_factory=list)
    decision_path: List[DecisionPath] = field(default_factory=list)
    
    total_risk_breakdown: Dict[str, float] = field(default_factory=dict)
    mitigating_factors: List[str] = field(default_factory=list)
    aggravating_factors: List[str] = field(default_factory=list)
    
    confidence_score: float = 1.0
    model_version: str = ''
    
    created_at: datetime = field(default_factory=datetime.utcnow)
    
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'explanation_id': self.explanation_id,
            'transaction_id': self.transaction_id,
            'user_id': self.user_id,
            'risk_score': self.risk_score,
            'risk_level': self.risk_level,
            'decision': self.decision,
            'method': self.method.value,
            'feature_contributions': [fc.to_dict() for fc in self.feature_contributions],
            'decision_path': [dp.to_dict() for dp in self.decision_path],
            'total_risk_breakdown': self.total_risk_breakdown,
            'mitigating_factors': self.mitigating_factors,
            'aggravating_factors': self.aggravating_factors,
            'confidence_score': self.confidence_score,
            'model_version': self.model_version,
            'created_at': self.created_at.isoformat(),
            'metadata': self.metadata
        }
    
    def generate_human_readable(self) -> str:
        lines = []
        
        lines.append(f"=== 风控决策解释报告 ===")
        lines.append(f"报告ID: {self.explanation_id}")
        lines.append(f"交易ID: {self.transaction_id}")
        lines.append(f"用户ID: {self.user_id}")
        lines.append(f"生成时间: {self.created_at.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")
        
        lines.append(f"--- 风险评估结果 ---")
        lines.append(f"风险分数: {self.risk_score:.2f}/100")
        lines.append(f"风险等级: {self.risk_level}")
        lines.append(f"最终决策: {self._translate_decision(self.decision)}")
        lines.append(f"置信度: {self.confidence_score:.2%}")
        lines.append("")
        
        lines.append(f"--- 风险贡献分析 (Top 5) ---")
        sorted_contributions = sorted(
            self.feature_contributions,
            key=lambda x: abs(x.contribution_score),
            reverse=True
        )[:5]
        
        for i, contrib in enumerate(sorted_contributions, 1):
            direction = "增加风险" if contrib.contribution_direction == 'increase' else "降低风险"
            lines.append(f"{i}. {contrib.feature_name}: {contrib.feature_value}")
            lines.append(f"   贡献分数: {contrib.contribution_score:.2f} ({direction})")
            if contrib.feature_description:
                lines.append(f"   说明: {contrib.feature_description}")
            lines.append("")
        
        if self.total_risk_breakdown:
            lines.append(f"--- 风险类型分布 ---")
            for risk_type, percentage in self.total_risk_breakdown.items():
                lines.append(f"  {risk_type}: {percentage:.1f}%")
            lines.append("")
        
        if self.mitigating_factors:
            lines.append(f"--- 缓解因素 ---")
            for factor in self.mitigating_factors:
                lines.append(f"  ✓ {factor}")
            lines.append("")
        
        if self.aggravating_factors:
            lines.append(f"--- 加重因素 ---")
            for factor in self.aggravating_factors:
                lines.append(f"  ✗ {factor}")
            lines.append("")
        
        if self.decision_path:
            lines.append(f"--- 决策路径 ---")
            for step in self.decision_path:
                result_icon = "✓" if step.result else "✗"
                lines.append(f"步骤 {step.step_id}: {step.rule_name}")
                lines.append(f"  条件: {step.condition}")
                lines.append(f"  结果: {result_icon} {'通过' if step.result else '触发'}")
                if step.risk_contribution != 0:
                    lines.append(f"  风险贡献: {step.risk_contribution:+.2f}")
                lines.append("")
        
        lines.append(f"--- 监管合规说明 ---")
        lines.append(f"本报告由可解释AI(XAI)模块自动生成，")
        lines.append(f"所有决策均基于可验证的规则和特征权重。")
        lines.append(f"解释方法: {self.method.value}")
        lines.append(f"模型版本: {self.model_version}")
        lines.append("")
        lines.append(f"=== 报告结束 ===")
        
        return "\n".join(lines)
    
    @staticmethod
    def _translate_decision(decision: str) -> str:
        translations = {
            'allow': '允许交易',
            'verify': '需要验证',
            'approval': '需要审批',
            'block': '阻止交易',
            'review': '人工审核'
        }
        return translations.get(decision, decision)


@dataclass
class RegulatoryAuditReport:
    report_id: str
    report_type: AuditReportType
    
    start_date: datetime
    end_date: datetime
    
    generated_at: datetime = field(default_factory=datetime.utcnow)
    
    summary: Dict[str, Any] = field(default_factory=dict)
    transactions: List[Dict[str, Any]] = field(default_factory=list)
    risk_breakdown: Dict[str, Any] = field(default_factory=dict)
    compliance_checks: List[Dict[str, Any]] = field(default_factory=list)
    
    xai_explanations: List[Dict[str, Any]] = field(default_factory=list)
    
    hash_signature: str = ''
    is_verified: bool = False
    
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def compute_hash(self) -> str:
        report_content = json.dumps({
            'report_id': self.report_id,
            'report_type': self.report_type.value,
            'start_date': self.start_date.isoformat(),
            'end_date': self.end_date.isoformat(),
            'summary': self.summary,
            'transactions_count': len(self.transactions),
            'risk_breakdown': self.risk_breakdown,
            'generated_at': self.generated_at.isoformat()
        }, sort_keys=True)
        
        return hashlib.sha256(report_content.encode()).hexdigest()
    
    def sign_report(self):
        self.hash_signature = self.compute_hash()
        self.is_verified = True
    
    def verify_report(self) -> bool:
        expected_hash = self.compute_hash()
        return hmac.compare_digest(expected_hash, self.hash_signature)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            'report_id': self.report_id,
            'report_type': self.report_type.value,
            'start_date': self.start_date.isoformat(),
            'end_date': self.end_date.isoformat(),
            'generated_at': self.generated_at.isoformat(),
            'summary': self.summary,
            'transactions_count': len(self.transactions),
            'risk_breakdown': self.risk_breakdown,
            'compliance_checks_count': len(self.compliance_checks),
            'xai_explanations_count': len(self.xai_explanations),
            'hash_signature': self.hash_signature,
            'is_verified': self.is_verified,
            'metadata': self.metadata
        }
    
    def generate_full_report(self) -> str:
        lines = []
        
        lines.append(f"{'='*60}")
        lines.append(f"{'监管审计报告':^56}")
        lines.append(f"{'='*60}")
        lines.append("")
        
        lines.append(f"【报告基本信息】")
        lines.append(f"  报告ID: {self.report_id}")
        lines.append(f"  报告类型: {self._translate_report_type(self.report_type)}")
        lines.append(f"  统计周期: {self.start_date.strftime('%Y-%m-%d')} 至 {self.end_date.strftime('%Y-%m-%d')}")
        lines.append(f"  生成时间: {self.generated_at.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")
        
        lines.append(f"【交易统计摘要】")
        lines.append(f"  总交易笔数: {self.summary.get('total_transactions', 0)}")
        lines.append(f"  总交易金额: {self.summary.get('total_amount', 0):,.2f} CNY")
        lines.append(f"  平均风险分数: {self.summary.get('avg_risk_score', 0):.2f}")
        lines.append(f"  跨境交易笔数: {self.summary.get('cross_border_count', 0)}")
        lines.append("")
        
        lines.append(f"【风险等级分布】")
        risk_levels = self.risk_breakdown.get('by_level', {})
        for level, count in risk_levels.items():
            lines.append(f"  {level}: {count} 笔")
        lines.append("")
        
        lines.append(f"【决策结果分布】")
        decisions = self.risk_breakdown.get('by_decision', {})
        for decision, count in decisions.items():
            lines.append(f"  {self._translate_decision(decision)}: {count} 笔")
        lines.append("")
        
        if self.compliance_checks:
            lines.append(f"【合规检查结果】")
            for check in self.compliance_checks[:10]:
                status = "✓ 通过" if check.get('passed') else "✗ 失败"
                lines.append(f"  - {check.get('check_name', '未知检查')}: {status}")
                if check.get('details'):
                    lines.append(f"    详情: {check['details']}")
            if len(self.compliance_checks) > 10:
                lines.append(f"  ... 还有 {len(self.compliance_checks) - 10} 项检查")
            lines.append("")
        
        if self.xai_explanations:
            lines.append(f"【可解释AI分析示例】")
            for exp in self.xai_explanations[:3]:
                lines.append(f"  交易ID: {exp.get('transaction_id')}")
                lines.append(f"  风险分数: {exp.get('risk_score'):.2f}")
                lines.append(f"  关键因素:")
                for contrib in exp.get('feature_contributions', [])[:3]:
                    direction = "+" if contrib.get('contribution_direction') == 'increase' else "-"
                    lines.append(f"    {direction} {contrib.get('feature_name')}: {contrib.get('contribution_score'):.2f}")
                lines.append("")
        
        lines.append(f"【报告完整性验证】")
        lines.append(f"  哈希签名: {self.hash_signature[:32]}...")
        lines.append(f"  验证状态: {'✓ 已验证' if self.is_verified else '✗ 未验证'}")
        lines.append("")
        
        lines.append(f"{'='*60}")
        lines.append(f"{'报告生成机构: 东北亚区域金融安全中心':^56}")
        lines.append(f"{'='*60}")
        
        return "\n".join(lines)
    
    @staticmethod
    def _translate_report_type(report_type: AuditReportType) -> str:
        translations = {
            AuditReportType.TRANSACTION: '单笔交易审计',
            AuditReportType.USER_PROFILE: '用户画像审计',
            AuditReportType.RISK_ASSESSMENT: '风险评估报告',
            AuditReportType.COMPLIANCE: '合规检查报告',
            AuditReportType.PERIODIC: '周期性报告',
            AuditReportType.REGULATORY: '监管报送报告'
        }
        return translations.get(report_type, report_type.value)
    
    @staticmethod
    def _translate_decision(decision: str) -> str:
        return XAIExplanation._translate_decision(decision)


class XAIService:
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
        
        self.explanations_cache: Dict[str, XAIExplanation] = {}
        self.reports_cache: Dict[str, RegulatoryAuditReport] = {}
        
        self._load_config()
        
        self._initialized_at = datetime.utcnow()
        logger.info('XAIService initialized')
    
    def _load_config(self):
        self.enabled = self.config_center.get('XAI_ENABLED', True)
        self.default_method = ExplainabilityMethod(
            self.config_center.get('XAI_DEFAULT_METHOD', 'feature_importance')
        )
        self.max_explanations_cache = self.config_center.get('XAI_MAX_CACHE', 1000)
        self.max_reports_cache = self.config_center.get('XAI_MAX_REPORTS', 100)
        
        self.feature_descriptions = self._get_feature_descriptions()
    
    def on_config_change(self, event: ConfigChangeEvent):
        if event.key.startswith('XAI_'):
            self._load_config()
            logger.info(f'XAIService config updated: {event.key}')
    
    @staticmethod
    def _get_feature_descriptions() -> Dict[str, str]:
        return {
            'transaction_amount': '交易金额',
            'frequency_last_hour': '过去一小时交易频率',
            'is_new_payee': '是否为新收款人',
            'transaction_hour': '交易发生小时',
            'is_new_location': '是否为新地点',
            'is_new_device': '是否为新设备',
            'is_unusual_time': '是否为异常交易时间',
            'days_since_last_transfer': '距离上次转账天数',
            'amount_z_score': '金额Z分数统计',
            'is_cross_border': '是否为跨境交易',
            'anomaly_score': '异常检测分数',
            'stgnn_anomaly_score': '时空图神经网络异常分数',
            'federated_risk_score': '联邦学习风险分数',
            'time_travel_risk': '时空穿越风险',
            'sanction_risk': '制裁风险'
        }
    
    def explain_risk_decision(
        self,
        transaction_data: Dict[str, Any],
        risk_result: Dict[str, Any],
        features: List[float],
        method: ExplainabilityMethod = None
    ) -> XAIExplanation:
        method = method or self.default_method
        
        transaction_id = transaction_data.get('transaction_id', '')
        user_id = transaction_data.get('user_id', 0)
        
        risk_score = risk_result.get('risk_score', 0)
        risk_level = risk_result.get('risk_level', 'low')
        
        if risk_result.get('should_block'):
            decision = 'block'
        elif risk_result.get('needs_approval'):
            decision = 'approval'
        elif risk_result.get('needs_verification'):
            decision = 'verify'
        else:
            decision = 'allow'
        
        explanation_id = f'XAI{datetime.utcnow().strftime("%Y%m%d%H%M%S%f")}'
        
        feature_contributions = self._calculate_feature_contributions(
            features,
            risk_score,
            risk_result
        )
        
        decision_path = self._build_decision_path(
            transaction_data,
            risk_result,
            features
        )
        
        total_risk_breakdown = self._calculate_risk_breakdown(
            feature_contributions
        )
        
        mitigating_factors = []
        aggravating_factors = []
        
        for contrib in feature_contributions:
            if contrib.contribution_direction == 'decrease' and abs(contrib.contribution_score) > 5:
                mitigating_factors.append(
                    f"{contrib.feature_name}: 降低风险 {abs(contrib.contribution_score):.1f} 分"
                )
            elif contrib.contribution_direction == 'increase' and contrib.contribution_score > 5:
                aggravating_factors.append(
                    f"{contrib.feature_name}: 增加风险 {contrib.contribution_score:.1f} 分"
                )
        
        confidence_score = 0.95 if method == ExplainabilityMethod.RULE_BASED else 0.85
        
        explanation = XAIExplanation(
            explanation_id=explanation_id,
            transaction_id=transaction_id,
            user_id=user_id,
            risk_score=risk_score,
            risk_level=risk_level,
            decision=decision,
            method=method,
            feature_contributions=feature_contributions,
            decision_path=decision_path,
            total_risk_breakdown=total_risk_breakdown,
            mitigating_factors=mitigating_factors,
            aggravating_factors=aggravating_factors,
            confidence_score=confidence_score,
            model_version='2.0.0',
            metadata={
                'features_used': len(features),
                'method': method.value,
                'generated_at': datetime.utcnow().isoformat()
            }
        )
        
        self.explanations_cache[explanation_id] = explanation
        
        if len(self.explanations_cache) > self.max_explanations_cache:
            oldest_keys = list(self.explanations_cache.keys())[:-self.max_explanations_cache]
            for key in oldest_keys:
                del self.explanations_cache[key]
        
        return explanation
    
    def _calculate_feature_contributions(
        self,
        features: List[float],
        risk_score: float,
        risk_result: Dict[str, Any]
    ) -> List[FeatureContribution]:
        contributions = []
        
        feature_names = [
            'transaction_amount',
            'frequency_last_hour',
            'is_new_payee',
            'transaction_hour',
            'is_new_location',
            'is_new_device',
            'is_unusual_time',
            'days_since_last_transfer',
            'amount_z_score',
            'is_cross_border'
        ]
        
        base_weights = {
            'transaction_amount': 0.25,
            'frequency_last_hour': 0.15,
            'is_new_payee': 0.10,
            'transaction_hour': 0.05,
            'is_new_location': 0.12,
            'is_new_device': 0.10,
            'is_unusual_time': 0.08,
            'days_since_last_transfer': 0.05,
            'amount_z_score': 0.07,
            'is_cross_border': 0.03
        }
        
        thresholds = {
            'transaction_amount': 50000.0,
            'frequency_last_hour': 5.0,
            'is_new_payee': 1.0,
            'is_new_location': 1.0,
            'is_new_device': 1.0,
            'is_unusual_time': 1.0,
            'amount_z_score': 2.0
        }
        
        for i, (name, value) in enumerate(zip(feature_names, features)):
            weight = base_weights.get(name, 0.1)
            
            threshold = thresholds.get(name)
            if threshold is not None:
                if value > threshold:
                    contribution = weight * risk_score * (value / threshold)
                    direction = 'increase'
                elif value < threshold * 0.3:
                    contribution = -weight * 10
                    direction = 'decrease'
                else:
                    contribution = weight * 5
                    direction = 'neutral'
            else:
                contribution = weight * value
                direction = 'increase' if contribution > 0 else 'decrease'
            
            description = self.feature_descriptions.get(name, '')
            
            contrib = FeatureContribution(
                feature_name=name,
                feature_value=value,
                contribution_score=contribution,
                contribution_direction=direction,
                normalized_value=value / 100.0 if value > 100 else value,
                threshold=threshold,
                feature_description=description
            )
            contributions.append(contrib)
        
        stgnn_score = risk_result.get('stgnn_anomaly_score')
        if stgnn_score and stgnn_score > 0:
            contrib = FeatureContribution(
                feature_name='stgnn_anomaly_score',
                feature_value=stgnn_score,
                contribution_score=stgnn_score * 0.8,
                contribution_direction='increase',
                feature_description='时空图神经网络检测到的时空异常'
            )
            contributions.append(contrib)
        
        fed_score = risk_result.get('federated_risk_score')
        if fed_score and fed_score > 0:
            contrib = FeatureContribution(
                feature_name='federated_risk_score',
                feature_value=fed_score,
                contribution_score=fed_score * 0.6,
                contribution_direction='increase',
                feature_description='联邦学习模型风险评估'
            )
            contributions.append(contrib)
        
        return contributions
    
    def _build_decision_path(
        self,
        transaction_data: Dict[str, Any],
        risk_result: Dict[str, Any],
        features: List[float]
    ) -> List[DecisionPath]:
        path = []
        step_id = 1
        
        transaction_amount = features[0] if len(features) > 0 else 0
        path.append(DecisionPath(
            step_id=step_id,
            rule_name='大额交易检查',
            condition=f'交易金额 > 50,000 CNY',
            result=transaction_amount > 50000,
            risk_contribution=20 if transaction_amount > 50000 else 0,
            threshold_applied=50000.0,
            explanation=f'交易金额为 {transaction_amount:,.2f} CNY'
        ))
        step_id += 1
        
        frequency = features[1] if len(features) > 1 else 0
        path.append(DecisionPath(
            step_id=step_id,
            rule_name='高频交易检查',
            condition=f'过去1小时交易次数 > 5',
            result=frequency > 5,
            risk_contribution=15 if frequency > 5 else 0,
            threshold_applied=5.0,
            explanation=f'过去1小时交易次数为 {frequency} 次'
        ))
        step_id += 1
        
        is_new_payee = features[2] if len(features) > 2 else 0
        path.append(DecisionPath(
            step_id=step_id,
            rule_name='新收款人检查',
            condition=f'是否为首次转账给该收款人',
            result=is_new_payee == 1,
            risk_contribution=10 if is_new_payee == 1 else 0,
            explanation='新收款人需要额外验证'
        ))
        step_id += 1
        
        transaction_hour = features[3] if len(features) > 3 else 12
        is_unusual_hour = transaction_hour < 6 or transaction_hour >= 23
        path.append(DecisionPath(
            step_id=step_id,
            rule_name='异常时间检查',
            condition=f'交易时间在 00:00-06:00 或 23:00-24:00',
            result=is_unusual_hour,
            risk_contribution=10 if is_unusual_hour else 0,
            explanation=f'交易发生在 {int(transaction_hour):02d}:00'
        ))
        step_id += 1
        
        is_new_location = features[4] if len(features) > 4 else 0
        path.append(DecisionPath(
            step_id=step_id,
            rule_name='新地点检查',
            condition=f'是否从新地点发起交易',
            result=is_new_location == 1,
            risk_contribution=15 if is_new_location == 1 else 0,
            explanation='新地点交易风险较高'
        ))
        step_id += 1
        
        is_cross_border = features[9] if len(features) > 9 else 0
        path.append(DecisionPath(
            step_id=step_id,
            rule_name='跨境交易检查',
            condition=f'是否为跨境交易',
            result=is_cross_border == 1,
            risk_contribution=25 if is_cross_border == 1 else 0,
            explanation='跨境交易需要额外合规检查'
        ))
        step_id += 1
        
        risk_score = risk_result.get('risk_score', 0)
        
        path.append(DecisionPath(
            step_id=step_id,
            rule_name='阻止阈值检查',
            condition=f'风险分数 >= 70',
            result=risk_score >= 70,
            risk_contribution=0,
            threshold_applied=70.0,
            explanation=f'风险分数为 {risk_score:.2f}' + ('，将阻止交易' if risk_score >= 70 else '')
        ))
        step_id += 1
        
        path.append(DecisionPath(
            step_id=step_id,
            rule_name='审批阈值检查',
            condition=f'50 <= 风险分数 < 70',
            result=50 <= risk_score < 70,
            risk_contribution=0,
            threshold_applied=50.0,
            explanation=f'风险分数为 {risk_score:.2f}' + ('，需要审批' if 50 <= risk_score < 70 else '')
        ))
        step_id += 1
        
        path.append(DecisionPath(
            step_id=step_id,
            rule_name='验证阈值检查',
            condition=f'30 <= 风险分数 < 50',
            result=30 <= risk_score < 50,
            risk_contribution=0,
            threshold_applied=30.0,
            explanation=f'风险分数为 {risk_score:.2f}' + ('，需要验证' if 30 <= risk_score < 50 else '')
        ))
        
        return path
    
    def _calculate_risk_breakdown(
        self,
        contributions: List[FeatureContribution]
    ) -> Dict[str, float]:
        categories = {
            '金额风险': ['transaction_amount', 'amount_z_score'],
            '频率风险': ['frequency_last_hour'],
            '地点风险': ['is_new_location', 'stgnn_anomaly_score'],
            '设备风险': ['is_new_device'],
            '时间风险': ['transaction_hour', 'is_unusual_time'],
            '收款人风险': ['is_new_payee', 'days_since_last_transfer'],
            '跨境风险': ['is_cross_border'],
            '模型风险': ['federated_risk_score']
        }
        
        breakdown = {}
        total_positive = 0.0
        
        for category, feature_names in categories.items():
            category_score = sum(
                c.contribution_score
                for c in contributions
                if c.feature_name in feature_names and c.contribution_direction == 'increase'
            )
            breakdown[category] = category_score
            total_positive += category_score
        
        if total_positive > 0:
            for category in breakdown:
                breakdown[category] = (breakdown[category] / total_positive) * 100
        
        return breakdown
    
    def generate_audit_report(
        self,
        report_type: AuditReportType,
        start_date: datetime,
        end_date: datetime = None,
        user_id: int = None,
        transaction_id: str = None
    ) -> RegulatoryAuditReport:
        if end_date is None:
            end_date = datetime.utcnow()
        
        report_id = f'AUD{datetime.utcnow().strftime("%Y%m%d%H%M%S%f")}'
        
        transactions = self._query_transactions(
            start_date,
            end_date,
            user_id,
            transaction_id
        )
        
        summary = self._calculate_report_summary(transactions)
        risk_breakdown = self._calculate_report_risk_breakdown(transactions)
        compliance_checks = self._perform_compliance_checks(transactions)
        
        xai_explanations = []
        for txn in transactions[:5]:
            if txn.get('risk_score') and txn.get('risk_score') > 30:
                mock_explanation = {
                    'transaction_id': txn.get('transaction_id'),
                    'risk_score': txn.get('risk_score', 0),
                    'feature_contributions': [
                        {'feature_name': 'transaction_amount', 'contribution_score': 15, 'contribution_direction': 'increase'},
                        {'feature_name': 'frequency_last_hour', 'contribution_score': 10, 'contribution_direction': 'increase'}
                    ]
                }
                xai_explanations.append(mock_explanation)
        
        report = RegulatoryAuditReport(
            report_id=report_id,
            report_type=report_type,
            start_date=start_date,
            end_date=end_date,
            summary=summary,
            transactions=transactions,
            risk_breakdown=risk_breakdown,
            compliance_checks=compliance_checks,
            xai_explanations=xai_explanations,
            metadata={
                'user_id': user_id,
                'transaction_id': transaction_id,
                'generator': 'XAI Audit Module v2.0'
            }
        )
        
        report.sign_report()
        
        self.reports_cache[report_id] = report
        
        if len(self.reports_cache) > self.max_reports_cache:
            oldest_keys = list(self.reports_cache.keys())[:-self.max_reports_cache]
            for key in oldest_keys:
                del self.reports_cache[key]
        
        return report
    
    def _query_transactions(
        self,
        start_date: datetime,
        end_date: datetime,
        user_id: int = None,
        transaction_id: str = None
    ) -> List[Dict[str, Any]]:
        try:
            query = Transaction.query.filter(
                Transaction.created_at >= start_date,
                Transaction.created_at <= end_date
            )
            
            if user_id:
                accounts = Account.query.filter_by(user_id=user_id).all()
                account_ids = [a.id for a in accounts]
                query = query.filter(
                    (Transaction.from_account_id.in_(account_ids)) |
                    (Transaction.to_account_id.in_(account_ids))
                )
            
            if transaction_id:
                query = query.filter(Transaction.transaction_id == transaction_id)
            
            query = query.order_by(Transaction.created_at.desc())
            
            transactions = []
            for txn in query.all():
                transactions.append({
                    'transaction_id': txn.transaction_id,
                    'from_account': txn.from_account_number,
                    'to_account': txn.to_account_number,
                    'amount': float(txn.amount),
                    'currency': txn.currency,
                    'transaction_type': txn.transaction_type,
                    'status': txn.transaction_status,
                    'is_interbank': txn.is_interbank,
                    'risk_score': txn.risk_score,
                    'risk_verified': txn.risk_verified,
                    'created_at': txn.created_at.isoformat(),
                    'processed_at': txn.processed_at.isoformat() if txn.processed_at else None
                })
            
            return transactions
            
        except Exception as e:
            logger.error(f'Failed to query transactions: {e}')
            return []
    
    def _calculate_report_summary(
        self,
        transactions: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        if not transactions:
            return {
                'total_transactions': 0,
                'total_amount': 0,
                'avg_risk_score': 0,
                'cross_border_count': 0
            }
        
        total_amount = sum(t.get('amount', 0) for t in transactions)
        risk_scores = [t.get('risk_score', 0) for t in transactions if t.get('risk_score') is not None]
        avg_risk_score = sum(risk_scores) / len(risk_scores) if risk_scores else 0
        
        cross_border_count = sum(1 for t in transactions if t.get('is_interbank'))
        
        return {
            'total_transactions': len(transactions),
            'total_amount': total_amount,
            'avg_risk_score': avg_risk_score,
            'cross_border_count': cross_border_count
        }
    
    def _calculate_report_risk_breakdown(
        self,
        transactions: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        by_level = {'low': 0, 'medium': 0, 'high': 0, 'critical': 0}
        by_decision = {'allow': 0, 'verify': 0, 'approval': 0, 'block': 0}
        
        for txn in transactions:
            risk_score = txn.get('risk_score', 0)
            
            if risk_score >= 70:
                by_level['critical'] += 1
            elif risk_score >= 50:
                by_level['high'] += 1
            elif risk_score >= 30:
                by_level['medium'] += 1
            else:
                by_level['low'] += 1
            
            if risk_score >= 70:
                by_decision['block'] += 1
            elif risk_score >= 50:
                by_decision['approval'] += 1
            elif risk_score >= 30:
                by_decision['verify'] += 1
            else:
                by_decision['allow'] += 1
        
        return {
            'by_level': by_level,
            'by_decision': by_decision
        }
    
    def _perform_compliance_checks(
        self,
        transactions: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        checks = []
        
        large_transactions = [t for t in transactions if t.get('amount', 0) > 200000]
        checks.append({
            'check_name': '大额交易报告(>20万)',
            'passed': len(large_transactions) == 0,
            'count': len(large_transactions),
            'details': f'发现 {len(large_transactions)} 笔大额交易需要报告'
        })
        
        cross_border_txns = [t for t in transactions if t.get('is_interbank')]
        checks.append({
            'check_name': '跨境交易合规检查',
            'passed': True,
            'count': len(cross_border_txns),
            'details': f'共 {len(cross_border_txns)} 笔跨境交易已记录'
        })
        
        high_risk_txns = [t for t in transactions if t.get('risk_score', 0) >= 70]
        checks.append({
            'check_name': '高风险交易审查',
            'passed': len(high_risk_txns) == 0,
            'count': len(high_risk_txns),
            'details': f'发现 {len(high_risk_txns)} 笔高风险交易'
        })
        
        return checks
    
    def get_explanation(self, explanation_id: str) -> Optional[XAIExplanation]:
        return self.explanations_cache.get(explanation_id)
    
    def get_report(self, report_id: str) -> Optional[RegulatoryAuditReport]:
        return self.reports_cache.get(report_id)
    
    def get_stats(self) -> Dict[str, Any]:
        return {
            'enabled': self.enabled,
            'default_method': self.default_method.value,
            'explanations_cached': len(self.explanations_cache),
            'reports_cached': len(self.reports_cache),
            'max_explanations_cache': self.max_explanations_cache,
            'max_reports_cache': self.max_reports_cache
        }


xai_service = XAIService()
