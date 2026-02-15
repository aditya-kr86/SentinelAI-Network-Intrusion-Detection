"""
API Schema Module for Network Intrusion Detection System
========================================================
Pydantic models for request/response validation.

Author: Network Security AI Team
Version: 1.0.0
"""

from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from enum import Enum


class ProtocolType(str, Enum):
    """Network protocol types."""
    tcp = "tcp"
    udp = "udp"
    icmp = "icmp"


class RiskLevel(str, Enum):
    """Risk level classifications."""
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    minimal = "minimal"


class NetworkTrafficInput(BaseModel):
    """
    Input schema for network traffic prediction.
    Contains all features from the NSL-KDD dataset.
    """
    duration: int = Field(ge=0, description="Duration of connection in seconds")
    protocol_type: str = Field(description="Protocol type (tcp, udp, icmp)")
    service: str = Field(description="Network service (http, ftp, etc.)")
    flag: str = Field(description="Connection flag (SF, S0, REJ, etc.)")
    src_bytes: int = Field(ge=0, description="Bytes sent from source to destination")
    dst_bytes: int = Field(ge=0, description="Bytes sent from destination to source")
    land: int = Field(ge=0, le=1, description="1 if connection is from/to same host/port")
    wrong_fragment: int = Field(ge=0, description="Number of wrong fragments")
    urgent: int = Field(ge=0, description="Number of urgent packets")
    hot: int = Field(ge=0, description="Number of hot indicators")
    num_failed_logins: int = Field(ge=0, description="Number of failed login attempts")
    logged_in: int = Field(ge=0, le=1, description="1 if successfully logged in")
    num_compromised: int = Field(ge=0, description="Number of compromised conditions")
    root_shell: int = Field(ge=0, le=1, description="1 if root shell obtained")
    su_attempted: int = Field(ge=0, le=1, description="1 if su root command attempted")
    num_root: int = Field(ge=0, description="Number of root accesses")
    num_file_creations: int = Field(ge=0, description="Number of file creation operations")
    num_shells: int = Field(ge=0, description="Number of shell prompts")
    num_access_files: int = Field(ge=0, description="Number of operations on access control files")
    num_outbound_cmds: int = Field(ge=0, description="Number of outbound commands in ftp session")
    is_host_login: int = Field(ge=0, le=1, description="1 if login is a host login")
    is_guest_login: int = Field(ge=0, le=1, description="1 if login is a guest login")
    count: int = Field(ge=0, description="Number of connections to same host in past 2 seconds")
    srv_count: int = Field(ge=0, description="Number of connections to same service in past 2 seconds")
    serror_rate: float = Field(ge=0, le=1, description="% of connections with SYN errors")
    srv_serror_rate: float = Field(ge=0, le=1, description="% of connections with SYN errors (same service)")
    rerror_rate: float = Field(ge=0, le=1, description="% of connections with REJ errors")
    srv_rerror_rate: float = Field(ge=0, le=1, description="% of connections with REJ errors (same service)")
    same_srv_rate: float = Field(ge=0, le=1, description="% of connections to same service")
    diff_srv_rate: float = Field(ge=0, le=1, description="% of connections to different services")
    srv_diff_host_rate: float = Field(ge=0, le=1, description="% of connections to different hosts")
    dst_host_count: int = Field(ge=0, description="Count of connections to same destination host")
    dst_host_srv_count: int = Field(ge=0, description="Count of connections to same service")
    dst_host_same_srv_rate: float = Field(ge=0, le=1, description="% connections to same service")
    dst_host_diff_srv_rate: float = Field(ge=0, le=1, description="% connections to different services")
    dst_host_same_src_port_rate: float = Field(ge=0, le=1, description="% connections from same source port")
    dst_host_srv_diff_host_rate: float = Field(ge=0, le=1, description="% connections to different hosts")
    dst_host_serror_rate: float = Field(ge=0, le=1, description="% connections with SYN errors")
    dst_host_srv_serror_rate: float = Field(ge=0, le=1, description="% connections with SYN errors (same srv)")
    dst_host_rerror_rate: float = Field(ge=0, le=1, description="% connections with REJ errors")
    dst_host_srv_rerror_rate: float = Field(ge=0, le=1, description="% connections with REJ errors (same srv)")
    
    class Config:
        json_schema_extra = {
            "example": {
                "duration": 0,
                "protocol_type": "tcp",
                "service": "http",
                "flag": "SF",
                "src_bytes": 232,
                "dst_bytes": 8153,
                "land": 0,
                "wrong_fragment": 0,
                "urgent": 0,
                "hot": 0,
                "num_failed_logins": 0,
                "logged_in": 1,
                "num_compromised": 0,
                "root_shell": 0,
                "su_attempted": 0,
                "num_root": 0,
                "num_file_creations": 0,
                "num_shells": 0,
                "num_access_files": 0,
                "num_outbound_cmds": 0,
                "is_host_login": 0,
                "is_guest_login": 0,
                "count": 5,
                "srv_count": 5,
                "serror_rate": 0.2,
                "srv_serror_rate": 0.2,
                "rerror_rate": 0,
                "srv_rerror_rate": 0,
                "same_srv_rate": 1,
                "diff_srv_rate": 0,
                "srv_diff_host_rate": 0,
                "dst_host_count": 30,
                "dst_host_srv_count": 255,
                "dst_host_same_srv_rate": 1,
                "dst_host_diff_srv_rate": 0,
                "dst_host_same_src_port_rate": 0.03,
                "dst_host_srv_diff_host_rate": 0.04,
                "dst_host_serror_rate": 0.03,
                "dst_host_srv_serror_rate": 0.01,
                "dst_host_rerror_rate": 0,
                "dst_host_srv_rerror_rate": 0.01
            }
        }


class FeatureContribution(BaseModel):
    """Feature contribution to prediction."""
    feature: str
    shap_value: float
    impact: str
    importance: float


class ExplanationOutput(BaseModel):
    """SHAP-based explanation output."""
    top_factors: List[FeatureContribution]
    risk_increasing_factors: List[FeatureContribution]
    risk_decreasing_factors: List[FeatureContribution]
    base_value: float


class PredictionOutput(BaseModel):
    """
    Output schema for intrusion detection prediction.
    """
    prediction: str = Field(description="Prediction: 'normal' or 'attack'")
    is_attack: bool = Field(description="Boolean flag for attack detection")
    confidence: float = Field(ge=0, le=1, description="Model confidence score")
    attack_probability: float = Field(ge=0, le=1, description="Probability of attack")
    risk_level: str = Field(description="Risk level: critical, high, medium, low, minimal")
    threshold_used: float = Field(description="Decision threshold used")
    inference_time_ms: float = Field(description="Inference time in milliseconds")
    stage2_confidence: Optional[float] = Field(None, description="Stage 2 model confidence")
    
    class Config:
        json_schema_extra = {
            "example": {
                "prediction": "attack",
                "is_attack": True,
                "confidence": 0.95,
                "attack_probability": 0.95,
                "risk_level": "critical",
                "threshold_used": 0.5,
                "inference_time_ms": 15.3,
                "stage2_confidence": 0.88
            }
        }


class PredictionWithExplanation(PredictionOutput):
    """
    Extended prediction output with SHAP explanation.
    """
    explanation: Optional[ExplanationOutput] = Field(None, description="SHAP-based explanation")


class BatchPredictionInput(BaseModel):
    """Input schema for batch predictions."""
    samples: List[NetworkTrafficInput] = Field(description="List of traffic samples")


class BatchPredictionOutput(BaseModel):
    """Output schema for batch predictions."""
    predictions: List[PredictionOutput]
    total_samples: int
    attack_count: int
    normal_count: int
    processing_time_ms: float


class HealthCheckResponse(BaseModel):
    """Health check response schema."""
    status: str = Field(description="Service status")
    model_loaded: bool = Field(description="Whether model is loaded")
    version: str = Field(description="API version")
    threshold: float = Field(description="Current detection threshold")
    uptime_seconds: float = Field(description="Service uptime")


class ModelInfoResponse(BaseModel):
    """Model information response."""
    is_loaded: bool
    threshold: float
    n_features: int
    training_date: Optional[str]
    cv_auc: Optional[float]
    models_dir: str


class FeatureImportanceResponse(BaseModel):
    """Feature importance response."""
    features: List[Dict[str, Any]]


class ErrorResponse(BaseModel):
    """Error response schema."""
    error: str
    detail: Optional[str] = None
    timestamp: str


# Quick test sample data
SAMPLE_NORMAL_TRAFFIC = NetworkTrafficInput(
    duration=0,
    protocol_type="tcp",
    service="http",
    flag="SF",
    src_bytes=232,
    dst_bytes=8153,
    land=0,
    wrong_fragment=0,
    urgent=0,
    hot=0,
    num_failed_logins=0,
    logged_in=1,
    num_compromised=0,
    root_shell=0,
    su_attempted=0,
    num_root=0,
    num_file_creations=0,
    num_shells=0,
    num_access_files=0,
    num_outbound_cmds=0,
    is_host_login=0,
    is_guest_login=0,
    count=5,
    srv_count=5,
    serror_rate=0.0,
    srv_serror_rate=0.0,
    rerror_rate=0,
    srv_rerror_rate=0,
    same_srv_rate=1,
    diff_srv_rate=0,
    srv_diff_host_rate=0,
    dst_host_count=30,
    dst_host_srv_count=255,
    dst_host_same_srv_rate=1,
    dst_host_diff_srv_rate=0,
    dst_host_same_src_port_rate=0.03,
    dst_host_srv_diff_host_rate=0.04,
    dst_host_serror_rate=0.0,
    dst_host_srv_serror_rate=0.0,
    dst_host_rerror_rate=0,
    dst_host_srv_rerror_rate=0.0
)

SAMPLE_DOS_ATTACK = NetworkTrafficInput(
    duration=0,
    protocol_type="tcp",
    service="private",
    flag="S0",
    src_bytes=0,
    dst_bytes=0,
    land=0,
    wrong_fragment=0,
    urgent=0,
    hot=0,
    num_failed_logins=0,
    logged_in=0,
    num_compromised=0,
    root_shell=0,
    su_attempted=0,
    num_root=0,
    num_file_creations=0,
    num_shells=0,
    num_access_files=0,
    num_outbound_cmds=0,
    is_host_login=0,
    is_guest_login=0,
    count=123,
    srv_count=6,
    serror_rate=1.0,
    srv_serror_rate=1.0,
    rerror_rate=0,
    srv_rerror_rate=0,
    same_srv_rate=0.05,
    diff_srv_rate=0.07,
    srv_diff_host_rate=0,
    dst_host_count=255,
    dst_host_srv_count=26,
    dst_host_same_srv_rate=0.1,
    dst_host_diff_srv_rate=0.05,
    dst_host_same_src_port_rate=0,
    dst_host_srv_diff_host_rate=0,
    dst_host_serror_rate=1.0,
    dst_host_srv_serror_rate=1.0,
    dst_host_rerror_rate=0,
    dst_host_srv_rerror_rate=0
)

SAMPLE_PROBE_ATTACK = NetworkTrafficInput(
    duration=0,
    protocol_type="icmp",
    service="eco_i",
    flag="SF",
    src_bytes=18,
    dst_bytes=0,
    land=0,
    wrong_fragment=0,
    urgent=0,
    hot=0,
    num_failed_logins=0,
    logged_in=0,
    num_compromised=0,
    root_shell=0,
    su_attempted=0,
    num_root=0,
    num_file_creations=0,
    num_shells=0,
    num_access_files=0,
    num_outbound_cmds=0,
    is_host_login=0,
    is_guest_login=0,
    count=511,
    srv_count=511,
    serror_rate=0.0,
    srv_serror_rate=0.0,
    rerror_rate=0,
    srv_rerror_rate=0,
    same_srv_rate=1,
    diff_srv_rate=0,
    srv_diff_host_rate=0,
    dst_host_count=255,
    dst_host_srv_count=255,
    dst_host_same_srv_rate=1,
    dst_host_diff_srv_rate=0,
    dst_host_same_src_port_rate=1,
    dst_host_srv_diff_host_rate=0,
    dst_host_serror_rate=0.0,
    dst_host_srv_serror_rate=0.0,
    dst_host_rerror_rate=0,
    dst_host_srv_rerror_rate=0
)

SAMPLE_R2L_ATTACK = NetworkTrafficInput(
    duration=1,
    protocol_type="tcp",
    service="ftp",
    flag="SF",
    src_bytes=26,
    dst_bytes=157,
    land=0,
    wrong_fragment=0,
    urgent=0,
    hot=0,
    num_failed_logins=5,
    logged_in=0,
    num_compromised=0,
    root_shell=0,
    su_attempted=0,
    num_root=0,
    num_file_creations=0,
    num_shells=0,
    num_access_files=0,
    num_outbound_cmds=0,
    is_host_login=0,
    is_guest_login=1,
    count=1,
    srv_count=1,
    serror_rate=0.0,
    srv_serror_rate=0.0,
    rerror_rate=0,
    srv_rerror_rate=0,
    same_srv_rate=1,
    diff_srv_rate=0,
    srv_diff_host_rate=0,
    dst_host_count=52,
    dst_host_srv_count=26,
    dst_host_same_srv_rate=0.5,
    dst_host_diff_srv_rate=0.08,
    dst_host_same_src_port_rate=0.02,
    dst_host_srv_diff_host_rate=0,
    dst_host_serror_rate=0.0,
    dst_host_srv_serror_rate=0.0,
    dst_host_rerror_rate=0,
    dst_host_srv_rerror_rate=0
)
