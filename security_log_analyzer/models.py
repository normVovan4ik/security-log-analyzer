"""Validated events, alerts, and detection settings."""

from enum import StrEnum

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    IPvAnyAddress,
    PositiveInt,
    computed_field,
)


class EventType(StrEnum):
    LOGIN_SUCCESS = "login_success"
    LOGIN_FAILURE = "login_failure"
    INVALID_USER = "invalid_user"


class Outcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    UNKNOWN = "unknown"


class AlertType(StrEnum):
    BRUTE_FORCE = "brute_force"
    POSSIBLE_PASSWORD_SPRAYING = "possible_password_spraying"
    SUSPICIOUS_SUCCESS = "suspicious_successful_login"


class Severity(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Event(BaseModel):
    model_config = ConfigDict(frozen=True)

    line_number: PositiveInt
    timestamp: AwareDatetime
    source_ip: IPvAnyAddress
    username: str
    event_type: EventType
    outcome: Outcome
    invalid_user: bool = False
    raw_line: str


class Alert(BaseModel):
    model_config = ConfigDict(frozen=True)

    alert_type: AlertType
    severity: Severity
    source_ip: IPvAnyAddress
    started_at: AwareDatetime
    ended_at: AwareDatetime
    line_numbers: tuple[PositiveInt, ...]
    reason: str

    @computed_field
    @property
    def event_count(self) -> int:
        return len(self.line_numbers)


class WindowRule(BaseModel):
    model_config = ConfigDict(frozen=True)

    threshold: PositiveInt
    window_seconds: PositiveInt


class RuleConfig(BaseModel):
    model_config = ConfigDict(frozen=True)

    brute_force: WindowRule = WindowRule(threshold=5, window_seconds=300)
    password_spraying: WindowRule = WindowRule(threshold=5, window_seconds=600)
    suspicious_success: WindowRule = WindowRule(
        threshold=3, window_seconds=300
    )
