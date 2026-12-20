"""Modèles Pydantic du schéma officiel des enregistrements AWS CloudTrail.

Référence du format : documentation AWS « CloudTrail record contents ».
Seuls les champs utiles au projet sont typés ; les champs supplémentaires
sont conservés tels quels (extra="allow") pour ne rien perdre à l'ingestion.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError


class UserIdentity(BaseModel):
    model_config = ConfigDict(extra="allow", populate_by_name=True)

    type: str = "IAMUser"
    principal_id: str | None = Field(default=None, alias="principalId")
    arn: str | None = None
    account_id: str | None = Field(default=None, alias="accountId")
    access_key_id: str | None = Field(default=None, alias="accessKeyId")
    user_name: str | None = Field(default=None, alias="userName")


class CloudTrailEvent(BaseModel):
    """Un enregistrement CloudTrail (un élément de ``Records``)."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    event_version: str = Field(default="1.08", alias="eventVersion")
    user_identity: UserIdentity = Field(alias="userIdentity")
    event_time: datetime = Field(alias="eventTime")
    event_source: str = Field(alias="eventSource")
    event_name: str = Field(alias="eventName")
    aws_region: str = Field(default="eu-west-3", alias="awsRegion")
    source_ip_address: str = Field(default="0.0.0.0", alias="sourceIPAddress")
    user_agent: str = Field(default="aws-cli/2.0", alias="userAgent")
    request_parameters: dict[str, Any] | None = Field(
        default=None, alias="requestParameters"
    )
    response_elements: dict[str, Any] | None = Field(
        default=None, alias="responseElements"
    )
    error_code: str | None = Field(default=None, alias="errorCode")
    error_message: str | None = Field(default=None, alias="errorMessage")
    recipient_account_id: str = Field(default="123456789012", alias="recipientAccountId")
    event_id: str = Field(alias="eventID")
    read_only: bool = Field(default=False, alias="readOnly")
    event_type: str = Field(default="AwsApiCall", alias="eventType")
    management_event: bool = Field(default=True, alias="managementEvent")

    @property
    def identity(self) -> str:
        """Nom lisible de l'identité qui a émis l'événement."""
        if self.user_identity.user_name:
            return self.user_identity.user_name
        if self.user_identity.arn:
            return self.user_identity.arn.rsplit("/", 1)[-1]
        return self.user_identity.principal_id or "inconnu"


class IngestPayload(BaseModel):
    """Charge utile d'ingestion : le format fichier CloudTrail ``{"Records": [...]}``."""

    Records: list[CloudTrailEvent]


def parse_records(payload: Any) -> list[CloudTrailEvent]:
    """Valide un payload CloudTrail et renvoie les événements typés.

    Accepte ``{"Records": [...]}`` ou directement une liste d'événements.
    Lève ``ValueError`` avec un message lisible si le JSON est invalide.
    """
    if isinstance(payload, list):
        payload = {"Records": payload}
    if not isinstance(payload, dict) or "Records" not in payload:
        raise ValueError("Format attendu : {\"Records\": [événements CloudTrail]}")
    try:
        return IngestPayload.model_validate(payload).Records
    except ValidationError as exc:
        raise ValueError(f"Événements CloudTrail invalides : {exc}") from exc
