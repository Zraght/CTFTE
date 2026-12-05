"""Per-request service container (composition root for the application layer)."""
from __future__ import annotations

from functools import cached_property

from sqlalchemy.orm import Session

from ctfte.application.analysis import AnalysisService
from ctfte.application.models import ModelService
from ctfte.config import Settings
from ctfte.domain.context import EntityContext
from ctfte.forensics.custody import CustodyService
from ctfte.forensics.evidence import EvidenceService
from ctfte.forensics.manifest import ManifestService
from ctfte.forensics.report import ReportService
from ctfte.forensics.signing import Signer
from ctfte.incidents.service import IncidentService
from ctfte.infrastructure.db.repositories import DetectionRepository, EventRepository
from ctfte.ingestion.service import IngestService
from ctfte.response.service import PlaybookService
from ctfte.security.audit import AuditService
from ctfte.security.metrics import Metrics


class Services:
    def __init__(self, session: Session, settings: Settings, context: EntityContext, signer: Signer, metrics: Metrics) -> None:
        self.session, self.settings, self.context, self.signer, self.metrics = session, settings, context, signer, metrics

    @cached_property
    def custody(self) -> CustodyService:
        return CustodyService(self.session)

    @cached_property
    def audit(self) -> AuditService:
        return AuditService(self.session)

    @cached_property
    def events(self) -> EventRepository:
        return EventRepository(self.session)

    @cached_property
    def detections(self) -> DetectionRepository:
        return DetectionRepository(self.session)

    @cached_property
    def incidents(self) -> IncidentService:
        return IncidentService(self.session)

    @cached_property
    def models(self) -> ModelService:
        return ModelService(self.session, self.settings, self.context, self.signer)

    @cached_property
    def ingest(self) -> IngestService:
        return IngestService(self.session, self.settings, self.custody, self.metrics)

    @cached_property
    def analysis(self) -> AnalysisService:
        return AnalysisService(self.session, self.settings, self.context, self.models, self.incidents, self.metrics)

    @cached_property
    def evidence(self) -> EvidenceService:
        return EvidenceService(self.session, self.custody, self.incidents)

    @cached_property
    def manifests(self) -> ManifestService:
        return ManifestService(self.session, self.signer, self.custody, self.evidence)

    @cached_property
    def reports(self) -> ReportService:
        return ReportService(self.incidents, self.manifests, self.custody, self.events)

    @cached_property
    def playbooks(self) -> PlaybookService:
        return PlaybookService(self.session, self.incidents)
