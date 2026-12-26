"""NetGuard Audit: lightweight zero-dependency defensive posture scanner."""

from .auditor import AuditReport, audit_target

__all__ = ["AuditReport", "audit_target"]
__version__ = "1.0.0"
