from sqlalchemy import Column, String, DateTime
from sqlalchemy.dialects.postgresql import UUID
import uuid
import datetime
from app.database import Base

class AuditLog(Base):
    __tablename__ = "audit_logs"
    id          = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id     = Column(UUID(as_uuid=True), nullable=True)
    action      = Column(String, nullable=False)
    resource    = Column(String, nullable=True)
    ip_address  = Column(String, nullable=True)
    user_agent  = Column(String, nullable=True)
    metadata_   = Column("metadata", String, nullable=True)
    timestamp   = Column(DateTime, default=datetime.datetime.utcnow, index=True)
    prev_hash   = Column(String, nullable=True)
    record_hash = Column(String, nullable=False, default="")