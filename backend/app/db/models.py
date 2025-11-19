# backend/app/db/models.py

from sqlalchemy import Column, Integer, String, JSON, DateTime, Float, Boolean, ForeignKey
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
from app.db.database import Base


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, index=True)
    cve_id = Column(String, unique=True, index=True)
    description = Column(String)
    cvss_score = Column(Float, nullable=True)
    published = Column(String)
    last_modified = Column(String)
    references = Column(JSON)
    raw = Column(JSON)

    created_at = Column(DateTime(timezone=True), server_default=func.now())

    report = relationship("Report", back_populates="vulnerability", uselist=False)


class Report(Base):
    __tablename__ = "reports"

    id = Column(Integer, primary_key=True, index=True)
    vuln_id = Column(Integer, ForeignKey("vulnerabilities.id"))
    markdown = Column(String)

    created_at = Column(DateTime(timezone=True), server_default=func.now())

    vulnerability = relationship("Vulnerability", back_populates="report")


class Asset(Base):
    __tablename__ = "assets"

    id = Column(Integer, primary_key=True)
    hostname = Column(String, unique=True)
    ip_address = Column(String, unique=True)

    # FIXED: 'metadata' cannot be used → renamed to asset_metadata
    asset_metadata = Column(JSON)

    created_at = Column(DateTime(timezone=True), server_default=func.now())
