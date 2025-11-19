from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.db.database import get_db
from app.db.models import Vulnerability

router = APIRouter()


@router.get("/")
async def list_findings(db: Session = Depends(get_db)):
    vulns = db.query(Vulnerability).order_by(Vulnerability.id.desc()).all()
    return {"count": len(vulns), "items": vulns}


@router.post("/ingest")
async def ingest_finding(data: dict, db: Session = Depends(get_db)):
    cve_id = data.get("cve_id")

    if not cve_id:
        raise HTTPException(400, "Missing cve_id")

    # Check if exists
    existing = db.query(Vulnerability).filter_by(cve_id=cve_id).first()
    if existing:
        return {"status": "duplicate", "cve_id": cve_id}

    vuln = Vulnerability(
        cve_id=cve_id,
        description=data.get("description"),
        cvss_score=(data.get("cvss_v3") or {}).get("baseScore"),
        published=data.get("published"),
        last_modified=data.get("lastModified"),
        references=data.get("references"),
        raw=data
    )

    db.add(vuln)
    db.commit()
    db.refresh(vuln)

    return {"status": "saved", "id": vuln.id}
