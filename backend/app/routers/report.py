from fastapi import APIRouter, HTTPException
from app.schemas.report import ReportRequest, ReportResponse
from app.ml.report_generator import generate_vuln_report

router = APIRouter(
    prefix="/v1/report",
    tags=["Report Generator"]
)

@router.post("", response_model=ReportResponse)
async def generate_report(payload: ReportRequest):

    if len(payload.description.strip()) < 20:
        raise HTTPException(400, "Description too short to generate a meaningful report.")

    report = generate_vuln_report(payload.description)
    return ReportResponse(report=report)
