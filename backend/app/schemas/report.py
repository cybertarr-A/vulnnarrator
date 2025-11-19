from pydantic import BaseModel

class ReportRequest(BaseModel):
    description: str

class ReportResponse(BaseModel):
    report: str
