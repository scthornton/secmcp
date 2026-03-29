from pydantic import BaseModel


class VTFileReport(BaseModel):
    sha256: str
    sha1: str
    md5: str
    meaningful_name: str | None = None
    type_description: str | None = None
    reputation: int
    last_analysis_stats: dict[str, int]
    last_analysis_date: int | None = None
    tags: list[str] = []


class VTURLReport(BaseModel):
    url: str
    last_final_url: str | None = None
    last_analysis_stats: dict[str, int]
    reputation: int
    categories: dict[str, str] = {}


class VTIPReport(BaseModel):
    ip: str
    country: str | None = None
    as_owner: str | None = None
    last_analysis_stats: dict[str, int]
    reputation: int


class VTDomainReport(BaseModel):
    domain: str
    registrar: str | None = None
    creation_date: int | None = None
    last_analysis_stats: dict[str, int]
    reputation: int
    categories: dict[str, str] = {}


class VTAnalysisReport(BaseModel):
    analysis_id: str
    status: str  # "queued", "completed"
    stats: dict[str, int] = {}
    results: dict[str, dict] = {}  # engine_name -> {category, result}


class VTSubmissionResult(BaseModel):
    analysis_id: str
    sha256: str | None = None
