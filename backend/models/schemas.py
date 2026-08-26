from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field


class Technology(BaseModel):
    vendor: str
    product: str
    version: Optional[str] = Field(default="unknown")


class Service(BaseModel):
    name: str
    importance: Literal["critical", "high", "medium", "low", "normal"]


class OrganisationProfile(BaseModel):
    id: Optional[str] = None
    name: str
    type: Optional[str] = None
    exposure: Literal["internet-facing", "internal", "mixed"]
    technologies: list[Technology]
    services: list[Service]


class AnalyzeRequest(BaseModel):
    profile: OrganisationProfile
    top_n: int = 5
    use_ai_explanations: bool = True


class AnalyzeByIdRequest(BaseModel):
    profile_id: str
    top_n: int = 5
    use_ai_explanations: bool = True


class CompareRequest(BaseModel):
    profile_id_a: str
    profile_id_b: str
    top_n: int = 5


class NegativeTestRequest(BaseModel):
    profile_id: str = "small-manufacturer"
    cve: str = "CVE-2021-41773"
