from typing import Annotated

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, field_validator

from app.api.deps import current_permissions
from app.services.permissions import Access, Permissions

router = APIRouter(prefix="/api/permissions", tags=["permissions"])


class Check(BaseModel):
    access: Access
    topic: str = Field(min_length=1)

    @field_validator("topic")
    @classmethod
    def _concrete_topic(cls, value: str) -> str:
        if "+" in value or "#" in value:
            raise ValueError("topic must not contain wildcards")
        return value


class CheckRequest(BaseModel):
    checks: list[Check] = Field(max_length=100)


class CheckResult(Check):
    allowed: bool


@router.get("")
async def my_permissions(
    perms: Annotated[Permissions, Depends(current_permissions)],
) -> Permissions:
    """The user's roles, groups and ACLs as the broker has them."""
    return perms


@router.post("/check")
async def check(
    body: CheckRequest,
    perms: Annotated[Permissions, Depends(current_permissions)],
) -> list[CheckResult]:
    """Ask whether the broker would allow each (access, topic) pair for the current user."""
    return [
        CheckResult(**c.model_dump(), allowed=perms.can(c.access, c.topic)) for c in body.checks
    ]