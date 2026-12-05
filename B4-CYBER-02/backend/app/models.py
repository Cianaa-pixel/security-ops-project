from datetime import datetime, timezone
from sqlalchemy import DateTime, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base


def now():
    return datetime.now(timezone.utc)


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("asset", "cve", "package"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    asset: Mapped[str]
    cve: Mapped[str]
    package: Mapped[str | None]
    installed: Mapped[str | None]
    fixed: Mapped[str | None]
    severity: Mapped[str]
    scanner: Mapped[str]
    cvss: Mapped[float | None]
    epss: Mapped[float | None]
    seen_count: Mapped[int] = mapped_column(default=1)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=now)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=now)