from __future__ import annotations

from contextlib import contextmanager

from sqlmodel import Session, SQLModel, select, create_engine

from cancer.core.config import Settings
from cancer.core.models import Project


def get_engine(settings: Settings) -> object:
    return create_engine(
        settings.database_url,
        connect_args={"check_same_thread": False},
    )


def init_database(settings: Settings) -> None:
    settings.cancer_dir.mkdir(parents=True, exist_ok=True)
    engine = get_engine(settings)
    SQLModel.metadata.create_all(engine, checkfirst=True)


@contextmanager
def session_for(settings: Settings):
    engine = get_engine(settings)
    with Session(engine, expire_on_commit=False) as session:
        yield session


def upsert_project(settings: Settings, name: str) -> Project:
    init_database(settings)
    with session_for(settings) as session:
        statement = select(Project).where(Project.name == name)
        project = session.exec(statement).first()
        if project is None:
            project = Project(name=name)
            session.add(project)
        else:
            project.touch()
        session.commit()
        session.refresh(project)
        return project


def fetch_projects(settings: Settings) -> list[Project]:
    init_database(settings)
    with session_for(settings) as session:
        statement = select(Project).order_by(Project.created_at.desc())
        return list(session.exec(statement).all())


def load_project(settings: Settings) -> Project | None:
    init_database(settings)
    with session_for(settings) as session:
        statement = select(Project).order_by(Project.created_at.desc())
        return session.exec(statement).first()
