import pytest

from triage.db import Database


@pytest.fixture
def db():
    database = Database(":memory:")
    yield database
    database.close()
