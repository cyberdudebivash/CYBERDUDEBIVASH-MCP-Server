# tests/integration/conftest.py
# © 2026 CYBERDUDEBIVASH – All Rights Reserved
# Shared fixtures for integration tests

import pytest

@pytest.fixture(scope="session")
def anyio_backend():
    return "asyncio"