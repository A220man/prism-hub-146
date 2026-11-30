"""Smoke test for PUSH+JMP call/return analysis."""
import sys
sys.path.insert(0, '..')

import pytest

from httpx import AsyncClient, ASGITransport
from main import app

transport = ASGITransport(app=app)


@pytest.mark.asyncio
async def test_call_return_analyze_recognized():
    """Test that PUSH+JMP pattern is recognized as CALL."""
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # Use an address in CALL_RETURN_DB that has a known pattern
        request_data = {
            "function_address": "0x402000",
            "instruction_address": "0x11581ba9",  # PUSH 0x1bc2; JMP FUN_1158_1182
        }
        response = await client.post("/api/call-return/analyze", json=request_data)
        assert response.status_code == 200
        data = response.json()
        assert data["function_address"] == "0x402000"
        assert data["instruction_address"] == "0x11581ba9"
        # Should recognize the pattern
        assert data["recognized_pattern"] is not None
        assert data["recognized_pattern"]["description"] == "PUSH 0x1bc2; JMP FUN_1158_1182 - recognized as call to FUN_1158_1182"
        assert data["recognized_pattern"]["terminator_type"] == "CALL_TERMINATOR"
        assert data["continues_after_call"] is True
        # Decompiled output should mention the recognized call
        assert "0x1182" in data["decompiled_output"]
        assert "CALL_TERMINATOR" in data["decompiled_output"]


@pytest.mark.asyncio
async def test_call_return_analyze_not_recognized():
    """Test that unknown address returns no pattern."""
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        request_data = {
            "function_address": "0x402000",
            "instruction_address": "0xdeadbeef",  # Not in database
        }
        response = await client.post("/api/call-return/analyze", json=request_data)
        assert response.status_code == 200
        data = response.json()
        assert data["function_address"] == "0x402000"
        assert data["instruction_address"] == "0xdeadbeef"
        # Should not recognize a pattern
        assert data["recognized_pattern"] is None
        assert data["continues_after_call"] is False
        # Decompiled output should indicate no pattern recognized
        assert "no PUSH+JMP call pattern recognized" in data["decompiled_output"]


@pytest.mark.asyncio
async def test_call_return_analyze_second_pattern():
    """Test the second PUSH+JMP pattern in the database."""
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        request_data = {
            "function_address": "0x402000",
            "instruction_address": "0x11581bb1",  # PUSH 0x1bc2; JMP FUN_1158_16d0
        }
        response = await client.post("/api/call-return/analyze", json=request_data)
        assert response.status_code == 200
        data = response.json()
        assert data["recognized_pattern"] is not None
        assert data["recognized_pattern"]["description"] == "PUSH 0x1bc2; JMP FUN_1158_16d0 - recognized as call to FUN_1158_16d0"
        assert data["recognized_pattern"]["terminator_type"] == "CALL_TERMINATOR"
        assert data["continues_after_call"] is True
        assert "0x16d0" in data["decompiled_output"]
