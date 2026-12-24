"""FastAPI control plane application factory and HTTP schemas."""

from __future__ import annotations

from agent_platform.api.app import PlatformAppContainer, create_app

__all__ = ["PlatformAppContainer", "create_app"]
