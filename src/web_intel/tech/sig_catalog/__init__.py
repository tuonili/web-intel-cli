"""Modular technology signature catalog (see ``web_intel.tech.signatures``)."""
from __future__ import annotations

from . import apps, frameworks, infra, marketing, servers, services

MODULES = (infra, servers, frameworks, apps, marketing, services)

__all__ = ['MODULES', 'apps', 'frameworks', 'infra', 'marketing', 'servers', 'services']
