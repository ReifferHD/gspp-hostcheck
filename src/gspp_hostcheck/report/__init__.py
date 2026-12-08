"""Ausgabeformate."""
from __future__ import annotations

from typing import Callable, Dict

from ..catalog import Catalog
from ..model import Run
from .common import DISCLAIMER
from . import html, jsonout, junit, markdown, oscal, text

FORMATS: Dict[str, Callable[..., str]] = {
    "text": text.render,
    "markdown": markdown.render,
    "html": html.render,
    "json": jsonout.render,
    "oscal": oscal.render,
    "junit": junit.render,
}

EXTENSIONS = {"text": "txt", "markdown": "md", "html": "html", "json": "json", "oscal": "oscal.json", "junit": "junit.xml"}


def render(fmt: str, run: Run, catalog: Catalog, **options) -> str:
    return FORMATS[fmt](run, catalog, **options)

__all__ = ["DISCLAIMER", "FORMATS", "EXTENSIONS", "render"]
