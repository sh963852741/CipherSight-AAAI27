"""Read and batch processed CipherSight pages."""

from .collator import collate_pages
from .pages import load_pages

__all__ = ["collate_pages", "load_pages"]
