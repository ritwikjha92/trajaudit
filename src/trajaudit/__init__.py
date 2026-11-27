"""trajaudit: flag reward hacking, test tampering and false claims in coding-agent trajectories."""

from .audit import Issue, Report, audit, load_trajectory

__all__ = ["Issue", "Report", "audit", "load_trajectory"]
__version__ = "0.1.0"
