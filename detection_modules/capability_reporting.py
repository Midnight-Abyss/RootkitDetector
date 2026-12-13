"""Explicit capability status for collectors that cannot complete."""


def capability_unavailable(module: str, error: Exception) -> dict:
    """Represent missing telemetry without implying that a host is clean."""
    return {
        "type": "CAPABILITY_UNAVAILABLE",
        "module": module,
        "source": module,
        "availability": "unavailable",
        "severity": "INFO",
        "title": f"{module} telemetry unavailable",
        "detail": (
            "The collector did not complete. This is not evidence that the host is clean. "
            f"Failure class: {type(error).__name__}."
        ),
        "fix": "Review host permissions, procfs availability and collector dependencies, then rerun.",
        "objects": [],
    }
