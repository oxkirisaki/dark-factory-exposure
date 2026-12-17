"""The spec's fixed arithmetic constants (spec §9, §11)."""
from __future__ import annotations

# Spec §9: severity floor -> days to fix.
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
# Spec §11.
EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5


def band_days(severity: int) -> int:
    """Days from open to fix-by for a severity (spec §9)."""
    for floor, days in BANDS:
        if severity >= floor:
            return days
    return 180
