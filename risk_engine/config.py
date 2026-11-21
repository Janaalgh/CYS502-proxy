"""Configurable settings for the CYS502 session-hijacking Risk Engine.

The values in this file are initial project defaults. They must be reviewed
and calibrated using the team's normal-traffic and attack-test results before
being described as experimentally validated thresholds.
"""

# Number of initial chronological requests used to learn a session baseline.
BASELINE_SIZE = 5

# Detection-rule parameters (time is measured in seconds; distance in km).
PARALLEL_REUSE_WINDOW_SECONDS = 60.0
MAX_TRAVEL_SPEED_KMH = 1000.0
MIN_TRAVEL_DISTANCE_KM = 100.0

# Initial risk points assigned to each detected signal.
# The scoring module will add applicable weights and cap the result at 100.
RISK_WEIGHTS = {
    "new_ip": 15,
    "new_device_fingerprint": 20,
    "new_endpoint": 5,
    "parallel_token_reuse": 40,
    "impossible_travel": 50,
}

MAX_RISK_SCORE = 100

# Inclusive score ranges. These are starting values for calibration.
SEVERITY_THRESHOLDS = {
    "LOW": (0, 19),
    "MEDIUM": (20, 39),
    "HIGH": (40, 69),
    "CRITICAL": (70, 100),
}

# The team plan specifies that HIGH and CRITICAL findings are sent to the
# automated response component. Girl 4 should confirm the expected interface.
REVOKE_SEVERITIES = frozenset({"HIGH", "CRITICAL"})
