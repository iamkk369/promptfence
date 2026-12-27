"""Typed errors for the prompt injection detector.

Error messages are intentionally generic. They must never include untrusted
content text, raw source identifiers, or internal stack details.
"""


class DetectorError(Exception):
    """Base class for all detector errors."""

    error_code = "detector_error"

    def __init__(self, message: str = "Prompt injection detection failed.") -> None:
        super().__init__(message)
        self.message = message


class InvalidDetectorInputError(DetectorError):
    """Raised when the input to the detector is invalid or missing."""

    error_code = "invalid_detector_input"


class DetectorConfigurationError(DetectorError):
    """Raised when the detector is configured with invalid rules or state."""

    error_code = "detector_configuration_error"