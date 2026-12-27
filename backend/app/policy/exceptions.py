from app.trust.exceptions import TrustBoundaryError


class PolicyRequestError(TrustBoundaryError):
    error_code = "policy_request_error"


class InvalidPolicyRequestError(PolicyRequestError):
    error_code = "invalid_policy_request"


class InvalidOriginError(InvalidPolicyRequestError):
    error_code = "invalid_origin"


class PolicyConfigurationError(PolicyRequestError):
    error_code = "policy_configuration_error"
