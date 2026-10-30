"""Framework-independent API errors. Services raise these; the Flask layer renders them as JSON."""


class ApiError(Exception):
    def __init__(self, status, code, message, fields=None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.fields = fields or None
        self.headers = {}

    def to_dict(self):
        body = {"code": self.code, "message": self.message}
        if self.fields:
            body["fields"] = self.fields
        return {"error": body}


def bad_request(message="Invalid request", fields=None):
    return ApiError(400, "validation_error", message, fields)


def unauthorized(message="Authentication required", code="unauthorized"):
    return ApiError(401, code, message)


def forbidden(message="You do not have permission to perform this action"):
    return ApiError(403, "forbidden", message)


def not_found(what="Resource"):
    return ApiError(404, "not_found", f"{what} not found")


def conflict(message):
    return ApiError(409, "conflict", message)


def too_many(message, retry_after):
    err = ApiError(429, "rate_limited", message)
    err.headers = {"Retry-After": str(int(retry_after))}
    return err
