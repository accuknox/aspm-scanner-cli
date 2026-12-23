"""The two names the ported job code needs from the backend's base module."""
from enum import Enum


class StatusCode(Enum):
    SUBPROCESS_ERROR = 1006
    FILE_ERROR = 1009
    FIELD_VALUE_ERROR = 1013


class ModuleException(Exception):
    def __init__(self, msg, status_code):
        self.status_code = status_code
        super().__init__(msg.replace("<error>", "").replace("</error>", ""))
