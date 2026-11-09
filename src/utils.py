from enum import Enum


class Verdict(Enum):
    LOCAL = 'local'
    BLOCKED = 'blocked'
    FORWARDED = 'forwarded'
    INVALID = 'invalid'
    DROPPED = 'dropped'
