class ConfigParseError(Exception):
    def __init__(self, file: str, line: int, message: str):
        """line: 1-based, use 0 for file-level errors (e.g. file not found)"""
        super().__init__(file, line, message)
        self.file = file
        self.line = line
        self.message = message

    def __str__(self) -> str:
        return f"{self.file}:{self.line}: {self.message}"
