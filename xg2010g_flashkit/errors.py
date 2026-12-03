"""Errors that can be shown without printing credentials or protocol buffers."""


class FlashkitError(Exception):
    pass


class SafetyError(FlashkitError):
    pass


class TransportError(FlashkitError):
    pass


class PendingOperation(FlashkitError):
    """A mutation may have reached the device. Never automatically resend it."""


class UnknownHostKey(FlashkitError):
    def __init__(self, message, fingerprint):
        super().__init__(message)
        self.fingerprint = fingerprint
