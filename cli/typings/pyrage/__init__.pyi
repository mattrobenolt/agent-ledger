from collections.abc import Sequence

class ssh:  # noqa: N801
    class Recipient:
        @classmethod
        def from_str(cls, data: str) -> ssh.Recipient: ...

    class Identity:
        @classmethod
        def from_buffer(cls, data: bytes) -> ssh.Identity: ...

class x25519:  # noqa: N801
    class Recipient:
        @classmethod
        def from_str(cls, data: str) -> x25519.Recipient: ...

    class Identity:
        @classmethod
        def from_str(cls, data: str) -> x25519.Identity: ...

def encrypt(plaintext: bytes, recipients: Sequence[ssh.Recipient | x25519.Recipient]) -> bytes: ...
def decrypt(ciphertext: bytes, identities: Sequence[ssh.Identity | x25519.Identity]) -> bytes: ...
