# Copyright 2013 Donald Stufft and individual contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
from __future__ import annotations

from nacl import exceptions as exc
from nacl._sodium import ffi
from nacl.exceptions import ensure

_MISMATCH = "Byte sequence reports a length its buffer does not have"


def check_buffer_lengths(*values: bytes | None) -> None:
    """
    Reject a byte sequence whose ``__len__`` disagrees with its buffer.

    The lengths the bindings hand to libsodium, and the lengths they compare
    against the key, nonce and tag sizes, come from ``len()``. A ``bytes``
    subclass may override ``__len__``, while libsodium still reads from the
    buffer behind the object, so a sequence that reports more than its buffer
    holds reads past the end of it.
    """
    for value in values:
        if type(value) is bytes or not isinstance(value, bytes):
            # Exact bytes cannot misreport their length, and a value that is
            # not a byte sequence is left to the caller's own type check.
            continue

        ensure(
            len(value) == len(ffi.from_buffer(value)),
            _MISMATCH,
            raising=exc.TypeError,
        )
