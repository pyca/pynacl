# Copyright 2018 Donald Stufft and individual contributors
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


import pytest

import nacl.bindings as b
import nacl.exceptions as exc


def test_crypto_kx_keypair():
    public_key, secret_key = b.crypto_kx_keypair()
    public_key_2, secret_key_2 = b.crypto_kx_keypair()
    assert public_key != public_key_2
    assert secret_key != secret_key_2


@pytest.mark.parametrize("size", [31, 33])
def test_crypto_kx_invalid_seed_length(size: int):
    with pytest.raises(exc.TypeError):
        b.crypto_kx_seed_keypair(bytes(size))


def test_crypto_kx_session_keys():
    server_pk, server_sk = b.crypto_kx_seed_keypair(bytes(32))
    client_pk, client_sk = b.crypto_kx_seed_keypair(bytes(range(32)))
    server_rx, server_tx = b.crypto_kx_server_session_keys(
        server_pk, server_sk, client_pk
    )
    client_rx, client_tx = b.crypto_kx_client_session_keys(
        client_pk, client_sk, server_pk
    )
    assert client_rx == server_tx
    assert client_tx == server_rx


def test_crypto_kx_session_wrong_key_lengths():
    s_keys = b.crypto_kx_keypair()
    c_keys = b.crypto_kx_keypair()

    # TODO: should invalid argument lengths (but correct types) raise ValueError?
    with pytest.raises(exc.TypeError):
        b.crypto_kx_server_session_keys(s_keys[0][:-1], s_keys[1], c_keys[0])

    with pytest.raises(exc.TypeError):
        b.crypto_kx_client_session_keys(c_keys[0][:-1], c_keys[1], s_keys[0])

    with pytest.raises(exc.TypeError):
        b.crypto_kx_server_session_keys(s_keys[0], s_keys[1][:-1], c_keys[0])

    with pytest.raises(exc.TypeError):
        b.crypto_kx_client_session_keys(c_keys[0], c_keys[1][:-1], s_keys[0])

    with pytest.raises(exc.TypeError):
        b.crypto_kx_server_session_keys(s_keys[0], s_keys[1], c_keys[0][:-1])

    with pytest.raises(exc.TypeError):
        b.crypto_kx_client_session_keys(c_keys[0], c_keys[1], s_keys[0][:-1])
