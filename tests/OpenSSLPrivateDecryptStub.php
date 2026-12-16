<?php namespace jwa\cryptographic_algorithms\key_management\rsa\PKCS1;
/**
 * Copyright 2026 OpenStack Foundation
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * http://www.apache.org/licenses/LICENSE-2.0
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 **/
/**
 * RSA1_5_KeyManagementAlgorithm finds this function before PHP's own one because it lives in the
 * same namespace. It lets a test get the error that OpenSSL returns for bad padding on systems
 * without implicit rejection, whatever the OpenSSL version of the machine that runs the tests.
 * Load this file before the first RSA1_5 decryption.
 */
final class OpenSSLPrivateDecryptStub
{
    public static bool $fail = false;
}

function openssl_private_decrypt(string $data, &$decrypted_data, $private_key, int $padding = OPENSSL_PKCS1_PADDING): bool
{
    return !OpenSSLPrivateDecryptStub::$fail && \openssl_private_decrypt($data, $decrypted_data, $private_key, $padding);
}
