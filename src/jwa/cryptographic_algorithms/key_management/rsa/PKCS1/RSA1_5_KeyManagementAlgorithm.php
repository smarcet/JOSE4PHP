<?php namespace jwa\cryptographic_algorithms\key_management\rsa\PKCS1;
/**
 * Copyright 2015 OpenStack Foundation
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
use jwa\cryptographic_algorithms\key_management\rsa\RSA_KeyManagementAlgorithm;
use jwa\JSONWebSignatureAndEncryptionAlgorithms;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\RSA\PrivateKey as RSAPrivateKeyImpl;
/**
 * Class RSA1_5_KeyManagementAlgorithm
 * @package jwa\cryptographic_algorithms\key_management\rsa\PKCS1
 */
final class RSA1_5_KeyManagementAlgorithm extends RSA_KeyManagementAlgorithm
{

    /**
     * @return string
     */
    public function getHashingAlgorithm()
    {
        return 'sha1';
    }

    /**
     * @return string
     */
    public function getName()
    {
        return JSONWebSignatureAndEncryptionAlgorithms::RSA1_5;
    }

    /**
     * phpseclib decrypts with OpenSSL and, if that fails, does it again in PHP. Where OpenSSL
     * reports bad padding (before 3.2, unless the distribution backported implicit rejection, as
     * Ubuntu did and Debian 12 did not) bad padding then takes many times longer than good
     * padding, which is all a Bleichenbacher attack needs. Call OpenSSL once and take its answer:
     * an error or, with implicit rejection, a random key. Both end in a wrong tag.
     *
     * @param RSAPrivateKeyImpl $private_key
     * @param string $enc_message
     * @return string
     */
    protected function unwrapKey(RSAPrivateKeyImpl $private_key, string $enc_message): string
    {
        // no OpenSSL extension: leave it to phpseclib, which needs its PHP engine forced in that case
        if(!function_exists('openssl_private_decrypt'))
            return parent::unwrapKey($private_key, $enc_message);

        $key = '';
        $pem = $private_key->withPassword()->toString('PKCS8');
        return openssl_private_decrypt($enc_message, $key, $pem, OPENSSL_PKCS1_PADDING) ? $key : '';
    }

    /**
     * @return int
     */
    public function getEncryptionMode()
    {
        return RSA::ENCRYPTION_PKCS1;
    }

    /**
     * @return string
     */
    public function getMGFHash()
    {
        return $this->getHashingAlgorithm();
    }

    /**
     * hash key size in bits
     * @return int
     */
    public function getHashKeyLen()
    {
        return 1;
    }
}