<?php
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
use jwa\JSONWebSignatureAndEncryptionAlgorithms;

use jwt\utils\JWTClaimSetFactory;
use jwt\RegisteredJWTClaimNames;
use jwk\impl\RSAJWKPEMPrivateKeySpecification;
use jwk\impl\RSAJWKFactory;
use jwk\JSONWebKeyPublicKeyUseValues;
use jwk\impl\RSAJWKPEMPublicKeySpecification;

use jws\JWSFactory;
use jws\impl\specs\JWS_ParamsSpecification;
use jws\impl\specs\JWS_CompactFormatSpecification;

use jwe\impl\JWEFactory;
use jwe\impl\specs\JWE_CompactFormatSpecification;
use jwe\impl\specs\JWE_ParamsSpecification;
use jwe\compression_algorithms\CompressionAlgorithmsNames;

use utils\json_types\StringOrURI;
use utils\json_types\JsonValue;

use jwk\impl\OctetSequenceJWKSpecification;
use jwk\impl\OctetSequenceJWKFactory;
use jwe\exceptions\JWEInvalidCompactFormatException;
use jwa\cryptographic_algorithms\ContentEncryptionAlgorithms_Registry;
use jwa\cryptographic_algorithms\exceptions\InvalidAuthenticationTagException;
use jwa\cryptographic_algorithms\exceptions\InvalidKeyTypeAlgorithmException;
use jwa\cryptographic_algorithms\KeyManagementAlgorithms_Registry;
use jwa\cryptographic_algorithms\key_management\rsa\PKCS1\OpenSSLPrivateDecryptStub;
use security\rsa\RSAFacade;
use security\rsa\RSAPrivateKey;
use jwk\IJWK;
use utils\Base64UrlRepresentation;
use utils\ByteUtil;
use PHPUnit\Framework\Attributes\DataProvider;
require_once __DIR__ . '/OpenSSLPrivateDecryptStub.php';

/**
 * Class JsonWebEncryptionTest
 */
final class JsonWebEncryptionTest extends \PHPUnit\Framework\TestCase
{

    public function testCreate()
    {

        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'joe',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        );

        // load server key from pem format
        $server_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_key->setId('rsa_server');
        // and sign the jws with server private key
        $alg     = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS384);
        $jws     = JWSFactory::build( new JWS_ParamsSpecification ( $server_key, $alg, $claim_set));

        $payload = $jws->toCompactSerialization();

        //load client public key
        $recipient_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key2_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RSA1_5
            )
        );

        $recipient_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $alg     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RSA1_5);
        $enc     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A256CBC_HS512);

        $jwe     = JWEFactory::build
        (
            new JWE_ParamsSpecification
            (
                $recipient_key,
                $alg,
                $enc,
                $payload
            )
        );

        // and finally encrypt it ...
        $compact_serialization = $jwe->toCompactSerialization();

        $this->assertTrue(!empty($compact_serialization));
    }

    public function testDecrypt()
    {
        // Round-trip test: sign a JWS, encrypt it as JWE, then decrypt and verify

        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'joe',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        );

        // load server key from pem format
        $server_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_key->setId('rsa_server');
        $alg     = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS384);
        $jws     = JWSFactory::build( new JWS_ParamsSpecification ( $server_key, $alg, $claim_set));
        $payload_jws = $jws->toCompactSerialization();

        // Encrypt the JWS as a JWE using RSA1_5 + A256CBC-HS512
        $recipient_pub_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key2_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RSA1_5
            )
        );

        $recipient_pub_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $alg     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RSA1_5);
        $enc     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A256CBC_HS512);
        $jwe     = JWEFactory::build(new JWE_ParamsSpecification($recipient_pub_key, $alg, $enc, $payload_jws));
        $jwe_compact_form = $jwe->toCompactSerialization();

        $this->assertTrue(!empty($jwe_compact_form));

        // Now decrypt the JWE
        $jwe_2 = JWEFactory::build
        (
            new JWE_CompactFormatSpecification
            (
                $jwe_compact_form
            )
        );

        $this->assertTrue(!is_null($jwe_2));

        $recipient_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key2_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                $jwe_2->getJOSEHeader()->getAlgorithm()->getString()
            )
        );

        $recipient_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $jwe_2->setRecipientKey($recipient_key);

        $payload_2 = $jwe_2->getPlainText();

        $this->assertTrue($payload_2 === $payload_jws);

        // Verify the inner JWS signature
        $jws_2 = JWSFactory::build(new JWS_CompactFormatSpecification($payload_2));

        $this->assertTrue(!is_null($jws_2));

        $server_pub_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );
        $server_pub_key->setId('rsa_server');
        $res = $jws_2->setKey($server_pub_key)->verify(JSONWebSignatureAndEncryptionAlgorithms::RS384);

        $this->assertTrue($res);
    }

    public function testCreateDir()
    {

        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'joe',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        );

        // load server key from pem format
        $server_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_key->setId('rsa_server');
        // and sign the jws with server private key
        $alg     = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS384);
        $jws     = JWSFactory::build( new JWS_ParamsSpecification ( $server_key, $alg, $claim_set));

        $payload = $jws->toCompactSerialization();

        //load shared key
        $shared_key =  OctetSequenceJWKFactory::build
        (
            new OctetSequenceJWKSpecification
            (
                'this_is_a_secret_key_long_enough',
                JSONWebSignatureAndEncryptionAlgorithms::Dir
            )
        );

        $shared_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('shared_key');

        $alg     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::Dir);
        $enc     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A128CBC_HS256);
        $jwe     = JWEFactory::build(new JWE_ParamsSpecification($shared_key, $alg, $enc, $payload ));

        // and finally encrypt it ...
        $compact_serialization = $jwe->toCompactSerialization();

        $this->assertTrue(!empty($compact_serialization));

        $segments = explode('.',$compact_serialization);
        // key should be empty
        $this->assertTrue(empty($segments[1]));
    }


    public function testDecryptDir()
    {
        // Round-trip test: encrypt with DIR + A128CBC-HS256, then decrypt

        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'joe',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        );

        // load server key from pem format
        $server_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_key->setId('rsa_server');
        $alg     = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS384);
        $jws     = JWSFactory::build( new JWS_ParamsSpecification ( $server_key, $alg, $claim_set));
        $payload_jws = $jws->toCompactSerialization();

        // Encrypt with DIR algorithm
        $shared_key =  OctetSequenceJWKFactory::build
        (
            new OctetSequenceJWKSpecification
            (
                'this_is_a_secret_key_long_enough',
                JSONWebSignatureAndEncryptionAlgorithms::Dir
            )
        );

        $shared_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('shared_key');

        $alg     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::Dir);
        $enc     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A128CBC_HS256);
        $jwe     = JWEFactory::build(new JWE_ParamsSpecification($shared_key, $alg, $enc, $payload_jws));
        $jwe_compact_form = $jwe->toCompactSerialization();

        $this->assertTrue(!empty($jwe_compact_form));

        // Now decrypt
        $jwe_2 = JWEFactory::build
        (
            new JWE_CompactFormatSpecification
            (
                $jwe_compact_form
            )
        );

        $this->assertTrue(!is_null($jwe_2));

        $shared_key_2 = OctetSequenceJWKFactory::build
        (
            new OctetSequenceJWKSpecification
            (
                'this_is_a_secret_key_long_enough',
                $jwe_2->getJOSEHeader()->getAlgorithm()->getString()
            )
        );

        $shared_key_2->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('shared_key');

        $jwe_2->setRecipientKey($shared_key_2);

        $payload_2 = $jwe_2->getPlainText();

        $this->assertTrue(!empty($payload_2));

        // Verify the inner JWS
        $jws_2 = JWSFactory::build( new JWS_CompactFormatSpecification ($payload_2));

        $this->assertTrue(!is_null($jws_2));

        $server_pub_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_pub_key->setId('rsa_server');
        $res = $jws_2->setKey($server_pub_key)->verify(JSONWebSignatureAndEncryptionAlgorithms::RS384);

        $this->assertTrue($res);
    }

    public function testCreateWithZip()
    {

        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'joe',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        );

        // load server key from pem format
        $server_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_key->setId('rsa_server');
        // and sign the jws with server private key
        $alg     = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS384);
        $jws     = JWSFactory::build( new JWS_ParamsSpecification ( $server_key, $alg, $claim_set));

        $payload = $jws->toCompactSerialization();

        //load client public key
        $recipient_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key2_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RSA1_5
            )
        );

        $recipient_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $alg     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RSA1_5);
        $enc     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A256CBC_HS512);
        $zip     = new JsonValue(CompressionAlgorithmsNames::Deflate );
        $jwe     = JWEFactory::build( new JWE_ParamsSpecification($recipient_key, $alg, $enc, $payload, $zip ));

        // and finally encrypt it ...
        $compact_serialization = $jwe->toCompactSerialization();

        $this->assertTrue(!empty($compact_serialization));
    }

    public function testDecryptZipped()
    {
        // Round-trip test: encrypt with RSA1_5 + A256CBC-HS512 + DEF compression, then decrypt

        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'joe',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        );

        // load server key from pem format
        $server_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_key->setId('rsa_server');
        $alg     = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS384);
        $jws     = JWSFactory::build( new JWS_ParamsSpecification ( $server_key, $alg, $claim_set));
        $payload_jws = $jws->toCompactSerialization();

        // Encrypt with compression
        $recipient_pub_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key2_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RSA1_5
            )
        );

        $recipient_pub_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $alg     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RSA1_5);
        $enc     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A256CBC_HS512);
        $zip     = new JsonValue(CompressionAlgorithmsNames::Deflate);
        $jwe     = JWEFactory::build(new JWE_ParamsSpecification($recipient_pub_key, $alg, $enc, $payload_jws, $zip));
        $jwe_compact_form = $jwe->toCompactSerialization();

        $this->assertTrue(!empty($jwe_compact_form));

        // Now decrypt
        $jwe_2 = JWEFactory::build(new JWE_CompactFormatSpecification($jwe_compact_form));

        $this->assertTrue(!is_null($jwe_2));

        $recipient_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key2_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                $jwe_2->getJOSEHeader()->getAlgorithm()->getString()
            )
        );

        $recipient_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $jwe_2->setRecipientKey($recipient_key);

        $payload_2 = $jwe_2->getPlainText();

        $this->assertTrue(!empty($payload_2));

        // Verify the inner JWS
        $jws_2 = JWSFactory::build( new JWS_CompactFormatSpecification ($payload_2));

        $this->assertTrue(!is_null($jws_2));

        $server_pub_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_pub_key->setId('rsa_server');
        $res = $jws_2->setKey($server_pub_key)->verify(JSONWebSignatureAndEncryptionAlgorithms::RS384);

        $this->assertTrue($res);
    }

    public function testEncryptDecryptRSAOAEP()
    {
        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'joe',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        );

        $server_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_key->setId('rsa_server');
        $alg     = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS384);
        $jws     = JWSFactory::build( new JWS_ParamsSpecification ( $server_key, $alg, $claim_set));
        $payload_jws = $jws->toCompactSerialization();

        // Encrypt the JWS as a JWE using RSA-OAEP + A256CBC-HS512
        $recipient_pub_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key2_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RSA_OAEP
            )
        );

        $recipient_pub_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $alg     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RSA_OAEP);
        $enc     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A256CBC_HS512);
        $jwe     = JWEFactory::build(new JWE_ParamsSpecification($recipient_pub_key, $alg, $enc, $payload_jws));
        $jwe_compact_form = $jwe->toCompactSerialization();

        $this->assertTrue(!empty($jwe_compact_form));

        // Decrypt
        $jwe_2 = JWEFactory::build(new JWE_CompactFormatSpecification($jwe_compact_form));

        $this->assertTrue(!is_null($jwe_2));

        $recipient_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key2_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                $jwe_2->getJOSEHeader()->getAlgorithm()->getString()
            )
        );

        $recipient_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $jwe_2->setRecipientKey($recipient_key);

        $payload_2 = $jwe_2->getPlainText();

        $this->assertTrue($payload_2 === $payload_jws);

        // Verify the inner JWS signature
        $jws_2 = JWSFactory::build(new JWS_CompactFormatSpecification($payload_2));

        $this->assertTrue(!is_null($jws_2));

        $server_pub_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );
        $server_pub_key->setId('rsa_server');
        $res = $jws_2->setKey($server_pub_key)->verify(JSONWebSignatureAndEncryptionAlgorithms::RS384);

        $this->assertTrue($res);
    }

    public function testEncryptDecryptRSAOAEP256()
    {
        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'joe',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        );

        $server_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_key->setId('rsa_server');
        $alg     = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS384);
        $jws     = JWSFactory::build( new JWS_ParamsSpecification ( $server_key, $alg, $claim_set));
        $payload_jws = $jws->toCompactSerialization();

        // Encrypt the JWS as a JWE using RSA-OAEP-256 + A256CBC-HS512
        $recipient_pub_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key2_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RSA_OAEP_256
            )
        );

        $recipient_pub_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $alg     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RSA_OAEP_256);
        $enc     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A256CBC_HS512);
        $jwe     = JWEFactory::build(new JWE_ParamsSpecification($recipient_pub_key, $alg, $enc, $payload_jws));
        $jwe_compact_form = $jwe->toCompactSerialization();

        $this->assertTrue(!empty($jwe_compact_form));

        // Decrypt
        $jwe_2 = JWEFactory::build(new JWE_CompactFormatSpecification($jwe_compact_form));

        $this->assertTrue(!is_null($jwe_2));

        $recipient_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key2_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                $jwe_2->getJOSEHeader()->getAlgorithm()->getString()
            )
        );

        $recipient_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $jwe_2->setRecipientKey($recipient_key);

        $payload_2 = $jwe_2->getPlainText();

        $this->assertTrue($payload_2 === $payload_jws);

        // Verify the inner JWS signature
        $jws_2 = JWSFactory::build(new JWS_CompactFormatSpecification($payload_2));

        $this->assertTrue(!is_null($jws_2));

        $server_pub_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );
        $server_pub_key->setId('rsa_server');
        $res = $jws_2->setKey($server_pub_key)->verify(JSONWebSignatureAndEncryptionAlgorithms::RS384);

        $this->assertTrue($res);
    }

    public function testEncryptDecryptA192CBCHS384()
    {
        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'joe',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        );

        $server_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_key->setId('rsa_server');
        $alg     = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS384);
        $jws     = JWSFactory::build( new JWS_ParamsSpecification ( $server_key, $alg, $claim_set));
        $payload_jws = $jws->toCompactSerialization();

        // Encrypt the JWS as a JWE using RSA1_5 + A192CBC-HS384
        $recipient_pub_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key2_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RSA1_5
            )
        );

        $recipient_pub_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $alg     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RSA1_5);
        $enc     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A192CBC_HS384);
        $jwe     = JWEFactory::build(new JWE_ParamsSpecification($recipient_pub_key, $alg, $enc, $payload_jws));
        $jwe_compact_form = $jwe->toCompactSerialization();

        $this->assertTrue(!empty($jwe_compact_form));

        // Decrypt
        $jwe_2 = JWEFactory::build(new JWE_CompactFormatSpecification($jwe_compact_form));

        $this->assertTrue(!is_null($jwe_2));

        $recipient_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key2_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                $jwe_2->getJOSEHeader()->getAlgorithm()->getString()
            )
        );

        $recipient_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $jwe_2->setRecipientKey($recipient_key);

        $payload_2 = $jwe_2->getPlainText();

        $this->assertTrue($payload_2 === $payload_jws);

        // Verify the inner JWS signature
        $jws_2 = JWSFactory::build(new JWS_CompactFormatSpecification($payload_2));

        $this->assertTrue(!is_null($jws_2));

        $server_pub_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );
        $server_pub_key->setId('rsa_server');
        $res = $jws_2->setKey($server_pub_key)->verify(JSONWebSignatureAndEncryptionAlgorithms::RS384);

        $this->assertTrue($res);
    }

    public function testEncryptDecryptGZipped()
    {
        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'joe',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        );

        $server_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_key->setId('rsa_server');
        $alg     = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS384);
        $jws     = JWSFactory::build( new JWS_ParamsSpecification ( $server_key, $alg, $claim_set));
        $payload_jws = $jws->toCompactSerialization();

        // Encrypt with GZip compression
        $recipient_pub_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key2_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RSA1_5
            )
        );

        $recipient_pub_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $alg     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RSA1_5);
        $enc     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A256CBC_HS512);
        $zip     = new JsonValue(CompressionAlgorithmsNames::GZip);
        $jwe     = JWEFactory::build(new JWE_ParamsSpecification($recipient_pub_key, $alg, $enc, $payload_jws, $zip));
        $jwe_compact_form = $jwe->toCompactSerialization();

        $this->assertTrue(!empty($jwe_compact_form));

        // Decrypt
        $jwe_2 = JWEFactory::build(new JWE_CompactFormatSpecification($jwe_compact_form));

        $this->assertTrue(!is_null($jwe_2));

        $recipient_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key2_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                $jwe_2->getJOSEHeader()->getAlgorithm()->getString()
            )
        );

        $recipient_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $jwe_2->setRecipientKey($recipient_key);

        $payload_2 = $jwe_2->getPlainText();

        $this->assertTrue(!empty($payload_2));

        // Verify the inner JWS
        $jws_2 = JWSFactory::build( new JWS_CompactFormatSpecification ($payload_2));

        $this->assertTrue(!is_null($jws_2));

        $server_pub_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_pub_key->setId('rsa_server');
        $res = $jws_2->setKey($server_pub_key)->verify(JSONWebSignatureAndEncryptionAlgorithms::RS384);

        $this->assertTrue($res);
    }

    public function testEncryptDecryptZLib()
    {
        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'joe',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        );

        $server_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_key->setId('rsa_server');
        $alg     = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS384);
        $jws     = JWSFactory::build( new JWS_ParamsSpecification ( $server_key, $alg, $claim_set));
        $payload_jws = $jws->toCompactSerialization();

        // Encrypt with ZLib compression
        $recipient_pub_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key2_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RSA1_5
            )
        );

        $recipient_pub_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $alg     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RSA1_5);
        $enc     = new  StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A256CBC_HS512);
        $zip     = new JsonValue(CompressionAlgorithmsNames::ZLib);
        $jwe     = JWEFactory::build(new JWE_ParamsSpecification($recipient_pub_key, $alg, $enc, $payload_jws, $zip));
        $jwe_compact_form = $jwe->toCompactSerialization();

        $this->assertTrue(!empty($jwe_compact_form));

        // Decrypt
        $jwe_2 = JWEFactory::build(new JWE_CompactFormatSpecification($jwe_compact_form));

        $this->assertTrue(!is_null($jwe_2));

        $recipient_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key2_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                $jwe_2->getJOSEHeader()->getAlgorithm()->getString()
            )
        );

        $recipient_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient_public_key');

        $jwe_2->setRecipientKey($recipient_key);

        $payload_2 = $jwe_2->getPlainText();

        $this->assertTrue(!empty($payload_2));

        // Verify the inner JWS
        $jws_2 = JWSFactory::build( new JWS_CompactFormatSpecification ($payload_2));

        $this->assertTrue(!is_null($jws_2));

        $server_pub_key  = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key_pem,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $server_pub_key->setId('rsa_server');
        $res = $jws_2->setKey($server_pub_key)->verify(JSONWebSignatureAndEncryptionAlgorithms::RS384);

        $this->assertTrue($res);
    }

    public function testInvalidJWECompactFormat()
    {
        $this->expectException(JWEInvalidCompactFormatException::class);

        JWEFactory::build(new JWE_CompactFormatSpecification('a.b.c'));
    }

    // ---------------------------------------------------------------------
    // Negative decrypt paths
    // ---------------------------------------------------------------------

    const DIR_SHARED_SECRET = 'this_is_a_secret_key_long_enough'; // 32 bytes = A128CBC-HS256 key size

    /**
     * @return IJWK
     */
    private static function dirSharedKey(): IJWK
    {
        $key = OctetSequenceJWKFactory::build
        (
            new OctetSequenceJWKSpecification
            (
                self::DIR_SHARED_SECRET,
                JSONWebSignatureAndEncryptionAlgorithms::Dir
            )
        );
        $key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('shared_key');
        return $key;
    }

    /**
     * dir + A128CBC-HS256 token for $plain_text
     * @param string $plain_text
     * @return string compact serialization
     */
    private static function encryptWithDir(string $plain_text): string
    {
        $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::Dir);
        $enc = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A128CBC_HS256);
        $jwe = JWEFactory::build(new JWE_ParamsSpecification(self::dirSharedKey(), $alg, $enc, $plain_text));
        return $jwe->toCompactSerialization();
    }

    /**
     * @param string $compact
     * @param IJWK $recipient_key
     * @return string
     */
    private static function decrypt(string $compact, IJWK $recipient_key): string
    {
        $jwe = JWEFactory::build(new JWE_CompactFormatSpecification($compact));
        $jwe->setRecipientKey($recipient_key);
        return $jwe->getPlainText();
    }

    /**
     * Flips one bit in the first byte of the given compact-serialization segment
     * (0 header, 1 encrypted key, 2 iv, 3 ciphertext, 4 tag).
     * @param string $compact
     * @param int $segment
     * @return string
     */
    private static function tamperSegment(string $compact, int $segment): string
    {
        $b64   = new Base64UrlRepresentation();
        $parts = explode('.', $compact);
        $raw   = $b64->decode($parts[$segment]);
        $raw[0] = chr(ord($raw[0]) ^ 0x01);
        $parts[$segment] = $b64->encode($raw);
        return implode('.', $parts);
    }

    public function testDirRoundTripBaseline()
    {
        // guards the helpers used by the negative tests below
        $compact = self::encryptWithDir('hello');
        $this->assertEquals('hello', self::decrypt($compact, self::dirSharedKey()));
    }

    public function testTamperedTagIsRejected()
    {
        $this->expectException(InvalidAuthenticationTagException::class);

        $compact = self::tamperSegment(self::encryptWithDir('hello'), 4);
        self::decrypt($compact, self::dirSharedKey());
    }

    public function testTamperedCipherTextIsRejected()
    {
        $this->expectException(InvalidAuthenticationTagException::class);

        $compact = self::tamperSegment(self::encryptWithDir('hello'), 3);
        self::decrypt($compact, self::dirSharedKey());
    }

    public function testTamperedIVIsRejected()
    {
        // the IV is covered by the authentication tag (RFC 7518 §5.2.2.1)
        $this->expectException(InvalidAuthenticationTagException::class);

        $compact = self::tamperSegment(self::encryptWithDir('hello'), 2);
        self::decrypt($compact, self::dirSharedKey());
    }

    /**
     * @param string $alg
     * @return string compact serialization encrypted for TestKeys::$public_key2_pem
     */
    private static function encryptForKey2(string $alg): string
    {
        $recipient_pub_key = RSAJWKFactory::build(new RSAJWKPEMPublicKeySpecification(TestKeys::$public_key2_pem, $alg));
        $recipient_pub_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient');

        $jwe = JWEFactory::build(new JWE_ParamsSpecification
        (
            $recipient_pub_key,
            new StringOrURI($alg),
            new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A128CBC_HS256),
            'hello'
        ));
        return $jwe->toCompactSerialization();
    }

    /**
     * @param string $alg
     * @return IJWK TestKeys::$private_key_pem, which does NOT match $public_key2_pem (encryptForKey2)
     */
    private static function wrongRecipientKey(string $alg): IJWK
    {
        $key = RSAJWKFactory::build(new RSAJWKPEMPrivateKeySpecification
        (
            TestKeys::$private_key_pem,
            RSAJWKPEMPrivateKeySpecification::WithoutPassword,
            $alg
        ));
        $key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient');
        return $key;
    }

    /**
     * @return array [alg, encrypted key of the token (null: a valid one made for another key), tag (null: the original one)]
     */
    public static function failedKeyUnwraps(): array
    {
        $cases = [];
        foreach ([
            JSONWebSignatureAndEncryptionAlgorithms::RSA1_5,
            JSONWebSignatureAndEncryptionAlgorithms::RSA_OAEP,
            JSONWebSignatureAndEncryptionAlgorithms::RSA_OAEP_256,
        ] as $alg) {
            $cases["$alg, made for another key"]     = [$alg, null, null];
            $cases["$alg, garbage"]                  = [$alg, "\x00" . str_repeat("\x5a", 255), null];
            $cases["$alg, bigger than the modulus"]  = [$alg, str_repeat("\xff", 256), null];
            $cases["$alg, shorter than the modulus"] = [$alg, str_repeat("\x5a", 100), null];
            $cases["$alg, longer than the modulus"]  = [$alg, str_repeat("\x5a", 300), null];
            // an empty tag must not match the tag computed with an empty key
            $cases["$alg, garbage and empty tag"]    = [$alg, "\x00" . str_repeat("\x5a", 255), ''];
        }
        return $cases;
    }

    /**
     * RFC 7516 §11.5: the recipient must not let the sender tell a key that could not be
     * decrypted from a wrong authentication tag.
     */
    #[DataProvider('failedKeyUnwraps')]
    public function testFailedKeyUnwrapLooksLikeABadTag(string $alg, ?string $encrypted_key, ?string $tag)
    {
        $b64   = new Base64UrlRepresentation();
        $parts = explode('.', self::encryptForKey2($alg));
        if (!is_null($encrypted_key)) $parts[1] = $b64->encode($encrypted_key);
        if (!is_null($tag)) $parts[4] = $tag;

        $this->assertFailsLikeABadTag(implode('.', $parts), self::wrongRecipientKey($alg));
    }

    /**
     * Same class, message and code as a token whose key is fine and whose tag is not.
     */
    private function assertFailsLikeABadTag(string $compact, IJWK $recipient_key): void
    {
        $errors = [];
        foreach ([
            [$compact, $recipient_key],
            [self::tamperSegment(self::encryptWithDir('hello'), 4), self::dirSharedKey()],
        ] as [$token, $key]) {
            try {
                self::decrypt($token, $key);
                $this->fail('decryption must not succeed');
            } catch (InvalidAuthenticationTagException $ex) {
                $errors[] = [get_class($ex), $ex->getMessage(), $ex->getCode(), $ex->getPrevious()];
            }
        }
        $this->assertSame($errors[1], $errors[0]);
    }

    /**
     * A128CBC-HS256 token built by hand, so that the sender can choose the content encryption key.
     */
    private static function forgeToken(string $alg, string $encrypted_key, string $cek): string
    {
        $b64    = new Base64UrlRepresentation();
        $half   = intdiv(strlen($cek), 2);
        $header = $b64->encode(sprintf('{"alg":"%s","enc":"A128CBC-HS256"}', $alg));
        $iv     = random_bytes(16);
        // a key that is too short for AES is padded: only the tag matters in that case
        $text   = openssl_encrypt('hello', 'aes-128-cbc', str_pad(substr($cek, $half), 16, "\0"), OPENSSL_RAW_DATA, $iv);
        $mac    = hash_hmac('sha256', $header . $iv . $text . pack('J', strlen($header) * 8), substr($cek, 0, $half), true);
        return implode('.', [$header, $b64->encode($encrypted_key), $b64->encode($iv), $b64->encode($text), $b64->encode(substr($mac, 0, $half))]);
    }

    private static function wrapKey(string $alg, string $cek): string
    {
        $padding = $alg === JSONWebSignatureAndEncryptionAlgorithms::RSA1_5 ? OPENSSL_PKCS1_PADDING : OPENSSL_PKCS1_OAEP_PADDING;
        openssl_public_encrypt($cek, $encrypted_key, TestKeys::$public_key_pem, $padding);
        return $encrypted_key;
    }

    public static function keyWrapAlgorithms(): array
    {
        return [
            'RSA1_5'   => [JSONWebSignatureAndEncryptionAlgorithms::RSA1_5],
            'RSA-OAEP' => [JSONWebSignatureAndEncryptionAlgorithms::RSA_OAEP],
        ];
    }

    #[DataProvider('keyWrapAlgorithms')]
    public function testSenderCannotChooseTheKeyUsedAfterAFailedUnwrap(string $alg)
    {
        // guards forgeToken(): with a key that can be decrypted, the same token is good
        $cek = random_bytes(32);
        $this->assertSame('hello', self::decrypt(self::forgeToken($alg, self::wrapKey($alg, $cek), $cek), self::wrongRecipientKey($alg)));

        // a predictable replacement key would let the sender make a valid tag, and so learn
        // from the result whether the encrypted key could be decrypted
        $garbage = "\x00" . random_bytes(255);
        $this->assertFailsLikeABadTag(self::forgeToken($alg, $garbage, str_repeat("\0", 32)), self::wrongRecipientKey($alg));
    }

    #[DataProvider('keyWrapAlgorithms')]
    public function testShortContentEncryptionKeyIsRejected(string $alg)
    {
        foreach ([1, 16, 31] as $length) {
            $cek = random_bytes($length);
            $this->assertFailsLikeABadTag(self::forgeToken($alg, self::wrapKey($alg, $cek), $cek), self::wrongRecipientKey($alg));
        }
    }

    /**
     * Trying again in PHP after OpenSSL failed makes bad padding many times slower than good
     * padding. If OpenSSL's answer is final, not even a good key is decrypted when it fails.
     */
    public function testRSA1_5IsNotTriedAgainWhenOpenSSLFails()
    {
        $alg   = JSONWebSignatureAndEncryptionAlgorithms::RSA1_5;
        $cek   = random_bytes(32);
        $token = self::forgeToken($alg, self::wrapKey($alg, $cek), $cek);
        $this->assertSame('hello', self::decrypt($token, self::wrongRecipientKey($alg)));

        OpenSSLPrivateDecryptStub::$fail = true;
        try {
            $this->assertFailsLikeABadTag($token, self::wrongRecipientKey($alg));
        } finally {
            OpenSSLPrivateDecryptStub::$fail = false;
        }
    }

    #[DataProvider('keyWrapAlgorithms')]
    public function testEncryptedKeyWithoutItsLeadingZeroIsRejected(string $alg)
    {
        $cek = random_bytes(32);
        do $encrypted_key = self::wrapKey($alg, $cek); while ($encrypted_key[0] !== "\0");

        $this->assertSame('hello', self::decrypt(self::forgeToken($alg, $encrypted_key, $cek), self::wrongRecipientKey($alg)));
        $this->assertFailsLikeABadTag(self::forgeToken($alg, substr($encrypted_key, 1), $cek), self::wrongRecipientKey($alg));
    }

    public function testTruncatedTagIsRejected()
    {
        $b64   = new Base64UrlRepresentation();
        $parts = explode('.', self::encryptWithDir('hello'));
        $tag   = $b64->decode($parts[4]);
        foreach ([0, 1, 8, strlen($tag) - 1] as $length) {
            $parts[4] = $b64->encode(substr($tag, 0, $length));
            $this->assertFailsLikeABadTag(implode('.', $parts), self::dirSharedKey());
        }
    }

    #[DataProvider('keyWrapAlgorithms')]
    public function testRSAKeysBelow2048BitsAreRejected(string $alg)
    {
        $key_pair = openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key_pair, $private_pem);
        $algorithm = KeyManagementAlgorithms_Registry::getInstance()->get($alg);
        $public    = RSAFacade::getInstance()->buildPublicKeyFromPEM(openssl_pkey_get_details($key_pair)['key']);
        $private   = RSAFacade::getInstance()->buildPrivateKeyFromPEM($private_pem);

        foreach ([fn() => $algorithm->encrypt($public, 'cek'), fn() => $algorithm->decrypt($private, str_repeat('a', 128))] as $operation) {
            try {
                $operation();
                $this->fail('a 1024 bit key must be rejected');
            } catch (InvalidKeyTypeAlgorithmException $ex) {
                $this->assertSame('len is invalid', $ex->getMessage());
            }
        }
    }

    public function testRecipientKeyThatCannotBeReadIsNotReportedAsABadTag()
    {
        // the recipient's own key is broken: that is not the sender's doing and must not be hidden
        $key = $this->createStub(RSAPrivateKey::class);
        $key->method('getFormat')->willReturn('PKCS1');
        $key->method('getEncoded')->willReturn('not a key');

        $this->expectException(InvalidKeyTypeAlgorithmException::class);
        KeyManagementAlgorithms_Registry::getInstance()->get(JSONWebSignatureAndEncryptionAlgorithms::RSA_OAEP)->decrypt($key, str_repeat('a', 256));
    }

    /**
     * Tokens made with the Python "cryptography" library for TestKeys::$private_key_pem.
     * A round trip cannot notice a wrong hash or MGF1 hash: both sides would be wrong.
     */
    public static function tokensOfAnotherLibrary(): array
    {
        return [
            'RSA1_5' => ['RSA1_5', 'eyJhbGciOiJSU0ExXzUiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.eAlSgQSSvkKWKr8GBq5TigsA9c9LTwCqZGw9oLUF_BnD3xbbWrVgQ71AutLgSBrDLvMGpfEg7S2Lkb5S0LnpzDQ5JMMiQuOGyfx6cL9MNm7439VyawixNCE1PGn1CSonqmQ4uYtSHzb_CBurtGVckt2AXHv91jXy0e9B5Kte-9-seCbIIM_2Yu8eabfW-2O_L0lwrWAvC02O7BI_lmox5fMVqUE5I-x-jEn9Mkj4AvcqhfPyKQfY-aAZtNTKeZZRt-ZSRhGLHdj0O97idCm01BkRhcsWtDDhOcdphb8QIJ-ReLuRboQ07sz0gNUvbNRluSjoO_Gpx7ypLzVARnAD9g.VuLTX6XKqITzJRuDlShSBw.PNsNDKqE33WM1lldy1qmPQjTEW7GU3GTgtxrl6LYzl0.sZMdqbw93c0Sga1w3JDp7w'],
            'RSA-OAEP' => ['RSA-OAEP', 'eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkExMjhDQkMtSFMyNTYifQ.XeU1LSGd8xZGgzNl8fannvZI1uMtOu2OndrtVeyQzBCYvxBQ7Pbss0WinQQiDigGUngPIP_KuPAMInEZifQ-Me1es04OVty0ruYzuqXyUQxUrzh5_-GCIBU6HbcclJ8OMzmSqwT0tpLaopQ3IALqIp-MnshL4rmeaeSHFQ8A0gujGfsfTz8_eCYPE0W9LF0RM04TPHnVGKX1ne9U7n9xZeLVl65tywd4wfvajqGpkR2jiESLUfhnTp2BxEp2jjXG1HRlOVLxAbp1YEcjUmJ-dvK0PlFlqBkloh26dFHoF6lYN93LY4NpudjtFHCl4X3DkpHwvkS7OOak2MVaJbOHkQ.IYMP7f60SpoelrmYxVVIaA.oqzGV9SFO38fNZlFHP_XfuKJ0dohik-L1kC4UWGEpig.mIPlHf_sPjLqF0xl9rgI2A'],
            'RSA-OAEP-256' => ['RSA-OAEP-256', 'eyJhbGciOiJSU0EtT0FFUC0yNTYiLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0.TdU8ybwpPc7e4kjrG0Pcr5rd2E0eaZ1P1aQv7NbmHqQlhoCid--0mqaw9FUrOdSNwoAmAGiD-TCxo9xe8TVKzIMU-Ub1jgQ-ibr6hB5fLKNELK0iDjBMcHwKYx3aVGc5LQFfxdYdndUAkwYCbjzqDixbfxxr9mzdgtpZLNvGnpvROVbugl-Qxj2Cr6wb0-3WZvhIKle8r7LVjcfGIE-QNaxI9LOZ6XRou_zaGwjewlENghDSV53tuge_3W7Gjamvx9eqMrQ001sea2JfzkV8NWff-ZvqXTkURKXA9vDIgpS1Lv2MugSxS0H_Gqmdwd1gURmA0KLD-nrWtu2ESBRBOg.TLwF92c-TEuRr1izNZeWRg.Ko1a6E4IOG2d5VVwU0tgluBBzTolLFbd2eWk2zeC7Co.UhN4yExmpWSl9W2LzNRN4w'],
        ];
    }

    #[DataProvider('tokensOfAnotherLibrary')]
    public function testDecryptsTokenOfAnotherLibrary(string $alg, string $compact)
    {
        $this->assertSame('made by another library', self::decrypt($compact, self::wrongRecipientKey($alg)));
    }

    public function testDecryptsWithAPasswordProtectedPrivateKey()
    {
        $alg      = JSONWebSignatureAndEncryptionAlgorithms::RSA_OAEP;
        $password = bin2hex(random_bytes(8));
        $key_pair = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $pub_pem  = openssl_pkey_get_details($key_pair)['key'];
        $this->assertTrue(openssl_pkey_export($key_pair, $private_pem, $password));
        $this->assertStringContainsString('ENCRYPTED', $private_pem);

        $public_key = RSAJWKFactory::build(new RSAJWKPEMPublicKeySpecification($pub_pem, $alg));
        $public_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient');
        $private_key = RSAJWKFactory::build(new RSAJWKPEMPrivateKeySpecification($private_pem, $password, $alg));
        $private_key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('recipient');

        $jwe = JWEFactory::build(new JWE_ParamsSpecification
        (
            $public_key,
            new StringOrURI($alg),
            new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::A128CBC_HS256),
            'hello'
        ));

        $this->assertSame('hello', self::decrypt($jwe->toCompactSerialization(), $private_key));
    }

    public function testDirAcceptsSharedKeyLongerThanEncRequires()
    {
        // Compatibility: encrypt() accepts a dir shared secret longer than the enc key
        // size and splits it in halves, so decrypt() must keep reading those tokens
        // (openstackid uses 64-byte client secrets with A128CBC-HS256 / A192CBC-HS384).
        // 47 bytes is the odd length whose halves (23 / 24) still give a valid AES key;
        // it used to round-trip with PHP deprecations and must keep round-tripping without.
        $cases = [
            [64, JSONWebSignatureAndEncryptionAlgorithms::A128CBC_HS256],
            [47, JSONWebSignatureAndEncryptionAlgorithms::A128CBC_HS256],
            [64, JSONWebSignatureAndEncryptionAlgorithms::A192CBC_HS384],
        ];

        // deprecations only: the JWK factory path has an unrelated pre-existing notice
        set_error_handler(function ($errno, $errstr, $errfile, $errline) {
            throw new \ErrorException($errstr, 0, $errno, $errfile, $errline);
        }, E_DEPRECATED | E_USER_DEPRECATED);

        try {
            foreach ($cases as [$secret_len, $enc_name]) {
                $secret = str_repeat('k', $secret_len);
                $mk = function () use ($secret) {
                    $key = OctetSequenceJWKFactory::build(new OctetSequenceJWKSpecification($secret, JSONWebSignatureAndEncryptionAlgorithms::Dir));
                    $key->setKeyUse(JSONWebKeyPublicKeyUseValues::Encryption)->setId('shared_key');
                    return $key;
                };
                $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::Dir);
                $enc = new StringOrURI($enc_name);
                $compact = JWEFactory::build(new JWE_ParamsSpecification($mk(), $alg, $enc, 'hello'))->toCompactSerialization();

                $this->assertEquals('hello', self::decrypt($compact, $mk()), sprintf('%d-byte secret / %s', $secret_len, $enc_name));
            }
        } finally {
            restore_error_handler();
        }
    }

    public function testBadLengthCEKIsRejectedAsBadTag()
    {
        // RFC 7516 §11.5: a CEK shorter than the enc algorithm needs, or of odd length
        // (what a failed RSA1_5 unwrap hands back), must end in the same
        // InvalidAuthenticationTagException as any other bad key, with no PHP notices
        // from splitting an odd-length key into float-sized halves.
        $enc = ContentEncryptionAlgorithms_Registry::getInstance()->get(JSONWebSignatureAndEncryptionAlgorithms::A128CBC_HS256);

        set_error_handler(function ($errno, $errstr, $errfile, $errline) {
            throw new \ErrorException($errstr, 0, $errno, $errfile, $errline);
        }, E_ALL);

        try {
            foreach ([16, 31, 33, 47] as $wrong_len) {
                try {
                    $enc->decrypt(random_bytes(16), random_bytes($wrong_len), random_bytes(16), 'aad', random_bytes(16));
                    $this->fail(sprintf('a %d-byte CEK must not decrypt A128CBC-HS256', $wrong_len));
                } catch (InvalidAuthenticationTagException $ex) {
                    $this->assertTrue(true);
                }
            }
        } finally {
            restore_error_handler();
        }
    }

    public function testLegacyLongIVIsRejected()
    {
        // 2.x emitted a 32-byte IV for A128CBC-HS256 (IV size = key size). 3.x uses the
        // 128-bit IV RFC 7518 §5.2 requires and must reject the old tokens, even when
        // their tag is valid, instead of silently truncating the IV.
        $this->expectException(\LengthException::class);

        $b64 = new Base64UrlRepresentation();

        // reuse a genuine protected header so the token is otherwise well formed
        $header_b64 = explode('.', self::encryptWithDir('hello'))[0];

        $cek         = self::DIR_SHARED_SECRET;
        $mac_key     = substr($cek, 0, 16);
        $iv          = random_bytes(32);
        $cipher_text = random_bytes(16);
        $aad         = $header_b64;
        $al          = ByteUtil::convert2UnsignedLongBE(strlen($aad) * 8);
        // T = first 16 octets of HMAC-SHA256(MAC_KEY, A || IV || E || AL)
        $tag = substr(hash_hmac('sha256', $aad . $iv . $cipher_text . $al, $mac_key, true), 0, 16);

        $compact = implode('.', [
            $header_b64,
            '',
            $b64->encode($iv),
            $b64->encode($cipher_text),
            $b64->encode($tag),
        ]);

        self::decrypt($compact, self::dirSharedKey());
    }
}
