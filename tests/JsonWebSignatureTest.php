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

use jwt\JOSEHeaderParam;
use jwt\JOSEHeaderTypes;
use jwt\JWTClaim;
use jwt\RegisteredJWTClaimNames;
use jwt\RegisteredJOSEHeaderNames;
use jwt\utils\JWTClaimSetFactory;
use jwt\impl\JOSEHeader;

use jwk\impl\RSAJWKPEMPrivateKeySpecification;
use jwk\impl\OctetSequenceJWKSpecification;
use jwk\impl\RSAJWKParamsPublicKeySpecification;
use jwk\RSAKeysParameters;
use jwk\JSONWebKeyParameters;
use jwk\impl\OctetSequenceJWKFactory;
use jwk\impl\RSAJWKFactory;

use jws\impl\specs\JWS_ParamsSpecification;
use jws\impl\specs\JWS_CompactFormatSpecification;
use jws\JWSFactory;
use jws\impl\JWS;
use jws\payloads\JWSPayloadFactory;

use jwk\impl\RSAJWKPEMPublicKeySpecification;

use utils\json_types\JsonValue;
use utils\json_types\StringOrURI;
use utils\Base64UrlRepresentation;
use security\rsa\RSAFacade;
use jwa\cryptographic_algorithms\DigitalSignatures_MACs_Registry;
use jwa\cryptographic_algorithms\exceptions\InvalidKeyLengthAlgorithmException;
use jwa\cryptographic_algorithms\exceptions\InvalidKeyTypeAlgorithmException;
use PHPUnit\Framework\Attributes\DataProvider;
/**
 * Class JsonWebSignatureTest
 */
final class JsonWebSignatureTest extends \PHPUnit\Framework\TestCase {

    /**
     * @throws \jwk\exceptions\InvalidJWKAlgorithm
     * @throws \jwk\exceptions\InvalidJWKType
     */
    public function testSignAndVerificationToken()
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

        $key = OctetSequenceJWKFactory::build
        (
            new OctetSequenceJWKSpecification
            (
                OctetSequenceJWKSpecification::GenerateSecret,
                JSONWebSignatureAndEncryptionAlgorithms::HS512
            )
        );

        $key->setId('sym_key');

        $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::HS512);

        $jws = JWSFactory::build
        (
            new JWS_ParamsSpecification
            (
                $key,
                $alg,
                $claim_set
            )
        );

        $compact_serialization = $jws->toCompactSerialization();

        $this->assertTrue(!is_null($jws));
        $this->assertTrue(!empty($compact_serialization));

        $jws_1 = JWSFactory::build( new JWS_CompactFormatSpecification($compact_serialization));

        $this->assertTrue(!is_null($jws_1));

        $res = $jws_1->setKey($key)->verify($alg->getString());

        $this->assertTrue($res);
    }

    /**
     * @throws \jwk\exceptions\InvalidJWKAlgorithm
     * @throws \jwk\exceptions\InvalidJWKType
     */
    public function testSignAndVerificationTokenRSA(){

        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'joe',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        )
        ;
        //load server private key.
        $key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::PS512
            )
        );

        $key->setId('server_key');

        $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::PS512);
        $jws = JWSFactory::build( new JWS_ParamsSpecification($key,$alg, $claim_set) );
        // and sign with server private key
        $compact_serialization = $jws->toCompactSerialization();

        $this->assertTrue(!is_null($jws));
        $this->assertTrue(!empty($compact_serialization));

        // then on client side, load the JWS from compact format
        $jws_1 = JWSFactory::build(new JWS_CompactFormatSpecification($compact_serialization));

        $this->assertTrue(!is_null($jws_1));

        // get the server public key from jose header ..

        $public_key =  $jws_1->getJOSEHeader()->getHeaderByName(RegisteredJOSEHeaderNames::JSONWebKey);

        $this->assertTrue(!is_null($public_key));

        $public_key = $public_key->getRawValue();
        // and re built it from params
        $public_key = RSAJWKFactory::build(new RSAJWKParamsPublicKeySpecification($public_key[RSAKeysParameters::Modulus],
                                                                                  $public_key[RSAKeysParameters::Exponent],
                                                                                  $public_key[JSONWebKeyParameters::Algorithm],
                                                                                  $public_key[JSONWebKeyParameters::PublicKeyUse]));

        //set the server public key and then proceed to verify signature

        $res = $jws_1->setKey($public_key)->verify($alg->getString());

        $this->assertTrue($res);
    }


    /**
     * @throws \jwk\exceptions\InvalidJWKAlgorithm
     * @throws \jwk\exceptions\InvalidJWKType
     */
    public function testSignAndVerificationTokenRSAUnicode()
    {

        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'セバスチャン',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        );
        //load server private key.
        $key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::PS512
            )
        );

        $key->setId('server_key');
        $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::PS512);
        $jws = JWSFactory::build( new JWS_ParamsSpecification($key,$alg, $claim_set) );
        // and sign with server private key
        $compact_serialization = $jws->toCompactSerialization();

        $this->assertTrue(!is_null($jws));
        $this->assertTrue(!empty($compact_serialization));

        // then on client side, load the JWS from compact format
        $jws_1 = JWSFactory::build
        (
            new JWS_CompactFormatSpecification
            (
                $compact_serialization
            )
        );

        $this->assertTrue(!is_null($jws_1));

        // get the server public key from jose header ..

        $public_key =  $jws_1->getJOSEHeader()->getHeaderByName(RegisteredJOSEHeaderNames::JSONWebKey);

        $this->assertTrue(!is_null($public_key));

        $public_key = $public_key->getRawValue();
        // and re built it from params
        $public_key = RSAJWKFactory::build
        (
            new RSAJWKParamsPublicKeySpecification
            (
                $public_key[RSAKeysParameters::Modulus],
                $public_key[RSAKeysParameters::Exponent],
                $public_key[JSONWebKeyParameters::Algorithm],
                $public_key[JSONWebKeyParameters::PublicKeyUse]
            )
        );

        //set the server public key and then proceed to verify signature

        $res = $jws_1->setKey($public_key)->verify($alg->getString());

        $this->assertTrue($res);

        $this->assertTrue($jws_1->getClaimSet()->getIssuer()->getString() === 'セバスチャン');
    }

    /**
     * @throws \jwk\exceptions\InvalidJWKAlgorithm
     * @throws \jwk\exceptions\InvalidJWKType
     * @throws \jws\exceptions\JWSInvalidJWKException
     * @throws \jws\exceptions\JWSInvalidPayloadException
     * @throws \jws\exceptions\JWSNotSupportedAlgorithm
     */
    public function testSignAndVerificationRS256WithPass(){

        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'セバスチャン',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
                'groups'                                => array('admin', 'sudo', 'devs')
            )
        );

        //load server private key rs256 with password
        $key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_with_pass_rs256,
               "1qaz2wsx",
                JSONWebSignatureAndEncryptionAlgorithms::RS256
            )
        );

        $key->setId('server_key');
        $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS256);
        $jws = JWSFactory::build( new JWS_ParamsSpecification($key,$alg, $claim_set) );
        // and sign with server private key
        $compact_serialization = $jws->toCompactSerialization();

        $this->assertTrue(!is_null($jws));
        $this->assertTrue(!empty($compact_serialization));

        // then on client side, load the JWS from compact format
        $jws_1 = JWSFactory::build
        (
            new JWS_CompactFormatSpecification
            (
                $compact_serialization
            )
        );

        $this->assertTrue(!is_null($jws_1));

        // get the server public key from jose header ..

        $public_key =  $jws_1->getJOSEHeader()->getHeaderByName(RegisteredJOSEHeaderNames::JSONWebKey);

        $this->assertTrue(!is_null($public_key));

        $public_key = $public_key->getRawValue();
        // and re built it from params
        $public_key = RSAJWKFactory::build
        (
            new RSAJWKParamsPublicKeySpecification
            (
                $public_key[RSAKeysParameters::Modulus],
                $public_key[RSAKeysParameters::Exponent],
                $public_key[JSONWebKeyParameters::Algorithm],
                $public_key[JSONWebKeyParameters::PublicKeyUse]
            )
        );

        //set the server public key and then proceed to verify signature

        $res = $jws_1->setKey($public_key)->verify($alg->getString());

        $this->assertTrue($res);

        $this->assertTrue($jws_1->getClaimSet()->getIssuer()->getString() === 'セバスチャン');
    }

    public function testSignAndVerificationHS256()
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

        $key = OctetSequenceJWKFactory::build
        (
            new OctetSequenceJWKSpecification
            (
                OctetSequenceJWKSpecification::GenerateSecret,
                JSONWebSignatureAndEncryptionAlgorithms::HS256
            )
        );

        $key->setId('sym_key');

        $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::HS256);

        $jws = JWSFactory::build
        (
            new JWS_ParamsSpecification
            (
                $key,
                $alg,
                $claim_set
            )
        );

        $compact_serialization = $jws->toCompactSerialization();

        $this->assertTrue(!is_null($jws));
        $this->assertTrue(!empty($compact_serialization));

        $jws_1 = JWSFactory::build( new JWS_CompactFormatSpecification($compact_serialization));

        $this->assertTrue(!is_null($jws_1));

        $res = $jws_1->setKey($key)->verify($alg->getString());

        $this->assertTrue($res);
    }

    public function testSignAndVerificationHS384()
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

        $key = OctetSequenceJWKFactory::build
        (
            new OctetSequenceJWKSpecification
            (
                OctetSequenceJWKSpecification::GenerateSecret,
                JSONWebSignatureAndEncryptionAlgorithms::HS384
            )
        );

        $key->setId('sym_key');

        $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::HS384);

        $jws = JWSFactory::build
        (
            new JWS_ParamsSpecification
            (
                $key,
                $alg,
                $claim_set
            )
        );

        $compact_serialization = $jws->toCompactSerialization();

        $this->assertTrue(!is_null($jws));
        $this->assertTrue(!empty($compact_serialization));

        $jws_1 = JWSFactory::build( new JWS_CompactFormatSpecification($compact_serialization));

        $this->assertTrue(!is_null($jws_1));

        $res = $jws_1->setKey($key)->verify($alg->getString());

        $this->assertTrue($res);
    }

    public function testSignAndVerificationRS384()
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

        $key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::RS384
            )
        );

        $key->setId('server_key');

        $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS384);
        $jws = JWSFactory::build( new JWS_ParamsSpecification($key, $alg, $claim_set) );
        $compact_serialization = $jws->toCompactSerialization();

        $this->assertTrue(!is_null($jws));
        $this->assertTrue(!empty($compact_serialization));

        $jws_1 = JWSFactory::build(new JWS_CompactFormatSpecification($compact_serialization));

        $this->assertTrue(!is_null($jws_1));

        $public_key = $jws_1->getJOSEHeader()->getHeaderByName(RegisteredJOSEHeaderNames::JSONWebKey);
        $this->assertTrue(!is_null($public_key));

        $public_key = $public_key->getRawValue();
        $public_key = RSAJWKFactory::build(new RSAJWKParamsPublicKeySpecification($public_key[RSAKeysParameters::Modulus],
                                                                                  $public_key[RSAKeysParameters::Exponent],
                                                                                  $public_key[JSONWebKeyParameters::Algorithm],
                                                                                  $public_key[JSONWebKeyParameters::PublicKeyUse]));

        $res = $jws_1->setKey($public_key)->verify($alg->getString());

        $this->assertTrue($res);
    }

    public function testSignAndVerificationRS512()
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

        $key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::RS512
            )
        );

        $key->setId('server_key');

        $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::RS512);
        $jws = JWSFactory::build( new JWS_ParamsSpecification($key, $alg, $claim_set) );
        $compact_serialization = $jws->toCompactSerialization();

        $this->assertTrue(!is_null($jws));
        $this->assertTrue(!empty($compact_serialization));

        $jws_1 = JWSFactory::build(new JWS_CompactFormatSpecification($compact_serialization));

        $this->assertTrue(!is_null($jws_1));

        $public_key = $jws_1->getJOSEHeader()->getHeaderByName(RegisteredJOSEHeaderNames::JSONWebKey);
        $this->assertTrue(!is_null($public_key));

        $public_key = $public_key->getRawValue();
        $public_key = RSAJWKFactory::build(new RSAJWKParamsPublicKeySpecification($public_key[RSAKeysParameters::Modulus],
                                                                                  $public_key[RSAKeysParameters::Exponent],
                                                                                  $public_key[JSONWebKeyParameters::Algorithm],
                                                                                  $public_key[JSONWebKeyParameters::PublicKeyUse]));

        $res = $jws_1->setKey($public_key)->verify($alg->getString());

        $this->assertTrue($res);
    }

    public function testSignAndVerificationPS256()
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

        $key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::PS256
            )
        );

        $key->setId('server_key');

        $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::PS256);
        $jws = JWSFactory::build( new JWS_ParamsSpecification($key, $alg, $claim_set) );
        $compact_serialization = $jws->toCompactSerialization();

        $this->assertTrue(!is_null($jws));
        $this->assertTrue(!empty($compact_serialization));

        $jws_1 = JWSFactory::build(new JWS_CompactFormatSpecification($compact_serialization));

        $this->assertTrue(!is_null($jws_1));

        $public_key = $jws_1->getJOSEHeader()->getHeaderByName(RegisteredJOSEHeaderNames::JSONWebKey);
        $this->assertTrue(!is_null($public_key));

        $public_key = $public_key->getRawValue();
        $public_key = RSAJWKFactory::build(new RSAJWKParamsPublicKeySpecification($public_key[RSAKeysParameters::Modulus],
                                                                                  $public_key[RSAKeysParameters::Exponent],
                                                                                  $public_key[JSONWebKeyParameters::Algorithm],
                                                                                  $public_key[JSONWebKeyParameters::PublicKeyUse]));

        $res = $jws_1->setKey($public_key)->verify($alg->getString());

        $this->assertTrue($res);
    }

    public function testSignAndVerificationPS384()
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

        $key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::PS384
            )
        );

        $key->setId('server_key');

        $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::PS384);
        $jws = JWSFactory::build( new JWS_ParamsSpecification($key, $alg, $claim_set) );
        $compact_serialization = $jws->toCompactSerialization();

        $this->assertTrue(!is_null($jws));
        $this->assertTrue(!empty($compact_serialization));

        $jws_1 = JWSFactory::build(new JWS_CompactFormatSpecification($compact_serialization));

        $this->assertTrue(!is_null($jws_1));

        $public_key = $jws_1->getJOSEHeader()->getHeaderByName(RegisteredJOSEHeaderNames::JSONWebKey);
        $this->assertTrue(!is_null($public_key));

        $public_key = $public_key->getRawValue();
        $public_key = RSAJWKFactory::build(new RSAJWKParamsPublicKeySpecification($public_key[RSAKeysParameters::Modulus],
                                                                                  $public_key[RSAKeysParameters::Exponent],
                                                                                  $public_key[JSONWebKeyParameters::Algorithm],
                                                                                  $public_key[JSONWebKeyParameters::PublicKeyUse]));

        $res = $jws_1->setKey($public_key)->verify($alg->getString());

        $this->assertTrue($res);
    }

    public function testVerifyWithWrongKeyFails()
    {
        $claim_set = JWTClaimSetFactory::build
        (
            array
            (
                RegisteredJWTClaimNames::Issuer         => 'joe',
                RegisteredJWTClaimNames::ExpirationTime => 1300819380,
                "http://example.com/is_root"            => true,
            )
        );

        // Sign with key1
        $key = RSAJWKFactory::build
        (
            new RSAJWKPEMPrivateKeySpecification
            (
                TestKeys::$private_key_pem,
                RSAJWKPEMPrivateKeySpecification::WithoutPassword,
                JSONWebSignatureAndEncryptionAlgorithms::PS512
            )
        );

        $key->setId('server_key');

        $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::PS512);
        $jws = JWSFactory::build( new JWS_ParamsSpecification($key, $alg, $claim_set) );
        $compact_serialization = $jws->toCompactSerialization();

        // Parse and try to verify with key2's public key (wrong key)
        $jws_1 = JWSFactory::build(new JWS_CompactFormatSpecification($compact_serialization));

        $wrong_key = RSAJWKFactory::build
        (
            new RSAJWKPEMPublicKeySpecification
            (
                TestKeys::$public_key2_pem,
                JSONWebSignatureAndEncryptionAlgorithms::PS512
            )
        );

        // Use same kid to bypass kid-mismatch guard
        $wrong_key->setId('server_key');

        $res = $jws_1->setKey($wrong_key)->verify($alg->getString());

        $this->assertFalse($res);
    }

    /**
     * Tokens made with PyJWT and TestKeys::$private_key_pem.
     * A round trip cannot notice a wrong hash or MGF1 hash: both sides would be wrong.
     */
    public static function tokensOfAnotherLibrary(): array
    {
        return [
            'RS256' => ['RS256', 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJqb2UiLCJzdWIiOiJpbnRlcm9wIiwiaWF0IjoxMzAwODE5MzgwLCJleHAiOjEzMDA4MTkzODF9.h-FT58DsLdafDDUu-6CNzG6haFmksZdFzXFytL3AfV05U-xafBikvDJJcy9kTxKbd8dWGpUCSyFYZaVTsCWT9ci6hQu39tBKVMxfhGamvgKVeLtl0WkoTxHKrLrjDVwEOXV3dW3-CymjwVBs_kiv4omo6sJvEky08FMhrzYJvsVptuONZLtpijDtn7rsFM-EW7_kw_8GuiqFeafygr89Kc2be5u7bs4yMxEidTo_F8yZX8fmW63gUAPTUdudkInKIdUUNYRuOpc4QzWrZHX69uMjDRGsV_zLrEeoINur0if3WrOAoS72FJDCwlnGxo41YCpY2Z7tamRUtGRdNnAVVw'],
            'RS384' => ['RS384', 'eyJhbGciOiJSUzM4NCIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJqb2UiLCJzdWIiOiJpbnRlcm9wIiwiaWF0IjoxMzAwODE5MzgwLCJleHAiOjEzMDA4MTkzODF9.hx_H4OXeG4MA_7jy4JrL1_XjR9JfwY9fNElrFwQDURxP-4abf3f7vlSNTo0Ouma6-YaEukTkJP4Ow-_oI3aqsy5TajQT1D-60CJduTMBJMiinRwPPR6F6-vIBhISLj7PQXCmZCszOj5SwCtjAR00eQSgEr615rad1ZkOkRKfXit1QwK1Cop5YuUPOocP8hx3Rag2ytk8BB7EX5VNEeSv-i5KWNp3UtlhFp3MqsEULLeLZlJJJ5rztEi4Yxn57m8kyQJKG6QVHlFO3_DPVa0OuUdOUGbKdiCKBMT9ZQQl5Lmobo5uzUWHUKRGO-14I8dRN9lMbVQLX3RUpo3KsaDYfA'],
            'RS512' => ['RS512', 'eyJhbGciOiJSUzUxMiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJqb2UiLCJzdWIiOiJpbnRlcm9wIiwiaWF0IjoxMzAwODE5MzgwLCJleHAiOjEzMDA4MTkzODF9.Rs_wOAfPQnjiakoTDmzevs1mZbOZhb3wv0RxukyrPS3svk520mrhT6nefK1rGPz1CObGXJnr-BfKUrWlYe2bEtYliQNWAaPj7YnHWZSGNKiwgKHoAnZoADq-J25_bgPenZd4HwEEEITwBkCBuFQYmhJn4TkjtzZQt9Wk7hoQkzxFLD9kgXTNSf7nkD3Eg7iXzZRQ6BOiiimEFo7ERMrWelzQBdn7Aelj4pCuE2YOn6J7J9H0p51XBXNTzkRg9q1YvS3vR4CLziONgAgmZkmig0tsBv7IrBiohyBbhNnqfPz6uVqi703Qk75YVjZ0fIkX1Lk6dF3ZHtx6pry4NASFXg'],
            'PS256' => ['PS256', 'eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJqb2UiLCJzdWIiOiJpbnRlcm9wIiwiaWF0IjoxMzAwODE5MzgwLCJleHAiOjEzMDA4MTkzODF9.bgpad2gAOUeXaxOUgo4YpLSL7UPXmUaF6enU4UTYpRyq2vMTvidcGMPMcqWbbdAhPepj_FKNdaRky0MqYypFHCc1BitfmtzMNDmzGu-M_JzxTrE5utrzkUJcpE9Wuf1f0llR2OWuTjRfga8njTEQznCnzVcd-P-VZ9HcJCdhVs3U6MWgaH_-7JkRuPLteLRwYNbyW_yklVfgr34akt2XMNma6aOF-X4fu0EcgK9tJNic2LADTpLfVea93TkAIzeArTH4L8ALKhzrzcUgXBAtpxmVzsNySbiC4B-nwAP6zeRWvDyafgu5VG1DWLuVSWmATbN7fZ7__V4KAy-hlOOcUQ'],
            'PS384' => ['PS384', 'eyJhbGciOiJQUzM4NCIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJqb2UiLCJzdWIiOiJpbnRlcm9wIiwiaWF0IjoxMzAwODE5MzgwLCJleHAiOjEzMDA4MTkzODF9.fPIyyzhqvgfddTL16fJGNdHRK5rzhiXVgh3TLgP5jXJ5URW7NylPhoz3rE6q0wwnu_Biqn6woqpKeBDuD22xF7IpZ_N1rbGhTv5jY19h3mM0gXORnelOpnra6oiSbFP1XgEJq6VaqEHk0DBFJ7UaJse4BGLROlOtAoTKc4zU8f0eNh50wrLXG5zazs47817riIKLLK4PqQcLqpTpVQ-ypGSzzdq6nOzr3GFwfmLNqkmPK9ckSrimGZx7mG7ldz34MHEvYlkKdcjUUR3RCSYtGwsfNclRUMYGIM-eEPrdaoW3qH1DQGfrl6C5ObnCtw_SUqSl0sd5Md0b_xE7xSHU0A'],
            'PS512' => ['PS512', 'eyJhbGciOiJQUzUxMiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJqb2UiLCJzdWIiOiJpbnRlcm9wIiwiaWF0IjoxMzAwODE5MzgwLCJleHAiOjEzMDA4MTkzODF9.PecuAHeyMfcGWHcHGt5f26vgpbbHvCfkBYUgV6sttQql616F6LNESYRxBOd51hOwTGbeSAIFNCYsmrOrdtXxj8qTbwMMxgIQ4TBrAmoTs0efA2hMpSsx_4qND6T0juChtbxKJAfqSI7BeH6B8Sc60qgHGQJKytEf2jqNKAQTo00hga7S7utEniIsmlenThplICfBKOf3_spS2DPP1telN84ZKbHBUf_j4YQxxyhMGioTnikRMTWuQhjhkMM4qsjGAHVvXYzLeJ4rY3QjRt-NjEB4s4xaqYUxbnVp2S1gvYo5ATJldjmfJUNEv2v9Ovln5jMqMzEnkz67wmaD0YgA1Q'],
        ];
    }

    #[DataProvider('tokensOfAnotherLibrary')]
    public function testVerifiesTokenOfAnotherLibrary(string $alg, string $compact)
    {
        $key = RSAJWKFactory::build(new RSAJWKPEMPublicKeySpecification(TestKeys::$public_key_pem, $alg));
        $key->setId('k');
        $this->assertTrue(JWSFactory::build(new JWS_CompactFormatSpecification($compact))->setKey($key)->verify($alg));
    }

    public static function hmacAlgorithms(): array
    {
        return [
            'HS256' => [JSONWebSignatureAndEncryptionAlgorithms::HS256],
            'HS384' => [JSONWebSignatureAndEncryptionAlgorithms::HS384],
            'HS512' => [JSONWebSignatureAndEncryptionAlgorithms::HS512],
        ];
    }

    #[DataProvider('hmacAlgorithms')]
    public function testHMACRejectsAnotherSecretAndAChangedToken(string $alg)
    {
        $key       = OctetSequenceJWKFactory::build(new OctetSequenceJWKSpecification(str_repeat('a', 64), $alg))->setId('k');
        $other_key = OctetSequenceJWKFactory::build(new OctetSequenceJWKSpecification(str_repeat('b', 64), $alg))->setId('k');
        $compact   = self::sign($key, $alg, 'joe');
        $verify    = fn(string $compact, $key) => JWSFactory::build(new JWS_CompactFormatSpecification($compact))->setKey($key)->verify($alg);

        $this->assertTrue($verify($compact, $key));
        $this->assertFalse($verify($compact, $other_key), 'another secret');

        [$header, $payload, $signature] = explode('.', $compact);
        $other_payload = explode('.', self::sign($key, $alg, 'eve'))[1];
        $this->assertFalse($verify("$header.$other_payload.$signature", $key), 'payload of another token');

        $b64    = new Base64UrlRepresentation();
        $raw    = $b64->decode($signature);
        $raw[0] = chr(ord($raw[0]) ^ 0x01);
        $this->assertFalse($verify("$header.$payload." . $b64->encode($raw), $key), 'one bit of the signature');
        $this->assertFalse($verify("$header.$payload." . $b64->encode(substr($b64->decode($signature), 0, 8)), $key), 'truncated signature');
        $this->assertFalse($verify("$header.$payload.", $key), 'empty signature');
    }

    public function testJWKHeaderHasNoPrivateParameters()
    {
        $alg = JSONWebSignatureAndEncryptionAlgorithms::RS256;
        $key = RSAJWKFactory::build(new RSAJWKPEMPrivateKeySpecification(TestKeys::$private_key_pem, RSAJWKPEMPrivateKeySpecification::WithoutPassword, $alg));
        $key->setId('k');

        $header = json_decode((new Base64UrlRepresentation())->decode(explode('.', self::sign($key, $alg, 'joe'))[0]), true);

        $this->assertNotEmpty($header['jwk']['n']);
        $this->assertNotEmpty($header['jwk']['e']);
        $this->assertSame([], array_intersect(['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'], array_keys($header['jwk'])));
    }

    private static function sign($key, string $alg, string $issuer): string
    {
        $claim_set = JWTClaimSetFactory::build([RegisteredJWTClaimNames::Issuer => $issuer, RegisteredJWTClaimNames::ExpirationTime => 1300819380]);
        return JWSFactory::build(new JWS_ParamsSpecification($key, new StringOrURI($alg), $claim_set))->toCompactSerialization();
    }

    #[DataProvider('tokensOfAnotherLibrary')]
    public function testRSARejectsAnEmptyOrChangedSignature(string $alg, string $compact)
    {
        $key = RSAJWKFactory::build(new RSAJWKPEMPublicKeySpecification(TestKeys::$public_key_pem, $alg));
        $key->setId('k');
        $b64 = new Base64UrlRepresentation();
        [$header, $payload, $signature] = explode('.', $compact);
        $raw    = $b64->decode($signature);
        $raw[9] = chr(ord($raw[9]) ^ 0x01);

        foreach (['empty' => '', 'one bit changed' => $b64->encode($raw)] as $case => $other_signature) {
            $jws = JWSFactory::build(new JWS_CompactFormatSpecification("$header.$payload.$other_signature"));
            $this->assertFalse($jws->setKey($key)->verify($alg), $case);
        }
    }

    public function testRSAKeysBelow2048BitsCannotSignOrVerify()
    {
        $key_pair = openssl_pkey_new(['private_key_bits' => 1024, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        openssl_pkey_export($key_pair, $private_pem);
        $algorithm = DigitalSignatures_MACs_Registry::getInstance()->get(JSONWebSignatureAndEncryptionAlgorithms::RS256);
        $public    = RSAFacade::getInstance()->buildPublicKeyFromPEM(openssl_pkey_get_details($key_pair)['key']);
        $private   = RSAFacade::getInstance()->buildPrivateKeyFromPEM($private_pem);
        openssl_sign('message', $signature, $key_pair, OPENSSL_ALGO_SHA256);

        foreach ([fn() => $algorithm->sign($private, 'message'), fn() => $algorithm->verify($public, 'message', $signature)] as $operation) {
            try {
                $operation();
                $this->fail('a 1024 bit key must be rejected');
            } catch (InvalidKeyLengthAlgorithmException | InvalidKeyTypeAlgorithmException $ex) {
                $this->assertNull($ex->getPrevious());
            }
        }
    }

    /**
     * An explicitly typed JWT (RFC 8725 §3.11) keeps its "typ" and its claim set through
     * sign, serialize, parse and verify.
     * @throws \jwk\exceptions\InvalidJWKAlgorithm
     * @throws \jwk\exceptions\InvalidJWKType
     */
    public function testSignAndVerificationTokenWithExplicitType()
    {
        $key = OctetSequenceJWKFactory::build
        (
            new OctetSequenceJWKSpecification
            (
                OctetSequenceJWKSpecification::GenerateSecret,
                JSONWebSignatureAndEncryptionAlgorithms::HS256
            )
        );

        $alg = new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::HS256);

        foreach (['at+jwt', 'secevent+jwt', 'application/at+jwt', 'jwt'] as $typ) {

            $jws = JWSFactory::build
            (
                new JWS_ParamsSpecification
                (
                    $key,
                    $alg,
                    JWTClaimSetFactory::build([RegisteredJWTClaimNames::Issuer => 'joe'])
                )
            );

            $jws->getJOSEHeader()->addHeader(new JOSEHeaderParam(RegisteredJOSEHeaderNames::Type, new StringOrURI($typ)));

            $compact_serialization = $jws->toCompactSerialization();

            $this->assertSame($typ, $this->decodeHeader($compact_serialization)[RegisteredJOSEHeaderNames::Type]);

            $jws_1 = JWSFactory::build(new JWS_CompactFormatSpecification($compact_serialization));

            $this->assertSame($typ, $jws_1->getJOSEHeader()->getType()->getString());
            $this->assertSame('joe', $jws_1->getClaimSet()->getIssuer()->getString());
            $this->assertTrue($jws_1->setKey($key)->verify($alg->getString()));
        }
    }

    /**
     * "typ" is optional (RFC 7519 §5.1): a received JWS without it is read as a claim set and its
     * header is left untouched, since the header is part of the signing input.
     * @throws \jwk\exceptions\InvalidJWKAlgorithm
     * @throws \jwk\exceptions\InvalidJWKType
     */
    public function testParseAndVerificationTokenWithoutType()
    {
        $secret = str_repeat('k', 64);

        $key = OctetSequenceJWKFactory::build
        (
            new OctetSequenceJWKSpecification
            (
                $secret,
                JSONWebSignatureAndEncryptionAlgorithms::HS256
            )
        );

        $b64       = new Base64UrlRepresentation();
        $e_header  = $b64->encode(json_encode([RegisteredJOSEHeaderNames::Algorithm => JSONWebSignatureAndEncryptionAlgorithms::HS256]));
        $e_payload = $b64->encode(json_encode([RegisteredJWTClaimNames::Issuer => 'joe']));
        $signature = $b64->encode(hash_hmac('sha256', $e_header.'.'.$e_payload, $secret, true));

        $jws = JWSFactory::build(new JWS_CompactFormatSpecification($e_header.'.'.$e_payload.'.'.$signature));

        $this->assertNull($jws->getJOSEHeader()->getType());
        $this->assertSame('joe', $jws->getClaimSet()->getIssuer()->getString());
        $this->assertTrue($jws->setKey($key)->verify(JSONWebSignatureAndEncryptionAlgorithms::HS256));
    }

    /**
     * A JWS built from a header without "typ" still defaults to "JWT".
     * @throws \jwk\exceptions\InvalidJWKAlgorithm
     * @throws \jwk\exceptions\InvalidJWKType
     */
    public function testBuildTokenWithoutTypeDefaultsToJWT()
    {
        $key = OctetSequenceJWKFactory::build
        (
            new OctetSequenceJWKSpecification
            (
                OctetSequenceJWKSpecification::GenerateSecret,
                JSONWebSignatureAndEncryptionAlgorithms::HS256
            )
        );

        $jws = JWS::fromHeaderClaimsAndSignature
        (
            new JOSEHeader(new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::HS256)),
            JWSPayloadFactory::build(JWTClaimSetFactory::build([RegisteredJWTClaimNames::Issuer => 'joe']))
        );

        $compact_serialization = $jws->setKey($key)->toCompactSerialization();

        $this->assertSame(JOSEHeaderTypes::JWT, $this->decodeHeader($compact_serialization)[RegisteredJOSEHeaderNames::Type]);

        $jws_1 = JWSFactory::build(new JWS_CompactFormatSpecification($compact_serialization));

        $this->assertSame('joe', $jws_1->getClaimSet()->getIssuer()->getString());
        $this->assertTrue($jws_1->setKey($key)->verify(JSONWebSignatureAndEncryptionAlgorithms::HS256));
    }

    public function testIsJWTType()
    {
        $this->assertTrue(JOSEHeaderTypes::isJWT(null));

        foreach (['JWT', 'jwt', 'application/jwt', 'Application/JWT', 'at+jwt', 'application/at+jwt', 'secevent+JWT'] as $typ)
            $this->assertTrue(JOSEHeaderTypes::isJWT(new StringOrURI($typ)), $typ);

        foreach (['JOSE', 'JOSE+JSON', 'application/json', 'jwt+json', 'notjwt'] as $typ)
            $this->assertFalse(JOSEHeaderTypes::isJWT(new StringOrURI($typ)), $typ);
    }

    /**
     * A JWS with a raw (non JSON) payload and no "typ" keeps the payload raw through
     * sign, serialize, parse and verify.
     * @throws \jwk\exceptions\InvalidJWKAlgorithm
     * @throws \jwk\exceptions\InvalidJWKType
     */
    public function testSignAndVerificationRawPayloadWithoutType()
    {
        $key = OctetSequenceJWKFactory::build
        (
            new OctetSequenceJWKSpecification
            (
                OctetSequenceJWKSpecification::GenerateSecret,
                JSONWebSignatureAndEncryptionAlgorithms::HS256
            )
        );

        $jws = JWS::fromHeaderClaimsAndSignature
        (
            new JOSEHeader(new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::HS256)),
            JWSPayloadFactory::build('hello')
        );

        $compact_serialization = $jws->setKey($key)->toCompactSerialization();

        $this->assertArrayNotHasKey(RegisteredJOSEHeaderNames::Type, $this->decodeHeader($compact_serialization));
        $this->assertSame('hello', (new Base64UrlRepresentation())->decode(explode('.', $compact_serialization)[1]));

        $jws_1 = JWSFactory::build(new JWS_CompactFormatSpecification($compact_serialization));

        $this->assertNull($jws_1->getClaimSet());
        $this->assertTrue($jws_1->getPayload()->isRaw());
        $this->assertSame('hello', $jws_1->getPayload()->getRaw());
        $this->assertTrue($jws_1->setKey($key)->verify(JSONWebSignatureAndEncryptionAlgorithms::HS256));
    }

    /**
     * A received JWS without "typ" whose payload is not a JSON object is read as a raw payload.
     * @throws \jwk\exceptions\InvalidJWKAlgorithm
     * @throws \jwk\exceptions\InvalidJWKType
     */
    public function testParseAndVerificationRawPayloadWithoutType()
    {
        $secret = str_repeat('k', 64);

        $key = OctetSequenceJWKFactory::build
        (
            new OctetSequenceJWKSpecification
            (
                $secret,
                JSONWebSignatureAndEncryptionAlgorithms::HS256
            )
        );

        $b64 = new Base64UrlRepresentation();

        foreach (['hello', '["a","b"]', '42'] as $raw) {
            $e_header  = $b64->encode(json_encode([RegisteredJOSEHeaderNames::Algorithm => JSONWebSignatureAndEncryptionAlgorithms::HS256]));
            $e_payload = $b64->encode($raw);
            $signature = $b64->encode(hash_hmac('sha256', $e_header.'.'.$e_payload, $secret, true));

            $jws = JWSFactory::build(new JWS_CompactFormatSpecification($e_header.'.'.$e_payload.'.'.$signature));

            $this->assertNull($jws->getClaimSet(), $raw);
            $this->assertSame($raw, $jws->getPayload()->getRaw());
            $this->assertTrue($jws->setKey($key)->verify(JSONWebSignatureAndEncryptionAlgorithms::HS256), $raw);
        }
    }

    /**
     * A claim set signed with a "typ" that is not a JWT type (e.g. "JOSE") serializes its claims,
     * and is read back as a raw payload as its "typ" declares, with a valid signature.
     * @throws \jwk\exceptions\InvalidJWKAlgorithm
     * @throws \jwk\exceptions\InvalidJWKType
     */
    public function testSignAndVerificationClaimSetWithNonJWTType()
    {
        $key = OctetSequenceJWKFactory::build
        (
            new OctetSequenceJWKSpecification
            (
                OctetSequenceJWKSpecification::GenerateSecret,
                JSONWebSignatureAndEncryptionAlgorithms::HS256
            )
        );

        $jws = JWSFactory::build
        (
            new JWS_ParamsSpecification
            (
                $key,
                new StringOrURI(JSONWebSignatureAndEncryptionAlgorithms::HS256),
                JWTClaimSetFactory::build([RegisteredJWTClaimNames::Issuer => 'joe'])
            )
        );

        $jws->getJOSEHeader()->addHeader(new JOSEHeaderParam(RegisteredJOSEHeaderNames::Type, new StringOrURI('JOSE')));

        $compact_serialization = $jws->toCompactSerialization();

        $payload = json_decode((new Base64UrlRepresentation())->decode(explode('.', $compact_serialization)[1]), true);
        $this->assertSame('joe', $payload[RegisteredJWTClaimNames::Issuer]);

        $jws_1 = JWSFactory::build(new JWS_CompactFormatSpecification($compact_serialization));

        $this->assertNull($jws_1->getClaimSet());
        $this->assertSame('joe', json_decode($jws_1->getPayload()->getRaw(), true)[RegisteredJWTClaimNames::Issuer]);
        $this->assertTrue($jws_1->setKey($key)->verify(JSONWebSignatureAndEncryptionAlgorithms::HS256));
    }

    /**
     * @param string $compact_serialization
     * @return array
     */
    private function decodeHeader($compact_serialization)
    {
        return json_decode((new Base64UrlRepresentation())->decode(explode('.', $compact_serialization)[0]), true);
    }

    /**
     * RFC 7515 appendix A.1: its header and claims have line breaks and spaces.
     */
    public function testVerifiesTheRFC7515Example()
    {
        $b64     = new Base64UrlRepresentation();
        $key     = OctetSequenceJWKFactory::build(new OctetSequenceJWKSpecification
        (
            $b64->decode('AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow'),
            JSONWebSignatureAndEncryptionAlgorithms::HS256
        ));
        $compact = 'eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9' .
            '.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ' .
            '.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

        $jws = JWSFactory::build(new JWS_CompactFormatSpecification($compact))->setKey($key);

        $this->assertSame('joe', $jws->getClaimSet()->getIssuer()->getString());
        $this->assertTrue($jws->verify('HS256'));
    }

    /**
     * Client assertions made with PyJWT and TestKeys::$private_key_pem. PyJWT writes the header as
     * alg, kid, typ and keeps the claims in the order the client chose.
     */
    public static function assertionsOfAnotherLibrary(): array
    {
        return [
            'jti before iat, RS256' => ['RS256', 'eyJhbGciOiJSUzI1NiIsImtpZCI6ImsiLCJ0eXAiOiJKV1QifQ.eyJpc3MiOiJjbGllbnQiLCJzdWIiOiJjbGllbnQiLCJhdWQiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbS9vYXV0aDIvdG9rZW4iLCJqdGkiOiJhYmMiLCJpYXQiOjEzMDA4MTkzODAsImV4cCI6MTMwMDgxOTQ0MH0.LXRq7T5xkuCWXpNWQBBR8L3uvO7CUHHjxQQ1QYRNZvls6iNtzfFg4SUK7DWQgYM9rOSk-dTYZZJs4XSrmLBDCLhdcx0eeBdTXMBGt9BPsyv3szOm4tQ07p8sO6CSi7KJLkw4_uklBJLjM32E6inNsGcQn5BnGtIXbCDhI0c5Wq9As2Zrnj6CkOliAd6q3ZiVPfTfqSy7Ddx-eD5Yi1iOkLeFDWvvAlhQbIOuThqQHalaOqCPpa_q6kjzvy2o6jbJAZxTK6JmuiN0Zn9UWHhjh1vT05VZuxRozqPYuuzBi6_QXjEnY_7mWzI9HD8XgsUtrjljZM1DlkroRQL8FP-vzg'],
            'jti before iat, PS256' => ['PS256', 'eyJhbGciOiJQUzI1NiIsImtpZCI6ImsiLCJ0eXAiOiJKV1QifQ.eyJpc3MiOiJjbGllbnQiLCJzdWIiOiJjbGllbnQiLCJhdWQiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbS9vYXV0aDIvdG9rZW4iLCJqdGkiOiJhYmMiLCJpYXQiOjEzMDA4MTkzODAsImV4cCI6MTMwMDgxOTQ0MH0.CyAWdZulNnHU1M9vEG8vOUGgq2hW_0pqUgFmD-DwqpTbH8ah2dlMEVipm7TYzhydV59lVG8cuJ3g-9Vdts5nPkrv_KUuKxyLVAofS5e1KZIxSFUPWEdq_VUIR048n-oaVOWQawTuueS9ozXrxh7jMJ3BPdeVQ9ep_PBUFbqeci2caSI1zhc5r7VXAWHlh36wyGWRS6fhyeQmXP9cjdkJBNetpq4sq25xup8wa8207PSkYTTOypY-Bj5UpHTFlHokQwLd96Fhr4SStx0v__7rdgUCPrDq9U8UdVq8BRBp8tMpgFgL_OgIMiRqNcMefDy7tgQzaA0Wx0nflTEKixaNoQ'],
            'jti first, RS256' => ['RS256', 'eyJhbGciOiJSUzI1NiIsImtpZCI6ImsiLCJ0eXAiOiJKV1QifQ.eyJqdGkiOiJhYmMiLCJleHAiOjEzMDA4MTk0NDAsImF1ZCI6Imh0dHBzOi8vaWRwLmV4YW1wbGUuY29tL29hdXRoMi90b2tlbiIsImlhdCI6MTMwMDgxOTM4MCwic3ViIjoiY2xpZW50IiwiaXNzIjoiY2xpZW50In0.JgucVQpcxHkg79jvUn5YcUf_W7fdMwIYJGnPRu9oGa4wpTrkHj-2QzGryuQw6YioTZ3cf0attgfpufta3wyVg154i1ZVxmEbNFRqx-p7hnHFj1ADP1lUP4XE_K0T4nYHG511J0p0PPZZCeLMdmBcvZh6EOmWYWbkFeSSH_bZzzqufkX2oJ3WBOArfbZoviA62b0n7AyZeWIS8gLqjGF8CTYvwfwtFHiG0uacouQZsPrdwmnynRz2AkbUSKDiqGTcYEBIuENM-1X5uLVbnvURBDikIC-3jODngNA_ZQO6xlKc45-K0BQR8k_xH8r9h5pB8X13tlww7yu7reFa4qRMEw'],
            'jti first, PS256' => ['PS256', 'eyJhbGciOiJQUzI1NiIsImtpZCI6ImsiLCJ0eXAiOiJKV1QifQ.eyJqdGkiOiJhYmMiLCJleHAiOjEzMDA4MTk0NDAsImF1ZCI6Imh0dHBzOi8vaWRwLmV4YW1wbGUuY29tL29hdXRoMi90b2tlbiIsImlhdCI6MTMwMDgxOTM4MCwic3ViIjoiY2xpZW50IiwiaXNzIjoiY2xpZW50In0.D_Jsr3dqZ2iSqaECFNfTpmnoeiYWLifS_--cC7tt31UsJfdq8Fi16lPUzhuN94BZq1Dk8ALtcaK5ycRnTPsn_reFhWvOv8-t7Xh3BBjuiLzELZkIr6Ll2NbLrBVaD_Yk_8wh2KEbuAMQWN1o5YEc5Dmd6y8INuKlEUQcWn36EaYk-FObxBj_gE2Mc7ekvAfxy-b7ZNTa6bI_V1jL0coI-D-SXKFtu1oq1vcCiM87KjLK5Iu7gkphpJtRru5dZcbn-xEOtkMzbACKcBnrcohC_yTb71QCmiKj_CtOSv5SHcPTn2Vrze2JCCQwCJYm79J-CLvgGR6CGPRDTHMk_dLPhw'],
            'jti last, RS256' => ['RS256', 'eyJhbGciOiJSUzI1NiIsImtpZCI6ImsiLCJ0eXAiOiJKV1QifQ.eyJpc3MiOiJjbGllbnQiLCJzdWIiOiJjbGllbnQiLCJhdWQiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbS9vYXV0aDIvdG9rZW4iLCJpYXQiOjEzMDA4MTkzODAsImV4cCI6MTMwMDgxOTQ0MCwianRpIjoiYWJjIn0.BeFbmioXm7UWjbkhfWPW6XVj8cKWe5APRkMCNYi9pDIzlJ62xULo0MVCEWuMTeljOmAOkQUwhS19UpFUdN8Pts5D1dbeKDfaYIQIQCIDXEC5INgvhLjGy-th5yUR-vJR9JzjOVxlSWKNfqo08kTG-y11L2bISZL3MYiNSQvl23wQPOWhY7jIgjQJ_P6OvhiMEvhFoEbeR8Y4TBPKV4Ojkp-jHsYA3dwG_-1dAPs5pkAM5j5YmgfVSYi7yr4QonQCRSyaUfQ-pEdGYw81ATXnm3KvSH2mbcsuwPJNQ8GLwv8ADeyYeaKHfRv4-Z3yqjIDcujD6nyDitIVRR4W90Kagg'],
            'jti last, PS256' => ['PS256', 'eyJhbGciOiJQUzI1NiIsImtpZCI6ImsiLCJ0eXAiOiJKV1QifQ.eyJpc3MiOiJjbGllbnQiLCJzdWIiOiJjbGllbnQiLCJhdWQiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbS9vYXV0aDIvdG9rZW4iLCJpYXQiOjEzMDA4MTkzODAsImV4cCI6MTMwMDgxOTQ0MCwianRpIjoiYWJjIn0.R9N3Uy_XIg6_vNI6_cquv7enWe1_aoWtgVhmJj7B82jnf7RiiGwkLwodndsN5tjPzEEUgJ6uCQP6LMT8N9qloG_FZ-4U6V0M3D0lp3ByFaKeFSVVzmvoVQZPMP9MgUZxHi1SoYN42ucUTeGTN-Mgw86ugotOY4eLHORZreh3HtYJfB-0gl2JuMCOkcz3DVqlR6stmkYkxbcApc_aSIR-eiYGkf6L3thQZyEmG7wxmMXfm3wd1xW_pOEkD5C5a-uB7O99vsVj23hpi9CkyC2_P39HBMF70QsfoF9h6dYaRDJUXjZ_Th2LerQ0fd4TU_Yd-IVAMb89DYUe1ZVLuPomxQ'],
        ];
    }

    #[DataProvider('assertionsOfAnotherLibrary')]
    public function testVerifiesAssertionsWhateverTheOrderOfTheirClaims(string $alg, string $compact)
    {
        $key = RSAJWKFactory::build(new RSAJWKPEMPublicKeySpecification(TestKeys::$public_key_pem, $alg));
        $key->setId('k');
        $jws = JWSFactory::build(new JWS_CompactFormatSpecification($compact));

        // reading the token must not change the result
        $this->assertSame('k', $jws->getJOSEHeader()->getKeyID()->getValue());
        $this->assertSame('abc', $jws->getClaimSet()->getJWTID()->getValue());
        $this->assertSame('https://idp.example.com/oauth2/token', $jws->getClaimSet()->getAudience()->getString());

        $this->assertTrue($jws->setKey($key)->verify($alg));
        $this->assertTrue($jws->verify($alg), 'a second time');
    }

    /**
     * @return array [header, payload] valid JSON that this library would write in another way
     */
    public static function receivedJSON(): array
    {
        $header = '{"alg":"HS256","typ":"JWT"}';
        return [
            'spaces'                => ['{ "alg": "HS256", "typ": "JWT" }', '{ "iss": "joe", "exp": 1300819380 }'],
            'escaped slashes'       => [$header, '{"iss":"https:\\/\\/idp.example.com"}'],
            'escaped unicode'       => [$header, '{"iss":"\\u30bb\\u30d0"}'],
            'plain unicode'         => [$header, '{"iss":"セバ"}'],
            'fractional date'       => [$header, '{"iss":"joe","iat":1300819380.5}'],
            'audience list'         => [$header, '{"iss":"joe","aud":["a","b"]}'],
            'null and empty claims' => [$header, '{"iss":"joe","sub":null,"x":{},"y":[]}'],
            'other header order'    => ['{"typ":"JWT","x5t":"a","alg":"HS256"}', '{"iss":"joe"}'],
            'no type'               => ['{"alg":"HS256"}', '{"exp":1300819380,"iss":"joe"}'],
            'raw payload'           => ['{"typ":"JOSE","alg":"HS256"}', 'hello'],
        ];
    }

    #[DataProvider('receivedJSON')]
    public function testVerifiesTheTextThatWasReceived(string $header, string $payload)
    {
        $jws = JWSFactory::build(new JWS_CompactFormatSpecification(self::receivedToken($header, $payload)));

        $this->assertTrue($jws->setKey(self::receivedTokenKey())->verify('HS256'));
    }

    public function testRejectsAReceivedTokenWithAnotherText()
    {
        $b64     = new Base64UrlRepresentation();
        $compact = self::receivedToken('{"typ":"JWT","alg":"HS256"}', '{"jti":"1","iss":"joe"}');
        [$header, $payload, $signature] = explode('.', $compact);

        foreach ([
            'another claim'            => [$header, $b64->encode('{"jti":"1","iss":"eve"}')],
            'same claims, other order' => [$header, $b64->encode('{"iss":"joe","jti":"1"}')],
            'same claims, spaces'      => [$header, $b64->encode('{"jti":"1", "iss":"joe"}')],
            'another header'           => [$b64->encode('{"typ":"JWT","alg":"HS256","x":1}'), $payload],
            'same header, other order' => [$b64->encode('{"alg":"HS256","typ":"JWT"}'), $payload],
        ] as $case => [$other_header, $other_payload]) {
            $jws = JWSFactory::build(new JWS_CompactFormatSpecification("$other_header.$other_payload.$signature"));
            $this->assertFalse($jws->setKey(self::receivedTokenKey())->verify('HS256'), $case);
        }
    }

    /**
     * The signature covers what was received, not what is added to the object afterwards.
     */
    public function testRejectsAReceivedTokenThatWasChangedInMemory()
    {
        $changes = [
            'new claim'     => fn(JWS $jws) => $jws->getClaimSet()->addClaim(new JWTClaim('admin', new JsonValue(true))),
            'new header'    => fn(JWS $jws) => $jws->getJOSEHeader()->addHeader(new JOSEHeaderParam('x', new JsonValue(1))),
            'other payload' => fn(JWS $jws) => $jws->setPayload(JWSPayloadFactory::build('hello')),
        ];
        foreach ($changes as $case => $change) {
            foreach (['{"typ":"JWT","alg":"HS256"}', '{"alg":"HS256","typ":"JWT"}'] as $header) {
                $jws = JWSFactory::build(new JWS_CompactFormatSpecification(self::receivedToken($header, '{"iss":"joe"}')));
                $change($jws);
                $this->assertFalse($jws->setKey(self::receivedTokenKey())->verify('HS256'), $case);
            }
        }
    }

    public function testAReceivedTokenCanBeChangedAndSignedAgain()
    {
        $jws = JWSFactory::build(new JWS_CompactFormatSpecification(self::receivedToken('{"typ":"JWT","alg":"HS256"}', '{"jti":"1","iss":"joe"}')));
        $jws->setKey(self::receivedTokenKey())->sign();
        $this->assertTrue($jws->verify('HS256'), 'signed again without changes');

        $jws->getClaimSet()->addClaim(new JWTClaim('admin', new JsonValue(true)));
        $compact = $jws->toCompactSerialization();
        $this->assertTrue($jws->verify('HS256'));

        $again = JWSFactory::build(new JWS_CompactFormatSpecification($compact));
        $this->assertTrue($again->setKey(self::receivedTokenKey())->verify('HS256'));
        $this->assertTrue($again->getClaimSet()->getClaimByName('admin')->getValue());
    }

    private static function receivedTokenKey()
    {
        return OctetSequenceJWKFactory::build(new OctetSequenceJWKSpecification(str_repeat('s', 64), JSONWebSignatureAndEncryptionAlgorithms::HS256))->setId('k');
    }

    /**
     * HS256 token built by hand from the exact text of its header and payload.
     */
    private static function receivedToken(string $header, string $payload): string
    {
        $b64   = new Base64UrlRepresentation();
        $input = $b64->encode($header) . '.' . $b64->encode($payload);
        return $input . '.' . $b64->encode(hash_hmac('sha256', $input, str_repeat('s', 64), true));
    }
}
