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
}
