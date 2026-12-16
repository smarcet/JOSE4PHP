<?php namespace jwt;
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

/**
 * Interface IJWT
 * @package jwt
 */
interface IJWT extends IBasicJWT
{

    /**
     * @return IJWTClaimSet
     */
    public function getClaimSet();

    /**
     * @return string|null
     */
    public function getSignature();

    /**
     * @param int $tolerance maximum age in seconds, counted from iat
     * @param int $clock_skew how many seconds ahead of this server's clock iat can be. A JWT can then be
     * used for $tolerance + $clock_skew seconds, so remember the jti of single use ones for longer than that
     * @return bool
     */
    public function isExpired($tolerance = 180, $clock_skew = 30);
}