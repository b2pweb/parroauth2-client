<?php

namespace Parroauth2\Client\Extension\JwtAccessToken;

use Parroauth2\Client\ClientInterface;
use Parroauth2\Client\EndPoint\Introspection\IntrospectionEndPoint;
use Parroauth2\Client\EndPoint\Introspection\IntrospectionResponse;
use Parroauth2\Client\Util\NativeClock;
use Psr\Clock\ClockInterface;

use function trigger_error;

/**
 * Try to perform a local introspection by deserialize a JWT access token
 * If the deserialization failed, the base introspection endpoint will be called
 */
class LocalIntrospectionEndPoint extends IntrospectionEndPoint
{
    private readonly ClockInterface $clock;

    /**
     * LocalIntrospectionEndPoint constructor.
     *
     * @param ClientInterface $client
     * @param JwtParserInterface $parser
     * @param ClockInterface|null $clock
     */
    public function __construct(
        private readonly ClientInterface $client,
        private readonly JwtParserInterface $parser,
        ?ClockInterface $clock = null,

        /**
         * If true, tokens that cannot be decoded locally will be forwarded to the actual IdP introspection endpoint.
         * If false, invalid token will return `{"active": false}` without calling the IdP.
         *
         * This parameter only affect `access_token` introspection. Other token types will always call the actual IdP.
         */
        private readonly bool $fallbackToNetwork = true,
    ) {
        parent::__construct($client);

        if ($clock === null) {
            @trigger_error('Not passing the clock parameter is deprecated and will be removed in v3.', E_USER_DEPRECATED);
            $clock = NativeClock::instance();
        }

        $this->clock = $clock;
    }

    /**
     * {@inheritdoc}
     */
    public function call(): IntrospectionResponse
    {
        if ($this->get('token_type_hint') !== null && $this->get('token_type_hint') !== self::TYPE_ACCESS_TOKEN) {
            return $this->networkCall();
        }

        try {
            $claims = $this->parser->parse($this->get('token'), $this->client);
        } catch (\InvalidArgumentException $e) {
            return $this->fallbackToNetwork ? $this->networkCall() : new IntrospectionResponse(['active' => false]);
        }

        $expired = $claims['exp'] ?? 0;

        $claims += ['token_type' => 'bearer', 'iss' => null];

        if (!isset($claims['client_id']) && !empty($claims['aud'])) {
            $claims['client_id'] = is_array($claims['aud']) ? $claims['aud'][0] : $claims['aud'];
        }

        // We check here if the issuer is right and if the token is not expired
        if ($claims['iss'] !== $this->client->provider()->issuer() || ($expired >= 0 && $expired < $this->clock->now()->getTimestamp())) {
            $response = new IntrospectionResponse(['active' => false]);
        } else {
            $response = new IntrospectionResponse(['active' => true] + $claims);
        }

        $this->callResponseListeners($response);

        return $response;
    }

    /**
     * Try to call the endpoint, if configured
     * If not, an inactive introspection response is returned
     */
    private function networkCall(): IntrospectionResponse
    {
        if ($this->client->provider()->supportsEndpoint(self::NAME)) {
            return parent::call();
        }

        $response = new IntrospectionResponse(['active' => false]);
        $this->callResponseListeners($response);

        return $response;
    }
}
