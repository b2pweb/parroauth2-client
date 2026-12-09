<?php

namespace Parroauth2\Client\Extension\JwtAccessToken;

use Jose\Component\Core\JWKSet;
use Jose\Component\KeyManagement\JWKFactory;
use Parroauth2\Client\Client;
use Parroauth2\Client\ClientConfig;
use Parroauth2\Client\Factory\BaseClientFactory;
use Parroauth2\Client\Provider\ProviderLoader;
use Parroauth2\Client\Tests\FunctionalTestCase;

/**
 * Class JwtAccessTokenTest
 */
class JwtAccessTokenTest extends FunctionalTestCase
{
    /**
     * @var Client
     */
    private $client;

    protected function setUp(): void
    {
        parent::setUp();

        $this->dataSet
            ->declare()
            ->pushClient('test', 'my-secret', 'http://client.example.com')
            ->pushScopes(['email', 'profile'])
            ->pushUser('bob', '$bob')
            ->pushConfig('use_jwt_access_tokens', true)
        ;

        $this->client = $this->client(
            (new ClientConfig('test'))
                ->setSecret('my-secret')
                ->enableOpenId(true)
        );
    }

    /**
     *
     */
    public function test_introspection()
    {
        $this->client->register(new JwtAccessToken());
        $this->assertInstanceOf(LocalIntrospectionEndPoint::class, $this->client->endPoints()->introspection());

        $token = $this->client->endPoints()->token()->password('bob', '$bob')->call();
        $introspection = $this->client->endPoints()->introspection()->accessToken($token->accessToken())->call();

        $this->assertTrue($introspection->active());
        $this->assertNotEmpty($introspection->jwtId());
    }

    /**
     *
     */
    public function test_introspection_without_fallback()
    {
        $loader = new ProviderLoader(new BaseClientFactory($this->session), $httClient = new \Http\Mock\Client());
        $provider = $loader->create([
            'issuer'                 => 'http://localhost:5000',
            'authorization_endpoint' => 'http://op.example.com/authorize',
            'token_endpoint'         => 'http://op.example.com/token',
            'revocation_endpoint'    => 'http://op.example.com/revoke',
            'userinfo_endpoint'    => 'http://op.example.com/userinfo',
            'introspection_endpoint'    => 'http://op.example.com/introspection',
            'end_session_endpoint'    => 'http://op.example.com/logout',
            'jwks'                   => new JWKSet([
                JWKFactory::createFromKeyFile(__DIR__.'/../../../keys/oauth-public.key', null, ['use' => 'sig', 'alg' => 'RS256']),
            ])
        ], true);
        $localClient = $provider->client(
            (new ClientConfig('test'))
                ->setSecret('my-secret')
                ->enableOpenId(true)
        );
        $localClient->register(new JwtAccessToken(fallbackToNetwork: false));
        $this->assertInstanceOf(LocalIntrospectionEndPoint::class, $localClient->endPoints()->introspection());

        $token = $this->client->endPoints()->token()->password('bob', '$bob')->call();

        $introspection = $localClient->endPoints()->introspection()->accessToken($token->accessToken())->call();
        $this->assertTrue($introspection->active());
        $this->assertNotEmpty($introspection->jwtId());
        $this->assertCount(0, $httClient->getRequests());

        $introspection = $localClient->endPoints()->introspection()->accessToken('invalid')->call();
        $this->assertFalse($introspection->active());
        $this->assertCount(0, $httClient->getRequests());
    }
}
