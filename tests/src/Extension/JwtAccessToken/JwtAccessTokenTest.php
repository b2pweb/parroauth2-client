<?php

namespace Parroauth2\Client\Extension\JwtAccessToken;

use Parroauth2\Client\Client;
use Parroauth2\Client\ClientConfig;
use Parroauth2\Client\ClientInterface;
use Parroauth2\Client\Tests\FunctionalTestCase;
use Parroauth2\Client\Tests\UnitTestCase;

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
        $factory = new class('') extends UnitTestCase
        {
            public function client(): ClientInterface
            {
                $this->setUp();

                return $this->provider(['issuer' => 'http://localhost:5000'])->client(
                    (new ClientConfig('test'))
                        ->setSecret('my-secret')
                        ->enableOpenId(true)
                );
            }
        };

        $localClient = $factory->client();
        $localClient->register(new JwtAccessToken(fallbackToNetwork: false));
        $this->assertInstanceOf(LocalIntrospectionEndPoint::class, $localClient->endPoints()->introspection());

        $token = $this->client->endPoints()->token()->password('bob', '$bob')->call();

        $introspection = $localClient->endPoints()->introspection()->accessToken($token->accessToken())->call();
        $this->assertTrue($introspection->active());
        $this->assertNotEmpty($introspection->jwtId());

        $introspection = $localClient->endPoints()->introspection()->accessToken('invalid')->call();
        $this->assertFalse($introspection->active());
    }
}
