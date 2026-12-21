<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Integration\FreeDSx\Ldap\Security;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\Request\SaslBindRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\Response\BindResponse;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\ResponseInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\CramMD5Options;
use FreeDSx\Sasl\Options\PlainOptions;
use FreeDSx\Sasl\Options\ScramOptions;
use FreeDSx\Sasl\Sasl;
use FreeDSx\Socket\Exception\ConnectionException;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;

final class SaslIntegrationTest extends ServerTestCase
{
    use RawClientQueueTrait;

    /**
     * The stored hash for cn=hashed in the harness seed, as an attacker reading the directory would obtain it.
     */
    private const STOLEN_HASH = '{SHA}JDjNt4ihTaLvLHpHhEFSdZmM1KM=';

    private const HASHED_PASSWORD = 'hashedpass';

    /**
     * The stored value for cn=unsupported in the harness seed, under a scheme the server cannot verify.
     */
    private const UNSUPPORTED_SCHEME_VALUE = '{SSHA256}K7gNU3sdo+OL0wNhqoVWhr3g6s1xYv72ol/pe/Unols=';

    public function setUp(): void
    {
        $this->setServerMode('ldap-server');

        parent::setUp();

        $this->createServerProcess(
            'tcp',
            ['--sasl'],
        );
    }

    /**
     * The digest is computable offline when no challenge was issued, so it must never be verified.
     */
    public function testSaslCramMD5CredentialsInTheInitialBindAreRejected(): void
    {
        $forged = 'user ' . hash_hmac('md5', '', '12345');

        $response = $this->sendRawBind(new SaslBindRequest(
            'CRAM-MD5',
            $forged,
        ));

        $this->assertInstanceOf(
            BindResponse::class,
            $response,
        );
        $this->assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $response->getResultCode(),
        );
    }

    /**
     * A client-final carries the proof, so without a client-first the server contributed no nonce to bind it to.
     */
    public function testSaslScramClientFinalWithoutClientFirstIsRejected(): void
    {
        $forged = 'c=biws,r=,p=' . base64_encode(str_repeat('a', 32));

        $response = $this->sendRawBind(new SaslBindRequest(
            'SCRAM-SHA-256',
            $forged,
        ));

        $this->assertInstanceOf(
            BindResponse::class,
            $response,
        );
        $this->assertSame(
            ResultCode::PROTOCOL_ERROR,
            $response->getResultCode(),
        );
    }

    /**
     * A mechanism keying on the stored value would otherwise make the hash itself the password.
     */
    public function testSaslCramMD5RefusesAStoredHashAsTheSharedSecret(): void
    {
        $this->expectException(BindException::class);

        $this->buildClient('tcp')->bindSasl(
            (new CramMD5Options())->setUsername('hashed')->setPassword(self::STOLEN_HASH),
            MechanismName::CRAM_MD5,
        );
    }

    /**
     * A value stored under the explicit {CLEAR} scheme is recovered to the plaintext the mechanism keys on.
     */
    public function testSaslCramMD5RecoversAClearStoredSharedSecret(): void
    {
        $response = $this->ldapClient()->bindSasl(
            (new CramMD5Options())->setUsername('clear')->setPassword('clearsecret'),
            MechanismName::CRAM_MD5,
        )->getResponse();

        $this->assertInstanceOf(
            BindResponse::class,
            $response,
        );
        $this->assertSame(
            0,
            $response->getResultCode(),
        );
    }

    public function testSaslCramMD5RefusesAValueUnderAnUnsupportedSchemeAsTheSharedSecret(): void
    {
        $this->expectException(BindException::class);
        $this->expectExceptionCode(ResultCode::INVALID_CREDENTIALS);

        $this->buildClient('tcp')->bindSasl(
            (new CramMD5Options())->setUsername('unsupported')->setPassword(self::UNSUPPORTED_SCHEME_VALUE),
            MechanismName::CRAM_MD5,
        );
    }

    public function testSaslPlainStillAuthenticatesAgainstAStoredHash(): void
    {
        $response = $this->ldapClient()->bindSasl(
            (new PlainOptions())->setUsername('hashed')->setPassword(self::HASHED_PASSWORD),
            MechanismName::PLAIN,
        )->getResponse();

        $this->assertInstanceOf(
            BindResponse::class,
            $response,
        );
        $this->assertSame(
            0,
            $response->getResultCode(),
        );
    }

    public function testSaslPlainRefusesAStoredHashAsThePassword(): void
    {
        $this->expectException(BindException::class);

        $this->buildClient('tcp')->bindSasl(
            (new PlainOptions())->setUsername('hashed')->setPassword(self::STOLEN_HASH),
            MechanismName::PLAIN,
        );
    }

    public function testSaslCramMD5RefusesAnEmptyStoredPassword(): void
    {
        $this->expectException(BindException::class);

        $this->buildClient('tcp')->bindSasl(
            (new CramMD5Options())->setUsername('empty')->setPassword(''),
            MechanismName::CRAM_MD5,
        );
    }

    public function testSaslScramRefusesAnEmptyStoredPassword(): void
    {
        $this->expectException(BindException::class);

        $this->buildClient('tcp')->bindSasl(
            (new ScramOptions())->setUsername('empty')->setPassword(''),
            MechanismName::SCRAM_SHA256,
        );
    }

    /**
     * Credentials that would otherwise authenticate, so only the message ID can account for the refusal.
     */
    public function testSaslContinuationCarryingAZeroMessageIdIsRefused(): void
    {
        $queue = $this->rawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            1,
            new SaslBindRequest('CRAM-MD5'),
        ));
        $challenge = $queue->getMessage(1)->getResponse();
        self::assertInstanceOf(
            BindResponse::class,
            $challenge,
        );

        $queue->sendMessage(new LdapMessageRequest(
            0,
            new SaslBindRequest(
                'CRAM-MD5',
                'user ' . hash_hmac('md5', (string) $challenge->getSaslCredentials(), '12345'),
            ),
        ));

        try {
            $queue->getMessage();
            self::fail('The continuation was accepted.');
        } catch (UnsolicitedNotificationException $e) {
            self::assertTrue($e->isNoticeOfDisconnection());
        } finally {
            $queue->close();
        }
    }

    /**
     * RFC 4511 4.1.1 reserves disconnection for an unparseable PDU; bad credentials are an ordinary bind failure.
     */
    public function testMalformedPlainCredentialsAreAnsweredWithABindResponse(): void
    {
        $response = $this->sendRawBind(new SaslBindRequest(
            'PLAIN',
            'no-nul-separators-here',
        ));

        self::assertInstanceOf(
            BindResponse::class,
            $response,
        );
        self::assertNotSame(
            ResultCode::SUCCESS,
            $response->getResultCode(),
        );
    }

    public function testMalformedPlainCredentialsLeaveTheSessionUsable(): void
    {
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SaslBindRequest('PLAIN', 'no-nul-separators-here'),
            ));
            $queue->getMessage(1);

            $queue->sendMessage(new LdapMessageRequest(
                2,
                new SaslBindRequest('PLAIN', "\x00user\x0012345"),
            ));

            self::assertSame(
                ResultCode::SUCCESS,
                $this->resultCodeOf($queue->getMessage(2)),
            );
        } finally {
            $queue->close();
        }
    }

    /**
     * RFC 4511 4.2.1: an empty mechanism aborts the negotiation and MUST answer authMethodNotSupported.
     */
    public function testAnEmptyMechanismMidNegotiationAbortsWithAuthMethodNotSupported(): void
    {
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SaslBindRequest('CRAM-MD5'),
            ));
            self::assertSame(
                ResultCode::SASL_BIND_IN_PROGRESS,
                $this->resultCodeOf($queue->getMessage(1)),
            );

            $queue->sendMessage(new LdapMessageRequest(
                2,
                new SaslBindRequest(''),
            ));

            self::assertSame(
                ResultCode::AUTH_METHOD_UNSUPPORTED,
                $this->resultCodeOf($queue->getMessage(2)),
            );
        } finally {
            $queue->close();
        }
    }

    /**
     * RFC 4511 4.2.1 names a different mechanism as a way to abort the negotiation in progress.
     */
    public function testSwitchingMechanismMidNegotiationRestartsTheExchange(): void
    {
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SaslBindRequest('CRAM-MD5'),
            ));
            $queue->getMessage(1);

            $queue->sendMessage(new LdapMessageRequest(
                2,
                new SaslBindRequest('PLAIN', "\x00user\x0012345"),
            ));

            self::assertSame(
                ResultCode::SUCCESS,
                $this->resultCodeOf($queue->getMessage(2)),
            );
        } finally {
            $queue->close();
        }
    }

    public function testAnAuthzIdTheUserMayNotAssumeIsRefusedWithInvalidCredentials(): void
    {
        $response = $this->sendRawBind(new SaslBindRequest(
            'PLAIN',
            "dn:cn=other,dc=foo,dc=bar\x00user\x0012345",
        ));

        self::assertInstanceOf(
            BindResponse::class,
            $response,
        );
        self::assertSame(
            ResultCode::INVALID_CREDENTIALS,
            $response->getResultCode(),
        );
    }

    #[DataProvider('upperCaseAuthzIdsNamingTheUser')]
    public function testAnAuthzIdPrefixIsAcceptedInAnyCase(string $authzId): void
    {
        $response = $this->sendRawBind(new SaslBindRequest(
            'PLAIN',
            $authzId . "\x00user\x0012345",
        ));

        self::assertInstanceOf(
            BindResponse::class,
            $response,
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $response->getResultCode(),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function upperCaseAuthzIdsNamingTheUser(): array
    {
        return [
            'DN:' => ['DN:cn=user,dc=foo,dc=bar'],
            'U:' => ['U:user'],
        ];
    }

    #[DataProvider('extendedOperationsMidNegotiation')]
    public function testAnExtendedOperationMidNegotiationIsAnsweredWithAnOperationsError(string $requestName): void
    {
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SaslBindRequest('CRAM-MD5'),
            ));
            $queue->getMessage(1);

            $queue->sendMessage(new LdapMessageRequest(
                2,
                new ExtendedRequest($requestName),
            ));
            $refusal = $queue->getMessage(2)->getResponse();

            self::assertInstanceOf(
                ExtendedResponse::class,
                $refusal,
            );
            self::assertSame(
                ResultCode::OPERATIONS_ERROR,
                $refusal->getResultCode(),
            );

            $queue->sendMessage(new LdapMessageRequest(
                3,
                new SaslBindRequest('PLAIN', "\x00user\x0012345"),
            ));
            self::assertSame(
                ResultCode::SUCCESS,
                $this->resultCodeOf($queue->getMessage(3)),
            );
        } finally {
            $queue->close();
        }
    }

    /**
     * @return array<string, array{string}>
     */
    public static function extendedOperationsMidNegotiation(): array
    {
        return [
            'start tls' => [ExtendedRequest::OID_START_TLS],
            'who am i' => [ExtendedRequest::OID_WHOAMI],
        ];
    }

    public function testAnUnbindMidNegotiationClosesTheSessionWithoutAResponse(): void
    {
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SaslBindRequest('CRAM-MD5'),
            ));
            $queue->getMessage(1);

            $queue->sendMessage(new LdapMessageRequest(
                2,
                new UnbindRequest(),
            ));

            $this->expectException(ConnectionException::class);

            $queue->getMessage();
        } finally {
            $queue->close();
        }
    }

    public function testAnAbandonMidNegotiationIsIgnored(): void
    {
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SaslBindRequest('CRAM-MD5'),
            ));
            $challenge = $queue->getMessage(1)->getResponse();
            self::assertInstanceOf(
                BindResponse::class,
                $challenge,
            );

            $queue->sendMessage(
                new LdapMessageRequest(
                    2,
                    new AbandonRequest(1),
                ),
                new LdapMessageRequest(
                    3,
                    new SaslBindRequest(
                        'CRAM-MD5',
                        'user ' . hash_hmac('md5', (string) $challenge->getSaslCredentials(), '12345'),
                    ),
                ),
            );

            self::assertSame(
                ResultCode::SUCCESS,
                $this->resultCodeOf($queue->getMessage(3)),
            );
        } finally {
            $queue->close();
        }
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function noResponseRequestProvider(): iterable
    {
        yield 'abandon' => [new AbandonRequest(1)];
        yield 'unbind' => [new UnbindRequest()];
    }

    #[DataProvider('noResponseRequestProvider')]
    public function testARequestWithNoResponseRefusedForRoomMidNegotiationIsPassedOver(RequestInterface $request): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                '--sasl',
                '--max-held-request-size=5000',
            ],
        );
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SaslBindRequest('CRAM-MD5'),
            ));
            $challenge = $queue->getMessage(1)->getResponse();
            self::assertInstanceOf(
                BindResponse::class,
                $challenge,
            );

            $queue->sendMessage(
                new LdapMessageRequest(
                    2,
                    $request,
                    ...array_map(
                        static fn(int $i): Control => new Control('1.3.6.1.4.1.99999.' . $i),
                        range(
                            1,
                            60,
                        ),
                    ),
                ),
                new LdapMessageRequest(
                    3,
                    new SaslBindRequest(
                        'CRAM-MD5',
                        'user ' . hash_hmac(
                            'md5',
                            (string) $challenge->getSaslCredentials(),
                            '12345',
                        ),
                    ),
                ),
            );

            self::assertSame(
                ResultCode::SUCCESS,
                $this->resultCodeOf($queue->getMessage(3)),
            );
        } finally {
            $queue->close();
        }
    }

    public function testAFailedReplacementBindIsAnsweredOnce(): void
    {
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SaslBindRequest('CRAM-MD5'),
            ));
            $queue->getMessage(1);

            $queue->sendMessage(new LdapMessageRequest(
                2,
                new SaslBindRequest('PLAIN', "\x00user\x00wrong"),
            ));
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $this->resultCodeOf($queue->getMessage(2)),
            );

            $queue->sendMessage(new LdapMessageRequest(
                3,
                new SaslBindRequest('PLAIN', "\x00user\x0012345"),
            ));
            self::assertSame(
                ResultCode::SUCCESS,
                $this->resultCodeOf($queue->getMessage(3)),
            );
        } finally {
            $queue->close();
        }
    }

    /**
     * RFC 4513 5.2.1.2: server-final data rides out with the success rather than costing another round trip.
     */
    public function testScramReturnsServerFinalDataWithTheSuccessResponse(): void
    {
        $options = (new ScramOptions())
            ->setUsername('user')
            ->setPassword('12345');
        $challenge = (new Sasl())
            ->get(MechanismName::SCRAM_SHA256)
            ->challenge();
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SaslBindRequest(
                    'SCRAM-SHA-256',
                    $challenge->challenge(null, $options)->getResponse(),
                ),
            ));
            $first = $queue->getMessage(1)->getResponse();
            self::assertInstanceOf(
                BindResponse::class,
                $first,
            );

            $queue->sendMessage(new LdapMessageRequest(
                2,
                new SaslBindRequest(
                    'SCRAM-SHA-256',
                    $challenge->challenge($first->getSaslCredentials(), $options)->getResponse(),
                ),
            ));
            $second = $queue->getMessage(2)->getResponse();

            self::assertInstanceOf(
                BindResponse::class,
                $second,
            );
            self::assertSame(
                ResultCode::SUCCESS,
                $second->getResultCode(),
            );
            self::assertStringStartsWith(
                'v=',
                (string) $second->getSaslCredentials(),
            );
        } finally {
            $queue->close();
        }
    }

    public function testScramSimpleAndPlainBindsAllVerifyAgainstAStoredScramVerifier(): void
    {
        $scram = $this->buildClient('tcp')->bindSasl(
            (new ScramOptions())->setUsername('verifier')->setPassword('pencil'),
            MechanismName::SCRAM_SHA256,
        );
        $plain = $this->buildClient('tcp')->bindSasl(
            (new PlainOptions())->setUsername('verifier')->setPassword('pencil'),
            MechanismName::PLAIN,
        );
        $simple = $this->buildClient('tcp')->bind(
            'cn=verifier,dc=foo,dc=bar',
            'pencil',
        );

        self::assertSame(
            [
                ResultCode::SUCCESS,
                ResultCode::SUCCESS,
                ResultCode::SUCCESS,
            ],
            [
                $this->resultCodeOf($scram),
                $this->resultCodeOf($plain),
                $this->resultCodeOf($simple),
            ],
        );
    }

    public function testAnUnknownNameIsSentTheSameSaltOnEveryAttempt(): void
    {
        $first = $this->saltAndIterationsSentTo('nobody');

        self::assertSame(
            $first,
            $this->saltAndIterationsSentTo('nobody'),
        );
        self::assertStringEndsWith(
            ',i=15000',
            $first,
        );
    }

    public function testAScramExchangeRestartedUnderAnotherNameIsRefused(): void
    {
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SaslBindRequest(
                    'SCRAM-SHA-256',
                    'n,,n=nobody,r=firstnonce',
                ),
            ));
            $queue->getMessage(1);
            $queue->sendMessage(new LdapMessageRequest(
                2,
                new SaslBindRequest(
                    'SCRAM-SHA-256',
                    'n,,n=verifier,r=secondnonce',
                ),
            ));
            $restarted = $queue->getMessage(2)->getResponse();

            self::assertInstanceOf(
                BindResponse::class,
                $restarted,
            );
            self::assertSame(
                ResultCode::INVALID_CREDENTIALS,
                $restarted->getResultCode(),
            );
            self::assertNull($restarted->getSaslCredentials());
        } finally {
            $queue->close();
        }
    }

    private function saltAndIterationsSentTo(string $username): string
    {
        $challenge = (new Sasl())
            ->get(MechanismName::SCRAM_SHA256)
            ->challenge();
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SaslBindRequest(
                    'SCRAM-SHA-256',
                    $challenge->challenge(
                        null,
                        (new ScramOptions())->setUsername($username),
                    )->getResponse(),
                ),
            ));
            $serverFirst = $queue->getMessage(1)->getResponse();
            self::assertInstanceOf(
                BindResponse::class,
                $serverFirst,
            );

            return (string) strstr(
                (string) $serverFirst->getSaslCredentials(),
                ',s=',
            );
        } finally {
            $queue->close();
        }
    }

    /**
     * The stock client never puts these credentials in an initial bind, so the request is sent raw.
     */
    private function sendRawBind(SaslBindRequest $request): ResponseInterface
    {
        $queue = $this->rawQueue();

        $queue->sendMessage(new LdapMessageRequest(
            1,
            $request,
        ));
        $response = $queue->getMessage(1)->getResponse();
        $queue->close();

        return $response;
    }

    private function resultCodeOf(LdapMessageResponse $message): int
    {
        $response = $message->getResponse();
        self::assertInstanceOf(
            BindResponse::class,
            $response,
        );

        return $response->getResultCode();
    }
}
