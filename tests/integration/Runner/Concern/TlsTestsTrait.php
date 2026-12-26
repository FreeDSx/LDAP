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

namespace Tests\Integration\FreeDSx\Ldap\Runner\Concern;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Socket\Exception\ConnectionException;
use FreeDSx\Socket\Exception\IdleTimeoutException;
use FreeDSx\Socket\Exception\WriteTimeoutException;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Throwable;

trait TlsTestsTrait
{
    use RawClientQueueTrait;

    public function testItCanStartTLSThenStillPerformOperations(): void
    {
        $this->ldapClient()->startTls();
        $result = $this->ldapClient()->read();

        $this->assertNotNull($result);
    }

    public function testALargeRequestSentRightAfterStartTlsArrivesWhole(): void
    {
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );
        $this->ldapClient()->startTls();

        $response = $this->ldapClient()->sendAndReceive(
            Operations::whoami(),
            new Control(
                '1.3.6.1.4.1.99999.1',
                false,
                str_repeat(
                    'a',
                    2_000_000,
                ),
            ),
        )->getResponse();

        $this->assertInstanceOf(
            ExtendedResponse::class,
            $response,
        );
        $this->assertSame(
            ResultCode::SUCCESS,
            $response->getResultCode(),
        );
    }

    public function testARequestThatAPausedServerStopsReadingFailsInsteadOfBeingCutShort(): void
    {
        $this->ldapClient()->getOptions()->setTimeoutRead(2);
        $this->ldapClient()->startTls();
        $this->pauseServer();
        $failure = null;

        try {
            $this->ldapClient()->sendAndReceive(
                Operations::whoami(),
                new Control(
                    '1.3.6.1.4.1.99999.1',
                    false,
                    str_repeat(
                        'a',
                        8_000_000,
                    ),
                ),
            );
        } catch (Throwable $e) {
            $failure = $e->getPrevious();
        } finally {
            $this->resumeServer();
        }

        $this->assertInstanceOf(
            WriteTimeoutException::class,
            $failure,
        );
    }

    public function testItDiscardsPlaintextPipelinedBehindStartTls(): void
    {
        $queue = $this->rawQueue(
            timeoutRead: 2,
            validateSslCert: false,
        );

        $queue->sendMessage(
            new LdapMessageRequest(1, Operations::extended(ExtendedRequest::OID_START_TLS)),
            new LdapMessageRequest(2, Operations::whoami()),
        );

        $startTls = $queue->getMessage(1)->getResponse();

        $this->assertInstanceOf(
            ExtendedResponse::class,
            $startTls,
        );
        $this->assertSame(
            ResultCode::SUCCESS,
            $startTls->getResultCode(),
        );

        $queue->encrypt();
        $injected = null;

        try {
            $injected = $queue->getMessage();
        } catch (Throwable) {
            // Nothing to read is the expected outcome
            // The injected PDU was dropped with the plaintext buffer.
        } finally {
            $queue->close();
        }

        $this->assertNull(
            $injected,
            'A PDU pipelined ahead of the upgrade must not be answered over the encrypted channel.',
        );
    }

    public function testItDiscardsRequestsReadAheadOfStartTlsDuringAStreamingSearch(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--entries=300'],
        );
        $queue = $this->rawQueue(
            timeoutRead: 2,
            validateSslCert: false,
        );
        $queue->sendMessage(new LdapMessageRequest(
            1,
            Operations::bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            ),
        ));
        $queue->getMessage(1);

        $queue->sendMessage(
            new LdapMessageRequest(
                2,
                Operations::search(Filters::present('objectClass'))
                    ->base('dc=foo,dc=bar')
                    ->useSubtreeScope(),
            ),
            new LdapMessageRequest(
                3,
                Operations::extended(ExtendedRequest::OID_START_TLS),
            ),
            new LdapMessageRequest(
                4,
                Operations::whoami(),
            ),
        );

        $this->assertSame(
            [2 => ResultCode::SUCCESS, 3 => ResultCode::SUCCESS],
            $this->resultCodesFor(
                $queue,
                2,
                3,
            ),
        );

        $queue->encrypt();

        $this->expectException(IdleTimeoutException::class);

        try {
            $queue->getMessage();
        } finally {
            $queue->close();
        }
    }

    public function testASilentStartTlsClientIsDisconnectedWithoutStallingOtherClients(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--ssl-handshake-timeout=1'],
        );

        $silent = $this->rawQueue(
            timeoutRead: 4,
            validateSslCert: false,
        );
        $silent->sendMessage(new LdapMessageRequest(
            1,
            Operations::extended(ExtendedRequest::OID_START_TLS),
        ));
        $startTls = $silent->getMessage(1)->getResponse();

        // Past the handshake timeout, so the server has already given up on the silent client.
        usleep(1_500_000);

        $other = $this->rawQueue(timeoutRead: 2);
        try {
            $other->sendMessage(new LdapMessageRequest(
                1,
                Operations::whoami(),
            ));
            $whoami = $other->getMessage(1)->getResponse();
        } finally {
            $other->close();
        }

        $answer = null;
        $failure = null;
        try {
            $answer = $silent->getMessage();
        } catch (Throwable $e) {
            $failure = $e;
        } finally {
            $silent->close();
        }

        $this->assertInstanceOf(
            ExtendedResponse::class,
            $startTls,
        );
        $this->assertSame(
            ResultCode::SUCCESS,
            $startTls->getResultCode(),
        );
        $this->assertInstanceOf(
            ExtendedResponse::class,
            $whoami,
        );
        $this->assertSame(
            ResultCode::SUCCESS,
            $whoami->getResultCode(),
        );
        $this->assertNull(
            $answer,
            'A failed TLS negotiation must not be answered.',
        );
        $this->assertInstanceOf(
            ConnectionException::class,
            $failure,
        );
        $this->assertNotInstanceOf(
            IdleTimeoutException::class,
            $failure,
            'The server must end the session rather than leave it open.',
        );
    }

    public function testItCanRunOverSSLOnly(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--tls=ldaps'],
        );

        $result = $this->ldapClient()->read('');
        $this->assertNotNull($result);
    }

    public function testItAcceptsAnSslClientWhoseHandshakeStartsAfterTheAcceptTimeout(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            ['--tls=ldaps'],
        );

        $queue = $this->rawQueue(validateSslCert: false);

        // Longer than the harness accept timeout, which a handshake bound to the accept call cannot outlast.
        usleep(500_000);

        try {
            $queue->encrypt();
            $queue->sendMessage(new LdapMessageRequest(
                1,
                Operations::whoami(),
            ));
            $whoami = $queue->getMessage(1)->getResponse();
        } finally {
            $queue->close();
        }

        $this->assertInstanceOf(
            ExtendedResponse::class,
            $whoami,
        );
        $this->assertSame(
            ResultCode::SUCCESS,
            $whoami->getResultCode(),
        );
    }

    public function testItRefusesASimpleBindInTheClearWhenConfidentialityIsRequired(): void
    {
        $this->stopServer();
        $this->createServerProcess('tcp', ['--require-confidentiality=bind']);

        try {
            $this->ldapClient()->bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            );
            $this->fail('Expected the bind to be refused.');
        } catch (BindException $e) {
            $this->assertSame(
                ResultCode::CONFIDENTIALITY_REQUIRED,
                $e->getCode(),
            );
        }
    }

    public function testItAcceptsTheSameBindAfterStartTLS(): void
    {
        $this->stopServer();
        $this->createServerProcess('tcp', ['--require-confidentiality=bind']);

        $this->ldapClient()->startTls();
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        $this->assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    public function testItAcceptsABindOverSSLWhenConfidentialityIsRequired(): void
    {
        $this->stopServer();
        $this->createServerProcess(
            'tcp',
            [
                '--tls=ldaps',
                '--require-confidentiality=bind',
            ],
        );

        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        $this->assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    public function testRequiringAllOperationsStillPermitsStartTLS(): void
    {
        $this->stopServer();
        $this->createServerProcess('tcp', ['--require-confidentiality=all']);

        $this->ldapClient()->startTls();
        $this->ldapClient()->bind(
            'cn=user,dc=foo,dc=bar',
            '12345',
        );

        $this->assertNotNull($this->ldapClient()->read(''));
    }
}
