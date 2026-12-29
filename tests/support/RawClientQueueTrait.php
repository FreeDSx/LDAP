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

namespace Tests\Support\FreeDSx\Ldap;

use FreeDSx\Ldap\ClientOptions;
use FreeDSx\Ldap\Container;
use FreeDSx\Ldap\Control\PwdPolicyResponseControl;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Response\BindResponse;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\Decoder\ResponseMessageDecoder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Socket\SocketOptions;
use FreeDSx\Socket\SocketPool;
use FreeDSx\Socket\SocketPoolOptions;

/**
 * A queue onto the test server, for assertions the client cannot make because it throws on an error result.
 */
trait RawClientQueueTrait
{
    /**
     * How long to wait for every expected result while unrelated messages.
     */
    private const RESULT_WAIT_SECONDS = 10;

    /**
     * @param int $timeoutRead Shorten it when the assertion is that nothing arrives.
     */
    private function rawQueue(
        int $timeoutRead = 15,
        bool $validateSslCert = true,
    ): ClientQueue {
        return new ClientQueue(
            new SocketPool(
                (new SocketPoolOptions(
                    (new SocketOptions())
                        ->setPort(TestWorker::port())
                        ->setTimeoutConnect(1)
                        ->setTimeoutRead($timeoutRead)
                        ->setSslValidateCert($validateSslCert),
                ))->setServers(['127.0.0.1']),
            ),
            Container::forClient(new ClientOptions())->get(ResponseMessageDecoder::class),
        );
    }

    private function boundRawQueue(): ClientQueue
    {
        $queue = $this->rawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            1,
            Operations::bind(
                'cn=user,dc=foo,dc=bar',
                '12345',
            ),
        ));
        $queue->getMessage(1);

        return $queue;
    }

    /**
     * A bind sent with the password policy control, as its result code, diagnostic and the policy error it reports.
     *
     * @return array{int, string, ?int}
     */
    private function policyBind(
        string $dn,
        string $password,
    ): array {
        $queue = $this->rawQueue();
        $queue->sendMessage(new LdapMessageRequest(
            1,
            Operations::bind(
                $dn,
                $password,
            ),
            Controls::pwdPolicy(),
        ));
        $message = $queue->getMessage(1);
        $queue->close();
        $response = $message->getResponse();
        self::assertInstanceOf(
            BindResponse::class,
            $response,
        );

        return [
            $response->getResultCode(),
            $response->getDiagnosticMessage(),
            $message->controls()->getByClass(PwdPolicyResponseControl::class)?->getError(),
        ];
    }

    private function bindResultCodeOf(LdapMessageResponse $message): int
    {
        $response = $message->getResponse();
        self::assertInstanceOf(
            BindResponse::class,
            $response,
        );

        return $response->getResultCode();
    }

    /**
     * Reads until each message ID has a result or the wait runs out, returning what arrived.
     *
     * @return array<int, int> result codes keyed by message ID
     */
    private function resultCodesFor(
        ClientQueue $queue,
        int ...$messageIds,
    ): array {
        $resultCodes = [];
        $deadline = microtime(true) + self::RESULT_WAIT_SECONDS;

        while (count($resultCodes) < count($messageIds) && microtime(true) < $deadline) {
            $message = $queue->getMessage();
            $response = $message->getResponse();
            if (!in_array($message->getMessageId(), $messageIds, true) || !$response instanceof LdapResult) {
                continue;
            }
            $resultCodes[$message->getMessageId()] = $response->getResultCode();
        }
        ksort($resultCodes);

        return $resultCodes;
    }
}
