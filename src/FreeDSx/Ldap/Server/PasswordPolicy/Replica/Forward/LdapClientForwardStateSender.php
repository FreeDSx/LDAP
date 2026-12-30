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

namespace FreeDSx\Ldap\Server\PasswordPolicy\Replica\Forward;

use FreeDSx\Ldap\Exception\ForwardStateException;
use FreeDSx\Ldap\Exception\ForwardStateRejectedException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\ForwardPasswordPolicyStateRequest;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\PasswordPolicy\Replica\PrimaryPosition;
use FreeDSx\Ldap\Sync\Consumer\PrimaryConnectionFactory;
use Throwable;

use function sprintf;

/**
 * Sends password-policy forward requests to the primary over a dedicated client using the replica's sync identity,
 * reconnecting on the next attempt after a transport failure.
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class LdapClientForwardStateSender implements ForwardStateSenderInterface
{
    private ?LdapClient $client = null;

    private bool $isClosed = false;

    public function __construct(private readonly PrimaryConnectionFactory $connectionFactory) {}

    /**
     * @throws ForwardStateException
     */
    public function send(ForwardPasswordPolicyStateRequest $request): ?PrimaryPosition
    {
        $response = $this->assertAccepted($this->exchange($request));

        return PrimaryPosition::fromCookie($response->getValue());
    }

    public function disconnect(): void
    {
        // A merely disconnected client reopens on its next request, unbound and in the clear.
        $this->client?->close();
        $this->client = null;
    }

    public function close(): void
    {
        $this->isClosed = true;
        $this->disconnect();
    }

    /**
     * @throws ForwardStateRejectedException when the primary answered with a result code.
     * @throws ForwardStateException on a transport failure (the connection is dropped so the next send reconnects).
     */
    private function exchange(ForwardPasswordPolicyStateRequest $request): object
    {
        try {
            return $this->connect()
                ->sendAndReceive($request)
                ->getResponse();
        } catch (OperationException $e) {
            $this->rejected(
                $e->getCode(),
                $e,
            );
        } catch (Throwable $e) {
            $this->disconnect();

            throw new ForwardStateException(
                'Failed to deliver the password-policy forward to the primary.',
                // A database failure carries a code that is not a number.
                (int) $e->getCode(),
                $e,
            );
        }
    }

    /**
     * @throws Throwable when the session was closed for good, or the primary cannot be reached or refuses the bind.
     */
    private function connect(): LdapClient
    {
        if ($this->client !== null) {
            return $this->client;
        }
        if ($this->isClosed) {
            throw new ForwardStateException('The session to the primary was closed for good.');
        }

        // Held before it connects, for a close to reach it while the primary keeps it waiting.
        $client = $this->connectionFactory->makeClient();
        $this->client = $client;

        try {
            $this->connectionFactory->connect($client);
        } catch (Throwable $e) {
            $this->disconnect();

            throw $e;
        }

        return $client;
    }

    /**
     * @throws ForwardStateException when the primary rejected the forward.
     */
    private function assertAccepted(object $response): ExtendedResponse
    {
        if (!$response instanceof ExtendedResponse) {
            throw new ForwardStateException('The primary returned an unexpected response to the password-policy forward.');
        }
        if ($response->getResultCode() !== ResultCode::SUCCESS) {
            $this->rejected($response->getResultCode());
        }

        return $response;
    }

    /**
     * Keeps the session, as a refusal is for the one subject and the primary closes a session it no longer accepts.
     *
     * @throws ForwardStateRejectedException
     */
    private function rejected(
        int $resultCode,
        ?Throwable $previous = null,
    ): never {
        throw new ForwardStateRejectedException(
            sprintf(
                'The primary rejected the password-policy forward with result code %d.',
                $resultCode,
            ),
            $resultCode,
            $previous,
        );
    }
}
