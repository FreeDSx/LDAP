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

    /**
     * Whether the current connection has had a forward accepted since it bound.
     */
    private bool $accepted = false;

    public function __construct(private readonly PrimaryConnectionFactory $connectionFactory) {}

    /**
     * @throws ForwardStateException
     */
    public function send(ForwardPasswordPolicyStateRequest $request): ?PrimaryPosition
    {
        $response = $this->assertAccepted($this->exchange($request));
        $this->accepted = true;

        return PrimaryPosition::fromCookie($response->getValue());
    }

    public function disconnect(): void
    {
        $this->client?->disconnect();
        $this->client = null;
        $this->accepted = false;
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

    private function connect(): LdapClient
    {
        return $this->client ??= $this->connectionFactory->connectLdapClient();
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
     * A session that forwarded before and is now refused access is dropped, as its registration may have changed.
     *
     * Note: A refusal on a session that never forwarded is for the subject, and keeps the session.
     *
     * @throws ForwardStateRejectedException
     */
    private function rejected(
        int $resultCode,
        ?Throwable $previous = null,
    ): never {
        if ($resultCode === ResultCode::INSUFFICIENT_ACCESS_RIGHTS && $this->accepted) {
            $this->disconnect();
        }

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
