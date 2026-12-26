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

namespace FreeDSx\Ldap\Protocol\ClientProtocolHandler;

use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Protocol\Queue\ClientQueue;
use FreeDSx\Socket\Exception\ConnectionException;

/**
 * Logic for handling an unbind operation.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ClientUnbindHandler implements RequestHandlerInterface
{
    use MessageCreationTrait;

    public function __construct(private readonly ClientQueue $queue) {}

    /**
     * {@inheritDoc}
     * @throws EncoderException
     */
    public function handleRequest(LdapMessageRequest $message): ?LdapMessageResponse
    {
        try {
            $this->queue->sendMessage($message);
        } catch (ConnectionException|UnsolicitedNotificationException) {
            // The session the caller asked to end is over, whoever ended it.
        } finally {
            $this->queue->close();
        }

        return null;
    }
}
