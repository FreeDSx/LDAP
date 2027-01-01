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

namespace FreeDSx\Ldap\Protocol\ServerProtocolHandler\Search;

use FreeDSx\Ldap\Control\Sync\SyncSchemaControl;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\ServerProtocolHandler\ServerProtocolHandlerInterface;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Sync\Provider\Source\SyncSchemaGuard;

/**
 * Serves a sync that names a schema only while that schema is the one of this server.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SchemaCheckedSyncHandler implements ServerProtocolHandlerInterface
{
    public function __construct(
        private ServerProtocolHandlerInterface $sync,
        private SyncSchemaGuard $schema,
    ) {}

    public function handleRequest(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): ResponseStream {
        $control = $message->controls()->getByClass(SyncSchemaControl::class);
        $responses = $this->sync->handleRequest(
            $message,
            $token,
        );

        if ($control === null) {
            return $responses;
        }

        // Compared after the sync was admitted, before its first entry is read.
        $this->schema->assertSameAs($control);

        return $responses->withMessages($this->schema->checked($responses->messages));
    }
}
