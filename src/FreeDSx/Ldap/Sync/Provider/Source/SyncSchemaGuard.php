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

namespace FreeDSx\Ldap\Sync\Provider\Source;

use FreeDSx\Ldap\Control\Sync\SyncSchemaControl;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Response\SearchResultEntry;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use FreeDSx\Ldap\Schema\ResolvedSchema;
use FreeDSx\Ldap\Server\Backend\Storage\Exception\OutdatedSchemaException;
use FreeDSx\Ldap\Server\Backend\Write\Schema\CurrentSchemaGuard;
use Generator;

use function count;

/**
 * Keeps entries from a replica that does not have the schema they were written under.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SyncSchemaGuard
{
    /**
     * Each check is a read of its own, and the entries waiting for it are held in memory.
     */
    private const ENTRIES_PER_CHECK = 64;

    public function __construct(
        private ResolvedSchema $schema,
        private CurrentSchemaGuard $current,
    ) {}

    /**
     * @throws OperationException when the replica applies entries under another schema
     * @throws OutdatedSchemaException
     */
    public function assertSameAs(SyncSchemaControl $control): void
    {
        $this->current->assertCurrent();

        if ($control->getFingerprint() !== $this->schema->fingerprint) {
            throw new OperationException(
                'The schema of the replica differs from the one of this server.',
                ResultCode::UNAVAILABLE,
            );
        }
    }

    /**
     * Sends messages in order, each only once the schema is found unchanged after it was made.
     *
     * @param iterable<LdapMessageResponse> $responses
     * @return Generator<LdapMessageResponse>
     *
     * @throws OutdatedSchemaException
     */
    public function checked(iterable $responses): Generator
    {
        $held = [];

        foreach ($responses as $response) {
            $held[] = $response;

            if ($response->getResponse() instanceof SearchResultEntry && count($held) < self::ENTRIES_PER_CHECK) {
                continue;
            }

            // Even a lone cookie can cover entries that an outdated schema left out.
            $this->current->assertCurrent();

            yield from $held;
            $held = [];
        }

        // Only an abandoned sync ends without a last message, and nothing more is sent for it.
    }
}
