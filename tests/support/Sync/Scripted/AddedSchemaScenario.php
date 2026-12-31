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

namespace Tests\Support\FreeDSx\Ldap\Sync\Scripted;

use FreeDSx\Ldap\Server\Utility\Uuid;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

/**
 * Sends a schema with the shared configuration, and a new entry that uses it with every refresh of the data.
 */
final class AddedSchemaScenario extends SharedConfigurationScenario
{
    private const SCHEMA_UUID = '00000000-0000-4000-8000-0000000000c5';

    private int $refreshes = 0;

    /**
     * Sends no cookie to have each connection start with a full refresh.
     */
    public function reply(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);
        $this->refreshes++;

        return ScriptedSyncReply::thenHold(
            $this->add(
                $messages,
                self::BASE_DN,
            ),
            $this->add(
                $messages,
                self::USER_DN,
            ),
            $messages->add(
                "cn=phone{$this->refreshes}," . self::BASE_DN,
                [
                    'objectClass' => [
                        'device',
                        'extensibleObject',
                    ],
                    'cn' => ["phone{$this->refreshes}"],
                    'acmePhone' => ['555 1234'],
                ],
                Uuid::v4(),
            ),
            $messages->refreshPresent(
                true,
                null,
            ),
        );
    }

    public function replyShared(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);

        return ScriptedSyncReply::thenHold(
            ...ScriptedSharedSections::adds($messages),
            ...[
                $messages->add(
                    SchemaSetFixture::dn('acme'),
                    SchemaSetFixture::attributes(
                        'acme',
                        [SchemaSetFixture::PHONE],
                    ),
                    self::SCHEMA_UUID,
                ),
                $messages->refreshPresent(
                    true,
                    null,
                ),
            ],
        );
    }
}
