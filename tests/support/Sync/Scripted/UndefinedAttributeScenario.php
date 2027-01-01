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

use FreeDSx\Ldap\Protocol\LdapMessageResponse;

/**
 * Sends with every refresh one entry that has a value of an attribute no shipped schema defines.
 */
class UndefinedAttributeScenario extends SharedConfigurationScenario
{
    public const PHONE_DN = 'cn=phone,dc=foo,dc=bar';

    private const PHONE_UUID = '00000000-0000-4000-8000-0000000000c6';

    /**
     * Sends no cookie to have each connection start with a full refresh.
     */
    public function reply(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        $messages = new ScriptedSyncMessages($messageId);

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
                self::PHONE_DN,
                [
                    'objectClass' => [
                        'device',
                        'extensibleObject',
                    ],
                    'cn' => ['phone'],
                    'acmePhone' => ['555 1234'],
                ],
                self::PHONE_UUID,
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
            ...$this->schemas($messages),
            ...[
                $messages->refreshPresent(
                    true,
                    null,
                ),
            ],
        );
    }

    /**
     * @return list<LdapMessageResponse>
     */
    protected function schemas(ScriptedSyncMessages $messages): array
    {
        return [];
    }
}
