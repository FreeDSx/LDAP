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

use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

/**
 * Sends the schema that defines the attribute with the shared configuration.
 */
final class AddedSchemaScenario extends UndefinedAttributeScenario
{
    private const SCHEMA_UUID = '00000000-0000-4000-8000-0000000000c5';

    protected function schemas(ScriptedSyncMessages $messages): array
    {
        return [
            $messages->add(
                SchemaSetFixture::dn('acme'),
                SchemaSetFixture::attributes(
                    'acme',
                    [SchemaSetFixture::PHONE],
                ),
                self::SCHEMA_UUID,
            ),
        ];
    }
}
