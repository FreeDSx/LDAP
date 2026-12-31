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

namespace Tests\Integration\FreeDSx\Ldap\Configuration;

use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use Tests\Integration\FreeDSx\Ldap\Configuration\Concern\ManagedServerTrait;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\SchemaSetFixture;

/**
 * Adds schema sets to a server on in-memory storage.
 */
final class SchemaSetsInMemoryTest extends ServerTestCase
{
    use ManagedServerTrait;

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();
    }

    public function test_a_set_that_adds_a_linked_attribute_is_refused_and_one_that_does_not_is_added(): void
    {
        $this->startServer();

        self::assertSame(
            [
                ResultCode::CONSTRAINT_VIOLATION,
                ResultCode::SUCCESS,
            ],
            [
                $this->managerResult(Operations::add(SchemaSetFixture::entry(
                    'links',
                    [SchemaSetFixture::LINKED],
                ))),
                $this->managerResult(Operations::add(SchemaSetFixture::entry('acme'))),
            ],
        );
    }

    protected function serverArgs(): array
    {
        return [
            '--runner=fiber',
            '--storage=memory',
        ];
    }
}
