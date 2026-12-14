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

namespace Tests\Integration\FreeDSx\Ldap\Journal;

use PHPUnit\Framework\Attributes\Group;

#[Group('runner-twin-swoole')]
final class LdapAuditJournalSwooleTest extends LdapAuditJournalTestCase
{
    public function setUp(): void
    {
        $this->requireSwoole();

        parent::setUp();
    }

    protected static function serverArgs(): array
    {
        return [
            '--runner=swoole',
            '--storage=sqlite',
        ];
    }

    protected static function isRunnerAvailable(): bool
    {
        return parent::isRunnerAvailable() && extension_loaded('swoole');
    }
}
